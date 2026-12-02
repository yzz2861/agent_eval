"""Huey-backed specimen pipeline with optional stage-file checkpoints.

Each delivery creates a business execution id (run_id) and a Huey task id
for the delivery.  Every stage that is actually recomputed runs as a real
Huey task (a registered, context-injected task object whose UUID is stored
on the StageRecord in specimen_pipeline.records).  Before enqueueing a
stage, the orchestrator asks StageRecordStore for the latest record and
only skips the stage when its bound input summary still matches and its
outputs pass checksum plus semantic validation.

The mechanism is optional: with state_root=None (or enable_records=False)
every stage runs on every delivery, matching the original rerun behavior.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from huey.api import Huey

from .hashing import digest_detail, fingerprint_tree
from .records import (
    RUN_STATUS_COMPLETED,
    RUN_STATUS_INTERRUPTED,
    STAGE_COLOR_INDEX,
    STAGE_ORDER,
    STAGE_SAMPLE_RECOGNIZE,
    STAGE_TRANSCODE,
    StageRecord,
    StageRecordStore,
    RunRecord,
    now_iso,
    new_id,
)
from .stages import (
    STAGE_CONFIG_TYPES,
    STAGE_OUTPUT_DIRS,
    STAGE_RUNNERS,
    ColorIndexConfig,
    SamplingConfig,
    TranscodeConfig,
    validate_stage_output,
    verify_manifest,
)

logger = logging.getLogger("specimen_pipeline")

ACTION_REUSE = "reuse"
ACTION_COMPUTE = "compute"

REASON_NO_RECORD = "no_record"
REASON_INPUT_CHANGED = "input_changed"
REASON_OUTPUT_INVALID = "output_invalid"
REASON_QUALIFIED = "qualified"

CRASH_EXIT_CODE = 137


class MachineRestartedError(RuntimeError):
    """Raised when a delivery simulates a machine restart mid-pipeline."""


class StageExecutionError(RuntimeError):
    def __init__(self, stage: str, task_id: str | None, outcome: Any):
        self.stage = stage
        self.task_id = task_id
        self.outcome = outcome
        super().__init__(f"stage {stage} (huey task {task_id}) failed: {outcome!r}")


@dataclass
class DeliveryRequest:
    """Everything needed to redeliver one specimen batch."""

    batch_dir: str
    batch_id: str = "BATCH-000"
    run_id: str = field(default_factory=lambda: new_id("run"))
    state_root: str | None = None
    sample_rate: float = 0.5
    sample_seed: int = 20261203
    transcode_codec: str = "tx1-zlib-v1"
    color_bucket_step: int = 64
    parent_run_id: str | None = None
    parent_delivery_task_id: str | None = None
    delivery_task_id: str | None = None
    crash_after: str | None = None
    enable_records: bool = True

    def stage_config(self, stage: str) -> Any:
        if stage == STAGE_TRANSCODE:
            return TranscodeConfig(codec=self.transcode_codec)
        if stage == STAGE_SAMPLE_RECOGNIZE:
            return SamplingConfig(
                sample_rate=self.sample_rate, seed=self.sample_seed
            )
        if stage == STAGE_COLOR_INDEX:
            return ColorIndexConfig(bucket_step=self.color_bucket_step)
        raise KeyError(f"unknown stage: {stage}")

    def config_snapshot(self) -> dict[str, dict[str, Any]]:
        return {stage: self.stage_config(stage).to_dict() for stage in STAGE_ORDER}


@dataclass
class StageJob:
    """Per-stage job handed to a Huey stage task."""

    run_id: str
    batch_id: str
    batch_dir: str
    stage: str
    config: dict[str, Any]
    input_summary: str
    input_detail: dict[str, Any]
    delivery_task_id: str | None = None
    state_root: str | None = None
    previous_run_id: str | None = None
    previous_task_id: str | None = None


@dataclass
class StageDecision:
    stage: str
    action: str
    reason_code: str
    reason: str
    input_summary: str
    record: StageRecord | None = None


@dataclass
class DeliveryReport:
    request: DeliveryRequest
    run: RunRecord
    decisions: list[StageDecision]
    delivery_task_id: str

    def decision_for(self, stage: str) -> StageDecision:
        return next(decision for decision in self.decisions if decision.stage == stage)

    @property
    def reused_stages(self) -> list[str]:
        return [d.stage for d in self.decisions if d.action == ACTION_REUSE]

    @property
    def computed_stages(self) -> list[str]:
        return [d.stage for d in self.decisions if d.action == ACTION_COMPUTE]

    def to_summary(self) -> dict[str, Any]:
        return {
            "run_id": self.run.run_id,
            "batch_id": self.run.batch_id,
            "status": self.run.status,
            "delivery_task_id": self.delivery_task_id,
            "parent_run_id": self.run.parent_run_id,
            "parent_delivery_task_id": self.run.parent_delivery_task_id,
            "decisions": [
                {
                    "stage": decision.stage,
                    "action": decision.action,
                    "reason_code": decision.reason_code,
                    "reason": decision.reason,
                    "input_summary": decision.input_summary,
                    "record_run_id": decision.record.run_id if decision.record else None,
                    "record_task_id": decision.record.task_id if decision.record else None,
                }
                for decision in self.decisions
            ],
            "stages": self.run.stages,
        }


def build_input_detail(*, batch_id: str, stage: str, batch_dir: Path | str,
                      config: Any,
                      upstream: dict[str, StageRecord]) -> dict[str, Any]:
    """Build the bindable input summary payload for one stage.

    Stage 1 binds raw images plus the transcode config.  Stage 2 binds the
    stage-1 output tree plus the sampling config, so changing the sampling
    config never invalidates stage 1.  Stage 3 binds both upstream output
    trees plus the color config, so a recomputed stage 2 automatically
    invalidates stage 3.
    """
    batch_dir = Path(batch_dir)
    if stage == STAGE_TRANSCODE:
        inputs = fingerprint_tree(batch_dir, "raw")
        upstream_digests: dict[str, str] = {}
    elif stage == STAGE_SAMPLE_RECOGNIZE:
        inputs = fingerprint_tree(batch_dir, STAGE_OUTPUT_DIRS[STAGE_TRANSCODE])
        upstream_digests = {
            STAGE_TRANSCODE: upstream[STAGE_TRANSCODE].output_digest
        }
    elif stage == STAGE_COLOR_INDEX:
        inputs = sorted(
            (
                fingerprint_tree(
                    batch_dir, STAGE_OUTPUT_DIRS[STAGE_SAMPLE_RECOGNIZE]
                )
                + fingerprint_tree(batch_dir, STAGE_OUTPUT_DIRS[STAGE_TRANSCODE])
            ),
            key=lambda entry: entry["path"],
        )
        upstream_digests = {
            STAGE_TRANSCODE: upstream[STAGE_TRANSCODE].output_digest,
            STAGE_SAMPLE_RECOGNIZE: upstream[STAGE_SAMPLE_RECOGNIZE].output_digest,
        }
    else:
        raise KeyError(f"unknown stage: {stage}")

    return {
        "schema": "specimen-stage-input/v1",
        "batch_id": batch_id,
        "stage": stage,
        "inputs": inputs,
        "upstream": upstream_digests,
        "config": config.to_dict(),
    }


def diff_input_details(old: dict[str, Any], new: dict[str, Any]) -> list[str]:
    """Human-readable component-level diff between two input details."""
    changes: list[str] = []
    old_config = old.get("config", {})
    new_config = new.get("config", {})
    for key in sorted(set(old_config) | set(new_config)):
        if old_config.get(key) != new_config.get(key):
            changes.append(
                f"config.{key}: {old_config.get(key)!r} -> {new_config.get(key)!r}"
            )

    old_upstream = old.get("upstream", {})
    new_upstream = new.get("upstream", {})
    for stage in sorted(set(old_upstream) | set(new_upstream)):
        if old_upstream.get(stage) != new_upstream.get(stage):
            changes.append(
                f"upstream.{stage}: "
                f"{str(old_upstream.get(stage))[:12]} -> "
                f"{str(new_upstream.get(stage))[:12]}"
            )

    old_inputs = {entry["path"]: entry for entry in old.get("inputs", [])}
    new_inputs = {entry["path"]: entry for entry in new.get("inputs", [])}
    for path in sorted(set(old_inputs) | set(new_inputs)):
        old_entry = old_inputs.get(path)
        new_entry = new_inputs.get(path)
        if old_entry is None:
            changes.append(f"input added: {path}")
        elif new_entry is None:
            changes.append(f"input removed: {path}")
        elif (
            old_entry.get("sha256") != new_entry.get("sha256")
            or old_entry.get("size") != new_entry.get("size")
        ):
            changes.append(f"input changed: {path}")
    return changes


def evaluate_stage_decision(stage: str, detail: dict[str, Any],
                           record: StageRecord | None,
                           batch_dir: Path | str) -> StageDecision:
    """Select reuse or recompute for one stage against its latest record."""
    summary = digest_detail(detail)
    if record is None:
        return StageDecision(
            stage, ACTION_COMPUTE, REASON_NO_RECORD,
            "no stage record exists; stage has never been committed", summary,
        )

    if record.input_summary != summary:
        changes = diff_input_details(record.input_detail or {}, detail)
        detail_text = "; ".join(changes[:6]) or "input summary mismatch"
        return StageDecision(
            stage, ACTION_COMPUTE, REASON_INPUT_CHANGED,
            f"bound input summary does not match current inputs ({detail_text})",
            summary, record,
        )

    manifest_ok, manifest_problems = verify_manifest(
        batch_dir, record.output_files
    )
    if not manifest_ok:
        return StageDecision(
            stage, ACTION_COMPUTE, REASON_OUTPUT_INVALID,
            "output checksum/size manifest invalid: "
            + "; ".join(manifest_problems[:4]),
            summary, record,
        )

    validation = validate_stage_output(stage, batch_dir, record.config)
    if not validation.get("ok"):
        return StageDecision(
            stage, ACTION_COMPUTE, REASON_OUTPUT_INVALID,
            "output validity validation failed: "
            + "; ".join(validation.get("problems", [])[:4]),
            summary, record,
        )

    return StageDecision(
        stage, ACTION_REUSE, REASON_QUALIFIED,
        f"qualified record run={record.run_id} task={record.task_id}; "
        "input summary matches and output is valid",
        summary, record,
    )


def execute_stage_job(job: StageJob, task_id: str | None = None) -> dict[str, Any]:
    """Huey stage-task body: run the stage, validate, commit the record."""
    batch_dir = Path(job.batch_dir)
    config = STAGE_CONFIG_TYPES[job.stage](**job.config)
    output = STAGE_RUNNERS[job.stage](batch_dir, config, job.batch_id)

    manifest_ok, manifest_problems = verify_manifest(
        batch_dir, output["output_files"]
    )
    validation = validate_stage_output(job.stage, batch_dir, job.config)
    if not manifest_ok or not validation.get("ok"):
        raise StageExecutionError(
            job.stage,
            task_id,
            {"manifest_problems": manifest_problems, "validation": validation},
        )

    record = StageRecord(
        batch_id=job.batch_id,
        stage=job.stage,
        run_id=job.run_id,
        task_id=task_id,
        delivery_task_id=job.delivery_task_id,
        previous_run_id=job.previous_run_id,
        previous_task_id=job.previous_task_id,
        input_summary=job.input_summary,
        input_detail=job.input_detail,
        output_digest=output["output_digest"],
        output_files=output["output_files"],
        config=job.config,
        output_valid=True,
        validation=validation,
    )

    store = StageRecordStore(job.state_root) if job.state_root else None
    if store is not None:
        store.commit_stage_record(record)
        store.append_compute_event({
            "at": now_iso(),
            "run_id": job.run_id,
            "batch_id": job.batch_id,
            "stage": job.stage,
            "task_id": task_id,
            "delivery_task_id": job.delivery_task_id,
            "output_digest": output["output_digest"],
            "previous_run_id": job.previous_run_id,
            "previous_task_id": job.previous_task_id,
        })

    return {
        "ok": True,
        "stage": job.stage,
        "task_id": task_id,
        "run_id": job.run_id,
        "output_digest": output["output_digest"],
        "metrics": output.get("metrics", {}),
        # Always return the record so the orchestrator can chain upstream
        # digests even when file records are disabled (optional mode).
        "record": record.to_dict(),
    }


class SpecimenPipeline:
    """Owns the Huey app, the stage task wrappers and the orchestration."""

    def __init__(self, state_root: Path | str | None = None,
                 huey: Huey | None = None):
        self.state_root = Path(state_root) if state_root is not None else None
        self.huey = huey or Huey(
            name="specimen-pipeline", immediate=True, results=True
        )
        self.stage_tasks: dict[str, Any] = {}
        for stage in STAGE_ORDER:
            self.stage_tasks[stage] = self._register_stage_task(stage)
        self.delivery_task = self._register_delivery_task()

    def _register_stage_task(self, stage: str) -> Any:
        @self.huey.task(context=True, name=f"specimen_pipeline.{stage}")
        def stage_task(job: StageJob, task: Any = None) -> dict[str, Any]:
            return execute_stage_job(job, task_id=getattr(task, "id", None))

        return stage_task

    def _register_delivery_task(self) -> Any:
        @self.huey.task(context=True, name="specimen_pipeline.run_delivery")
        def delivery_task(request: DeliveryRequest, task: Any = None) -> DeliveryReport:
            return self.deliver(request, delivery_task_id=getattr(task, "id", None))

        return delivery_task

    def deliver(self, request: DeliveryRequest,
                delivery_task_id: str | None = None) -> DeliveryReport:
        if not request.batch_dir:
            raise ValueError("DeliveryRequest.batch_dir is required")

        store = (
            StageRecordStore(self.state_root)
            if request.enable_records and self.state_root is not None
            else None
        )
        if delivery_task_id is None:
            delivery_task_id = (
                request.delivery_task_id or self.delivery_task.s(request).id
            )

        run = RunRecord(
            run_id=request.run_id,
            batch_id=request.batch_id,
            status="running",
            delivery_task_id=delivery_task_id,
            parent_run_id=request.parent_run_id,
            parent_delivery_task_id=request.parent_delivery_task_id,
            crash_after=request.crash_after,
            configs=request.config_snapshot(),
            started_at=now_iso(),
        )
        if store is not None:
            store.save_run(run)

        batch_dir = Path(request.batch_dir)
        upstream_records: dict[str, StageRecord] = {}
        decisions: list[StageDecision] = []

        for stage in STAGE_ORDER:
            config = request.stage_config(stage)
            detail = build_input_detail(
                batch_id=request.batch_id,
                stage=stage,
                batch_dir=batch_dir,
                config=config,
                upstream=upstream_records,
            )
            record = (
                store.get_stage_record(request.batch_id, stage)
                if store is not None
                else None
            )
            decision = evaluate_stage_decision(stage, detail, record, batch_dir)
            decisions.append(decision)
            event_at = now_iso()

            if decision.action == ACTION_REUSE:
                reused = decision.record
                assert reused is not None
                run.stages[stage] = {
                    "decision": ACTION_REUSE,
                    "reason_code": decision.reason_code,
                    "reason": decision.reason,
                    "task_id": reused.task_id,
                    "record_run_id": reused.run_id,
                    "record_task_id": reused.task_id,
                    "input_summary": decision.input_summary,
                    "at": event_at,
                }
                upstream_records[stage] = reused
                if store is not None:
                    store.append_decision({
                        "at": event_at,
                        "batch_id": request.batch_id,
                        "run_id": request.run_id,
                        "stage": stage,
                        "action": ACTION_REUSE,
                        "reason_code": decision.reason_code,
                        "reason": decision.reason,
                        "task_id": reused.task_id,
                        "record_run_id": reused.run_id,
                    })
            else:
                previous = record
                job = StageJob(
                    run_id=request.run_id,
                    batch_id=request.batch_id,
                    batch_dir=str(batch_dir),
                    stage=stage,
                    config=config.to_dict(),
                    input_summary=decision.input_summary,
                    input_detail=detail,
                    delivery_task_id=delivery_task_id,
                    state_root=str(self.state_root) if self.state_root else None,
                    previous_run_id=previous.run_id if previous else None,
                    previous_task_id=previous.task_id if previous else None,
                )
                task_obj = self.stage_tasks[stage].s(job)
                outcome = self.huey.execute(task_obj)
                if not isinstance(outcome, dict) or not outcome.get("ok"):
                    raise StageExecutionError(stage, task_obj.id, outcome)

                new_record = (
                    store.get_stage_record(request.batch_id, stage)
                    if store is not None
                    else None
                )
                if new_record is None and outcome.get("record"):
                    new_record = StageRecord.from_dict(outcome["record"])
                if new_record is not None:
                    upstream_records[stage] = new_record

                run.stages[stage] = {
                    "decision": ACTION_COMPUTE,
                    "reason_code": decision.reason_code,
                    "reason": decision.reason,
                    "task_id": task_obj.id,
                    "record_run_id": request.run_id,
                    "record_task_id": task_obj.id,
                    "previous_run_id": previous.run_id if previous else None,
                    "previous_task_id": previous.task_id if previous else None,
                    "input_summary": decision.input_summary,
                    "metrics": outcome.get("metrics", {}),
                    "at": event_at,
                }
                if store is not None:
                    store.append_decision({
                        "at": event_at,
                        "batch_id": request.batch_id,
                        "run_id": request.run_id,
                        "stage": stage,
                        "action": ACTION_COMPUTE,
                        "reason_code": decision.reason_code,
                        "reason": decision.reason,
                        "task_id": task_obj.id,
                        "record_run_id": request.run_id,
                        "previous_run_id": previous.run_id if previous else None,
                        "previous_task_id": previous.task_id if previous else None,
                    })

            if store is not None:
                store.save_run(run)

            if request.crash_after == stage:
                run.status = RUN_STATUS_INTERRUPTED
                run.finished_at = now_iso()
                if store is not None:
                    store.save_run(run)
                logger.warning(
                    "simulated machine restart after stage %s (run %s)",
                    stage, request.run_id,
                )
                raise MachineRestartedError(
                    f"machine restart simulated after stage {stage} "
                    f"(run {request.run_id})"
                )

        run.status = RUN_STATUS_COMPLETED
        run.finished_at = now_iso()
        if store is not None:
            store.save_run(run)
        return DeliveryReport(
            request=request,
            run=run,
            decisions=decisions,
            delivery_task_id=delivery_task_id,
        )


def run_delivery(request: DeliveryRequest,
                 state_root: Path | str | None = None) -> DeliveryReport:
    """Convenience entry point: build a pipeline and deliver one request."""
    pipeline = SpecimenPipeline(state_root=state_root)
    return pipeline.deliver(request)
