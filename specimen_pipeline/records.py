"""Durable stage file records and run lineage for the specimen pipeline.

A :class:`StageRecord` is the *optional* checkpoint artifact: one JSON file
per batch/stage (plus an immutable per-run history copy).  Each record binds
the stage to (1) the digest of its inputs and effective configuration and
(2) a checksum- and validator-backed output manifest.  On redelivery the
orchestrator can therefore select a stage as reusable only when both sides
still match the current execution environment.

The :class:`StageRecordStore` also keeps a run registry so that the previous
delivery's run/Huey task id and the new execution's ids stay queryable after
a machine restart.
"""

from __future__ import annotations

import json
import os
import re
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

#: The three specimen-batch stages, in pipeline order.
STAGE_TRANSCODE = "transcode"
STAGE_SAMPLE_RECOGNIZE = "sample_recognize"
STAGE_COLOR_INDEX = "color_index"
STAGE_ORDER: tuple[str, ...] = (
    STAGE_TRANSCODE,
    STAGE_SAMPLE_RECOGNIZE,
    STAGE_COLOR_INDEX,
)

STAGE_LABELS_ZH: dict[str, str] = {
    STAGE_TRANSCODE: "原图转码",
    STAGE_SAMPLE_RECOGNIZE: "抽样识别",
    STAGE_COLOR_INDEX: "按颜色索引",
}

RECORD_SCHEMA_VERSION = 1
RUN_STATUS_RUNNING = "running"
RUN_STATUS_COMPLETED = "completed"
RUN_STATUS_INTERRUPTED = "interrupted"
RUN_STATUS_FAILED = "failed"

_SAFE_ID_RE = re.compile(r"[^A-Za-z0-9._-]+")


def now_iso() -> str:
    # Microsecond precision keeps same-process history ordering stable even
    # when several stages/records are committed within one wall-clock second.
    return datetime.now(timezone.utc).isoformat(timespec="microseconds")


def new_id(prefix: str = "run") -> str:
    return f"{prefix}-{uuid.uuid4().hex[:12]}"


def safe_path_part(value: str) -> str:
    return _SAFE_ID_RE.sub("_", str(value)).strip("_/") or "default"


def atomic_write_json(path: Path, payload: dict[str, Any]) -> None:
    """Write JSON atomically (temp file + ``os.replace``) with fsync."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_name(
        f".{path.name}.tmp-{os.getpid()}-{uuid.uuid4().hex[:8]}"
    )
    try:
        with open(tmp_path, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, ensure_ascii=False, indent=2)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, path)
    finally:
        if tmp_path.exists():
            tmp_path.unlink()


def read_json(path: Path) -> dict[str, Any]:
    with open(path, "r", encoding="utf-8") as handle:
        return json.load(handle)


@dataclass
class StageRecord:
    """The durable checkpoint record for one computed stage."""

    batch_id: str
    stage: str
    run_id: str
    task_id: str | None
    input_summary: str
    input_detail: dict[str, Any]
    output_digest: str
    output_files: list[dict[str, Any]]
    config: dict[str, Any]
    output_valid: bool = True
    validation: dict[str, Any] = field(default_factory=dict)
    delivery_task_id: str | None = None
    previous_run_id: str | None = None
    previous_task_id: str | None = None
    schema_version: int = RECORD_SCHEMA_VERSION
    created_at: str = field(default_factory=now_iso)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "batch_id": self.batch_id,
            "stage": self.stage,
            "run_id": self.run_id,
            "task_id": self.task_id,
            "delivery_task_id": self.delivery_task_id,
            "previous_run_id": self.previous_run_id,
            "previous_task_id": self.previous_task_id,
            "input_summary": self.input_summary,
            "input_detail": self.input_detail,
            "output_digest": self.output_digest,
            "output_files": self.output_files,
            "output_valid": self.output_valid,
            "validation": self.validation,
            "config": self.config,
            "created_at": self.created_at,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "StageRecord":
        return cls(
            batch_id=data["batch_id"],
            stage=data["stage"],
            run_id=data["run_id"],
            task_id=data.get("task_id"),
            input_summary=data["input_summary"],
            input_detail=data.get("input_detail", {}),
            output_digest=data["output_digest"],
            output_files=data.get("output_files", []),
            config=data.get("config", {}),
            output_valid=data.get("output_valid", True),
            validation=data.get("validation", {}),
            delivery_task_id=data.get("delivery_task_id"),
            previous_run_id=data.get("previous_run_id"),
            previous_task_id=data.get("previous_task_id"),
            schema_version=data.get("schema_version", RECORD_SCHEMA_VERSION),
            created_at=data.get("created_at", now_iso()),
        )


@dataclass
class RunRecord:
    """One delivery/execution of a batch pipeline, with lineage links."""

    run_id: str
    batch_id: str
    status: str = RUN_STATUS_RUNNING
    delivery_task_id: str | None = None
    parent_run_id: str | None = None
    parent_delivery_task_id: str | None = None
    crash_after: str | None = None
    configs: dict[str, dict[str, Any]] = field(default_factory=dict)
    stages: dict[str, dict[str, Any]] = field(default_factory=dict)
    started_at: str = field(default_factory=now_iso)
    finished_at: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "run_id": self.run_id,
            "batch_id": self.batch_id,
            "status": self.status,
            "delivery_task_id": self.delivery_task_id,
            "parent_run_id": self.parent_run_id,
            "parent_delivery_task_id": self.parent_delivery_task_id,
            "crash_after": self.crash_after,
            "configs": self.configs,
            "stages": self.stages,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "RunRecord":
        return cls(
            run_id=data["run_id"],
            batch_id=data["batch_id"],
            status=data.get("status", RUN_STATUS_RUNNING),
            delivery_task_id=data.get("delivery_task_id"),
            parent_run_id=data.get("parent_run_id"),
            parent_delivery_task_id=data.get("parent_delivery_task_id"),
            crash_after=data.get("crash_after"),
            configs=data.get("configs", {}),
            stages=data.get("stages", {}),
            started_at=data.get("started_at", now_iso()),
            finished_at=data.get("finished_at"),
        )


class StageRecordStore:
    """File-backed store for stage records, run registry and audit logs.

    Layout::

        <root>/
          runs/<run_id>.json                     # RunRecord registry
          compute_events.jsonl                    # ground-truth recompute audit
          batches/<batch_id>/
            records/<stage>.json                  # latest qualified record
            history/<run_id>__<stage>.json        # immutable per-run records
            decisions.jsonl                       # per-stage reuse/compute choices
    """

    def __init__(self, root: Path | str):
        self.root = Path(root)
        self.runs_dir = self.root / "runs"
        self.events_path = self.root / "compute_events.jsonl"
        self.runs_dir.mkdir(parents=True, exist_ok=True)

    def batch_dir(self, batch_id: str) -> Path:
        return self.root / "batches" / safe_path_part(batch_id)

    def record_path(self, batch_id: str, stage: str) -> Path:
        return self.batch_dir(batch_id) / "records" / f"{safe_path_part(stage)}.json"

    def history_path(self, batch_id: str, run_id: str, stage: str) -> Path:
        return (
            self.batch_dir(batch_id)
            / "history"
            / f"{safe_path_part(run_id)}__{safe_path_part(stage)}.json"
        )

    def decisions_path(self, batch_id: str) -> Path:
        return self.batch_dir(batch_id) / "decisions.jsonl"

    def run_path(self, run_id: str) -> Path:
        return self.runs_dir / f"{safe_path_part(run_id)}.json"

    # -- run registry -------------------------------------------------

    def save_run(self, run: RunRecord) -> None:
        atomic_write_json(self.run_path(run.run_id), run.to_dict())

    def get_run(self, run_id: str) -> RunRecord | None:
        path = self.run_path(run_id)
        if not path.exists():
            return None
        return RunRecord.from_dict(read_json(path))

    def list_runs(self, batch_id: str | None = None) -> list[RunRecord]:
        runs: list[RunRecord] = []
        if not self.runs_dir.exists():
            return runs
        for path in sorted(self.runs_dir.glob("*.json")):
            try:
                run = RunRecord.from_dict(read_json(path))
            except (json.JSONDecodeError, KeyError):
                continue
            if batch_id is None or run.batch_id == batch_id:
                runs.append(run)
        runs.sort(key=lambda run: (run.started_at, run.run_id))
        return runs

    # -- stage records ------------------------------------------------

    def commit_stage_record(self, record: StageRecord) -> None:
        """Publish a computed stage record as latest and archive a copy."""
        atomic_write_json(self.record_path(record.batch_id, record.stage),
                          record.to_dict())
        atomic_write_json(
            self.history_path(record.batch_id, record.run_id, record.stage),
            record.to_dict(),
        )

    def get_stage_record(self, batch_id: str, stage: str) -> StageRecord | None:
        path = self.record_path(batch_id, stage)
        if not path.exists():
            return None
        return StageRecord.from_dict(read_json(path))

    def stage_history(self, batch_id: str, stage: str) -> list[StageRecord]:
        history_dir = self.batch_dir(batch_id) / "history"
        if not history_dir.exists():
            return []
        suffix = f"__{safe_path_part(stage)}.json"
        records = []
        for path in sorted(history_dir.glob(f"*{suffix}")):
            try:
                records.append(StageRecord.from_dict(read_json(path)))
            except (json.JSONDecodeError, KeyError):
                continue
        records.sort(key=lambda record: (record.created_at, record.run_id))
        return records

    # -- append-only audit logs --------------------------------------

    def append_jsonl(self, path: Path, entry: dict[str, Any]) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(path, "a", encoding="utf-8") as handle:
            handle.write(json.dumps(entry, ensure_ascii=False, sort_keys=True)
                         + "\n")
            handle.flush()
            os.fsync(handle.fileno())

    def read_jsonl(self, path: Path) -> list[dict[str, Any]]:
        if not path.exists():
            return []
        entries = []
        with open(path, "r", encoding="utf-8") as handle:
            for line in handle:
                line = line.strip()
                if line:
                    entries.append(json.loads(line))
        return entries

    def append_decision(self, entry: dict[str, Any]) -> None:
        self.append_jsonl(self.decisions_path(entry["batch_id"]), entry)

    def read_decisions(self, batch_id: str) -> list[dict[str, Any]]:
        return self.read_jsonl(self.decisions_path(batch_id))

    def append_compute_event(self, event: dict[str, Any]) -> None:
        self.append_jsonl(self.events_path, event)

    def read_compute_events(self, batch_id: str | None = None) -> list[dict[str, Any]]:
        events = self.read_jsonl(self.events_path)
        if batch_id is None:
            return events
        return [event for event in events if event.get("batch_id") == batch_id]

    # -- lineage query ------------------------------------------------

    def lineage(self, batch_id: str) -> dict[str, Any]:
        """Return a queryable view of runs and per-stage provenance."""
        stages: dict[str, Any] = {}
        for stage in STAGE_ORDER:
            latest = self.get_stage_record(batch_id, stage)
            history = self.stage_history(batch_id, stage)
            stages[stage] = {
                "latest": latest.to_dict() if latest else None,
                "history": [record.to_dict() for record in history],
            }
        return {
            "batch_id": batch_id,
            "state_root": str(self.root),
            "runs": [run.to_dict() for run in self.list_runs(batch_id)],
            "stages": stages,
            "compute_events": self.read_compute_events(batch_id),
            "decisions": self.read_decisions(batch_id),
        }
