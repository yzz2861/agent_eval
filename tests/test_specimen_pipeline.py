"""Tests for the stage-record reuse mechanism and Huey pipeline."""

from __future__ import annotations

import contextlib
import io
import json
import logging
import os
import shutil
import sys
import tempfile
import unittest
import uuid
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from specimen_pipeline import (  # noqa: E402
    DeliveryRequest,
    MachineRestartedError,
    SpecimenPipeline,
    StageRecordStore,
)
from specimen_pipeline.cli import main as cli_main  # noqa: E402
from specimen_pipeline.demo import create_specimen_batch  # noqa: E402
from specimen_pipeline.records import (  # noqa: E402
    STAGE_COLOR_INDEX,
    STAGE_ORDER,
    STAGE_SAMPLE_RECOGNIZE,
    STAGE_TRANSCODE,
)
from specimen_pipeline.stages import ORIGINAL_INDEX_NAME, RECOGNITIONS_NAME  # noqa: E402

logging.getLogger("huey").setLevel(logging.CRITICAL)
logging.getLogger("specimen_pipeline").setLevel(logging.CRITICAL)

BATCH_ID = "TEST-BATCH"


def is_uuid4(value: str | None) -> bool:
    if not value:
        return False
    try:
        parsed = uuid.UUID(value)
    except ValueError:
        return False
    return parsed.version == 4


class PipelineTestCase(unittest.TestCase):
    def setUp(self) -> None:
        tmp_base = os.environ.get("TMPDIR") or None
        self.tmp = Path(tempfile.mkdtemp(prefix="sp-test-", dir=tmp_base))
        self.batch_dir = self.tmp / "batch"
        self.state_root = self.tmp / "state"
        create_specimen_batch(self.batch_dir, count=12)
        self.store = StageRecordStore(self.state_root)

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def request(self, run_id: str, **overrides) -> DeliveryRequest:
        params = dict(
            batch_dir=str(self.batch_dir),
            batch_id=BATCH_ID,
            run_id=run_id,
            state_root=str(self.state_root),
        )
        params.update(overrides)
        return DeliveryRequest(**params)

    def actions(self, report) -> dict[str, str]:
        return {decision.stage: decision.action for decision in report.decisions}

    def reasons(self, report) -> dict[str, str]:
        return {decision.stage: decision.reason for decision in report.decisions}

    def event_stages(self, run_id: str) -> list[str]:
        return [
            event["stage"]
            for event in self.store.read_compute_events(BATCH_ID)
            if event["run_id"] == run_id
        ]

    def test_full_run_and_identical_redelivery_reuses_every_stage(self) -> None:
        pipeline = SpecimenPipeline(state_root=self.state_root)
        first = pipeline.deliver(self.request("run-a"))
        self.assertEqual(first.computed_stages, list(STAGE_ORDER))
        self.assertEqual(first.run.status, "completed")
        for stage in STAGE_ORDER:
            task_id = first.run.stages[stage]["task_id"]
            self.assertTrue(is_uuid4(task_id), stage)

        events = self.store.read_compute_events(BATCH_ID)
        self.assertEqual(len(events), 3)
        self.assertTrue(all(is_uuid4(event["task_id"]) for event in events))

        # A brand-new pipeline instance (new process / restart) reopens the
        # same file-backed state and must select every qualified stage.
        restarted = SpecimenPipeline(state_root=self.state_root)
        second = restarted.deliver(self.request(
            "run-b",
            parent_run_id="run-a",
            parent_delivery_task_id=first.delivery_task_id,
        ))
        self.assertEqual(second.reused_stages, list(STAGE_ORDER))
        self.assertEqual(second.computed_stages, [])
        self.assertEqual(len(self.store.read_compute_events(BATCH_ID)), 3)
        self.assertEqual(second.run.parent_run_id, "run-a")
        self.assertEqual(second.run.parent_delivery_task_id,
                         first.delivery_task_id)

        for stage in STAGE_ORDER:
            record = self.store.get_stage_record(BATCH_ID, stage)
            self.assertEqual(record.run_id, "run-a")
            self.assertEqual(record.task_id, first.run.stages[stage]["task_id"])

    def test_crash_after_stage_two_then_resume(self) -> None:
        pipeline = SpecimenPipeline(state_root=self.state_root)
        with self.assertRaises(MachineRestartedError):
            pipeline.deliver(self.request(
                "run-crash", crash_after=STAGE_SAMPLE_RECOGNIZE
            ))

        crashed = self.store.get_run("run-crash")
        self.assertIsNotNone(crashed)
        self.assertEqual(crashed.status, "interrupted")
        self.assertEqual(crashed.crash_after, STAGE_SAMPLE_RECOGNIZE)
        self.assertIsNotNone(self.store.get_stage_record(BATCH_ID, STAGE_TRANSCODE))
        self.assertIsNotNone(
            self.store.get_stage_record(BATCH_ID, STAGE_SAMPLE_RECOGNIZE)
        )
        self.assertIsNone(
            self.store.get_stage_record(BATCH_ID, STAGE_COLOR_INDEX)
        )
        self.assertEqual(
            sorted(self.event_stages("run-crash")),
            [STAGE_SAMPLE_RECOGNIZE, STAGE_TRANSCODE],
        )

        resumed = SpecimenPipeline(state_root=self.state_root)
        report = resumed.deliver(self.request(
            "run-resume",
            parent_run_id="run-crash",
            parent_delivery_task_id=crashed.delivery_task_id,
        ))
        actions = self.actions(report)
        self.assertEqual(actions[STAGE_TRANSCODE], "reuse")
        self.assertEqual(actions[STAGE_SAMPLE_RECOGNIZE], "reuse")
        self.assertEqual(actions[STAGE_COLOR_INDEX], "compute")
        self.assertEqual(self.event_stages("run-resume"), [STAGE_COLOR_INDEX])

        color_record = self.store.get_stage_record(BATCH_ID, STAGE_COLOR_INDEX)
        self.assertEqual(color_record.run_id, "run-resume")
        color_event = next(
            event for event in self.store.read_compute_events(BATCH_ID)
            if event["run_id"] == "run-resume" and event["stage"] == STAGE_COLOR_INDEX
        )
        self.assertEqual(color_record.task_id, color_event["task_id"])

    def test_sampling_config_change_recomputes_sample_and_color_only(self) -> None:
        pipeline = SpecimenPipeline(state_root=self.state_root)
        first = pipeline.deliver(self.request("run-rate50", sample_rate=0.5))
        self.assertEqual(first.computed_stages, list(STAGE_ORDER))

        changed = pipeline.deliver(self.request(
            "run-rate25",
            sample_rate=0.25,
            parent_run_id="run-rate50",
            parent_delivery_task_id=first.delivery_task_id,
        ))
        actions = self.actions(changed)
        reasons = self.reasons(changed)

        self.assertEqual(actions[STAGE_TRANSCODE], "reuse")
        self.assertEqual(actions[STAGE_SAMPLE_RECOGNIZE], "compute")
        self.assertEqual(actions[STAGE_COLOR_INDEX], "compute")
        self.assertIn("sample_rate", reasons[STAGE_SAMPLE_RECOGNIZE])
        self.assertEqual(
            changed.decision_for(STAGE_SAMPLE_RECOGNIZE).reason_code,
            "input_changed",
        )
        self.assertIn("upstream.sample_recognize", reasons[STAGE_COLOR_INDEX])

        latest_transcode = self.store.get_stage_record(BATCH_ID, STAGE_TRANSCODE)
        latest_sample = self.store.get_stage_record(BATCH_ID, STAGE_SAMPLE_RECOGNIZE)
        latest_color = self.store.get_stage_record(BATCH_ID, STAGE_COLOR_INDEX)
        self.assertEqual(latest_transcode.run_id, "run-rate50")
        self.assertEqual(latest_sample.run_id, "run-rate25")
        self.assertEqual(latest_sample.previous_run_id, "run-rate50")
        self.assertEqual(latest_color.run_id, "run-rate25")
        self.assertEqual(latest_color.previous_run_id, "run-rate50")

        self.assertEqual(len(self.store.stage_history(BATCH_ID, STAGE_TRANSCODE)), 1)
        self.assertEqual(len(self.store.stage_history(BATCH_ID, STAGE_SAMPLE_RECOGNIZE)), 2)
        self.assertEqual(len(self.store.stage_history(BATCH_ID, STAGE_COLOR_INDEX)), 2)

        self.assertEqual(
            latest_sample.validation["metrics"]["selected_count"], 3
        )
        old_sample = self.store.stage_history(BATCH_ID, STAGE_SAMPLE_RECOGNIZE)[0]
        self.assertEqual(old_sample.validation["metrics"]["selected_count"], 6)
        self.assertNotEqual(old_sample.output_digest, latest_sample.output_digest)
        self.assertEqual(
            sorted(self.event_stages("run-rate25")),
            [STAGE_COLOR_INDEX, STAGE_SAMPLE_RECOGNIZE],
        )

    def test_tampered_stage_output_forces_only_that_stage_to_recompute(self) -> None:
        pipeline = SpecimenPipeline(state_root=self.state_root)
        pipeline.deliver(self.request("run-ok"))

        index_file = (
            self.batch_dir / "artifacts" / "transcode" / ORIGINAL_INDEX_NAME
        )
        with open(index_file, "ab") as handle:
            handle.write(b"TAMPERED")

        report = pipeline.deliver(self.request("run-tamper"))
        actions = self.actions(report)
        self.assertEqual(actions[STAGE_TRANSCODE], "compute")
        self.assertEqual(
            report.decision_for(STAGE_TRANSCODE).reason_code, "output_invalid"
        )
        self.assertEqual(actions[STAGE_SAMPLE_RECOGNIZE], "reuse")
        self.assertEqual(actions[STAGE_COLOR_INDEX], "reuse")
        self.assertEqual(self.event_stages("run-tamper"), [STAGE_TRANSCODE])

        repaired = self.store.get_stage_record(BATCH_ID, STAGE_TRANSCODE)
        self.assertEqual(repaired.run_id, "run-tamper")
        self.assertTrue(repaired.output_valid)
        self.assertNotIn(b"TAMPERED", index_file.read_bytes())

    def test_missing_recognition_output_invalidates_sample_stage(self) -> None:
        pipeline = SpecimenPipeline(state_root=self.state_root)
        pipeline.deliver(self.request("run-ok2"))
        recognitions = (
            self.batch_dir / "artifacts" / "sample" / RECOGNITIONS_NAME
        )
        recognitions.unlink()

        report = pipeline.deliver(self.request("run-missing"))
        actions = self.actions(report)
        self.assertEqual(actions[STAGE_TRANSCODE], "reuse")
        self.assertEqual(actions[STAGE_SAMPLE_RECOGNIZE], "compute")
        self.assertEqual(
            report.decision_for(STAGE_SAMPLE_RECOGNIZE).reason_code,
            "output_invalid",
        )
        self.assertEqual(actions[STAGE_COLOR_INDEX], "reuse")
        self.assertEqual(self.event_stages("run-missing"), [STAGE_SAMPLE_RECOGNIZE])
        self.assertTrue(recognitions.exists())

    def test_changed_raw_input_invalidates_full_chain(self) -> None:
        pipeline = SpecimenPipeline(state_root=self.state_root)
        pipeline.deliver(self.request("run-raw1"))
        raw_file = self.batch_dir / "raw" / "IMG-0001.raw"
        with open(raw_file, "ab") as handle:
            handle.write(b"changed-source-bytes")

        report = pipeline.deliver(self.request("run-raw2"))
        actions = self.actions(report)
        self.assertEqual(actions[STAGE_TRANSCODE], "compute")
        self.assertEqual(actions[STAGE_SAMPLE_RECOGNIZE], "compute")
        self.assertEqual(actions[STAGE_COLOR_INDEX], "compute")
        transcode_reason = report.decision_for(STAGE_TRANSCODE).reason
        self.assertIn("input changed: raw/IMG-0001.raw", transcode_reason)
        self.assertEqual(
            sorted(self.event_stages("run-raw2")), sorted(STAGE_ORDER)
        )

    def test_records_are_optional(self) -> None:
        pipeline = SpecimenPipeline(state_root=None)
        request = DeliveryRequest(
            batch_dir=str(self.batch_dir),
            batch_id=BATCH_ID,
            run_id="run-no-records",
            state_root=None,
        )
        report = pipeline.deliver(request)
        self.assertEqual(report.computed_stages, list(STAGE_ORDER))
        self.assertEqual(report.run.status, "completed")
        # No state root configured: the pipeline must not create any record
        # directory and must still execute all three stages.
        self.assertFalse((self.tmp / "optional-state").exists())
        self.assertEqual(
            len(list((self.batch_dir / "artifacts").rglob("*.json"))), 4
        )
        for relative in (
            "transcode/original_index.json",
            "sample/selected.json",
            "sample/recognitions.json",
            "color/color_index.json",
        ):
            self.assertTrue(
                (self.batch_dir / "artifacts" / relative).is_file(), relative
            )

    def test_cli_query_json_and_crash_exit_code(self) -> None:
        pipeline = SpecimenPipeline(state_root=self.state_root)
        pipeline.deliver(self.request("run-cli"))

        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            rc = cli_main([
                "query", "--state-root", str(self.state_root),
                "--batch-id", BATCH_ID, "--json",
            ])
        self.assertEqual(rc, 0)
        lineage = json.loads(buffer.getvalue())
        self.assertEqual({run["run_id"] for run in lineage["runs"]}, {"run-cli"})
        self.assertIn("compute_events", lineage)

        rc_crash = cli_main([
            "delivery", "--state-root", str(self.state_root),
            "--batch-id", BATCH_ID, "--batch-dir", str(self.batch_dir),
            "--run-id", "run-cli-crash", "--crash-after", "sample_recognize",
        ])
        self.assertEqual(rc_crash, 137)
        crashed = self.store.get_run("run-cli-crash")
        self.assertEqual(crashed.status, "interrupted")

        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            rc_query = cli_main([
                "query", "--state-root", str(self.state_root),
                "--batch-id", BATCH_ID,
            ])
        self.assertEqual(rc_query, 0)
        self.assertIn("run-cli-crash", buffer.getvalue())
        self.assertIn("原图转码", buffer.getvalue())


if __name__ == "__main__":
    unittest.main(verbosity=2)
