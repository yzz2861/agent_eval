from __future__ import annotations

import tempfile
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path

from apscheduler.artifacts import (
    ArtifactAlreadyExistsError,
    ArtifactNotFoundError,
    ArtifactRef,
    JobState,
    LocalSnapshotStore,
    SnapshotConsumedError,
    SnapshotManager,
    SnapshotMissingError,
)


class ArtifactTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_path = Path(self._tmp.name)
        self.store = LocalSnapshotStore(self.tmp_path / "snapshot_store")
        self.manager = SnapshotManager(self.store, lease_duration=timedelta(minutes=5))

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def publish(self, version: str) -> Path:
        source = self.tmp_path / f"model-{version}.bin"
        source.write_text(f"parameters {version}", encoding="utf-8")
        self.store.publish("forecast-model", version, source)
        return source


class TestArtifactRef(ArtifactTestCase):
    def test_round_trip_text_and_dict(self) -> None:
        ref = ArtifactRef("forecast-model", "v1")
        self.assertEqual(str(ref), "forecast-model:v1")
        self.assertEqual(ArtifactRef.parse(str(ref)), ref)
        self.assertEqual(ArtifactRef.parse(ref.to_dict()), ref)
        self.assertIs(ArtifactRef.parse(ref), ref)

    def test_parse_rejects_malformed_text(self) -> None:
        with self.assertRaises(ValueError):
            ArtifactRef.parse("forecast-model")

    def test_name_cannot_contain_separator(self) -> None:
        with self.assertRaises(ValueError):
            ArtifactRef("a:b", "v1")


class TestLocalSnapshotStore(ArtifactTestCase):
    def test_publish_and_latest_version(self) -> None:
        self.publish("v1")
        self.publish("v2")
        self.assertEqual(self.store.latest_version("forecast-model"), "v2")
        self.assertEqual(self.store.resolve_ref("forecast-model").version, "v2")
        self.assertEqual(self.store.resolve_ref("forecast-model", "v1").version, "v1")

    def test_duplicate_publication_rejected(self) -> None:
        source = self.publish("v1")
        with self.assertRaises(ArtifactAlreadyExistsError):
            self.store.publish("forecast-model", "v1", source)

    def test_publish_missing_source(self) -> None:
        with self.assertRaises(ArtifactNotFoundError):
            self.store.publish("forecast-model", "v1", "/no/such/file")

    def test_resolve_unknown_material(self) -> None:
        with self.assertRaises(ArtifactNotFoundError):
            self.store.resolve_ref("missing-model")

    def test_snapshot_is_independent_copy(self) -> None:
        source = self.publish("v1")
        ref = self.store.resolve_ref("forecast-model")
        snapshot = self.store.create_snapshot(ref)
        handle = self.store.open_snapshot(snapshot.snapshot_id)
        self.assertEqual(handle.read_text(), "parameters v1")

        # Mutating the published source must not affect the immutable copy.
        source.write_text("tampered parameters", encoding="utf-8")
        self.assertEqual(handle.read_text(), "parameters v1")

        # A brand new store re-parses the registry from disk.
        reopened = LocalSnapshotStore(self.store.root)
        again = reopened.open_snapshot(snapshot.snapshot_id)
        self.assertEqual(again.read_text(), "parameters v1")

    def test_missing_snapshot_file_raises_version_reason(self) -> None:
        self.publish("v1")
        snapshot = self.store.create_snapshot(self.store.resolve_ref("forecast-model"))
        Path(snapshot.snapshot_path).unlink()
        with self.assertRaises(SnapshotMissingError) as ctx:
            self.store.open_snapshot(snapshot.snapshot_id)
        self.assertEqual(ctx.exception.version, "v1")
        self.assertEqual(ctx.exception.name, "forecast-model")


class TestSnapshotManager(ArtifactTestCase):
    def test_planned_job_pins_current_version(self) -> None:
        self.publish("v1")
        job = self.manager.plan_job("job-1", "plan-monday", "forecast-model")
        self.assertEqual(job.ref, ArtifactRef("forecast-model", "v1"))
        self.assertEqual(
            self.manager.open_material("job-1").read_text(), "parameters v1"
        )

    def test_v2_publication_keeps_old_job_on_v1(self) -> None:
        self.publish("v1")
        old_job = self.manager.plan_job("job-v1", "plan-monday", "forecast-model")
        old_snapshot = old_job.snapshot_id

        self.publish("v2")
        new_job = self.manager.plan_job("job-v2", "plan-wednesday", "forecast-model")

        self.assertEqual(old_job.ref.version, "v1")
        self.assertEqual(new_job.ref.version, "v2")
        self.assertNotEqual(old_job.snapshot_id, new_job.snapshot_id)
        self.assertEqual(
            self.manager.open_material("job-v1").read_text(), "parameters v1"
        )
        self.assertEqual(
            self.manager.open_material("job-v2").read_text(), "parameters v2"
        )
        self.assertIn(old_snapshot, self.store.all_snapshot_ids())

    def test_retry_reuses_original_snapshot(self) -> None:
        self.publish("v1")
        job = self.manager.plan_job("job-retry", "plan-a", "forecast-model")
        pinned_snapshot = job.snapshot_id
        acquired = self.manager.acquire_job("worker-1")
        self.assertIsNotNone(acquired)
        self.assertEqual(acquired.job_id, "job-retry")
        self.manager.release_job("job-retry", interrupted=True)

        # v2 arrives while the v1 job is waiting in the queue again.
        self.publish("v2")
        self.manager.retry_job("job-retry")
        retried = self.manager.acquire_job("worker-1")

        self.assertIsNotNone(retried)
        self.assertEqual(retried.snapshot_id, pinned_snapshot)
        self.assertEqual(retried.ref.version, "v1")
        self.assertEqual(
            self.manager.open_material("job-retry").read_text(), "parameters v1"
        )

    def test_replace_plan_adopts_new_version(self) -> None:
        self.publish("v1")
        old_job = self.manager.plan_job("job-old", "plan-a", "forecast-model")
        self.publish("v2")
        replacement = self.manager.replace_plan(
            "plan-a",
            new_plan_id="plan-b",
            material="forecast-model",
            job_id="job-new",
        )
        self.assertEqual(replacement.ref.version, "v2")
        self.assertEqual(old_job.ref.version, "v1")
        self.assertNotEqual(replacement.snapshot_id, old_job.snapshot_id)

    def test_interrupted_job_is_acquired_by_restarted_retainer(self) -> None:
        self.publish("v1")
        self.manager.plan_job("job-1", "plan-a", "forecast-model")
        first = self.manager.acquire_job("worker-a")
        self.assertIsNotNone(first)
        self.assertEqual(first.state, JobState.running)

        # Abrupt crash: the lease is left on disk but expired. A separate
        # retainer process rebuilds state from the journal and registry only.
        self.manager.release_job("job-1", interrupted=True)
        restarted = SnapshotManager(self.store)
        recovered = restarted.acquire_job("worker-b")

        self.assertIsNotNone(recovered)
        self.assertEqual(recovered.job_id, "job-1")
        self.assertEqual(recovered.acquired_by, "worker-b")
        self.assertEqual(recovered.attempts, 2)
        self.assertEqual(recovered.ref.version, "v1")
        self.assertEqual(restarted.open_material("job-1").read_text(), "parameters v1")

    def test_external_cleanup_fails_job_with_version_reason(self) -> None:
        self.publish("v1")
        job = self.manager.plan_job("job-orphan", "plan-a", "forecast-model")
        Path(self.store.get_snapshot(job.snapshot_id).snapshot_path).unlink()

        self.assertIsNone(self.manager.acquire_job("worker-1"))
        failed = self.manager.get_job("job-orphan")
        self.assertEqual(failed.state, JobState.failed)
        self.assertIsNotNone(failed.outcome_reason)
        self.assertIn("v1", failed.outcome_reason)
        self.assertIn("external cleanup", failed.outcome_reason)

    def test_gc_keeps_pending_running_and_retained_results(self) -> None:
        self.publish("v1")
        pending = self.manager.plan_job("job-pending", "plan-a", "forecast-model")
        running = self.manager.plan_job(
            "job-running",
            "plan-a",
            "forecast-model",
            result_retention=timedelta(hours=1),
        )
        retained_result = self.manager.plan_job(
            "job-result",
            "plan-a",
            "forecast-model",
            result_retention=timedelta(hours=1),
        )
        expired_result = self.manager.plan_job(
            "job-expired",
            "plan-a",
            "forecast-model",
            result_retention=timedelta(minutes=1),
        )
        for _ in range(4):
            self.manager.acquire_job("worker-1")

        base = datetime(2026, 12, 8, 12, 0, tzinfo=UTC)
        self.manager.complete_job("job-result", now=base)
        self.manager.complete_job("job-expired", now=base)
        expired_job = self.manager.get_job("job-expired")
        expired_job.finished_at = base - timedelta(hours=2)
        self.manager._save()

        removed = self.manager.garbage_collect(now=base)
        retained = self.manager.retained_snapshot_ids(now=base)

        self.assertEqual(removed, [expired_result.snapshot_id])
        self.assertTrue(
            {
                pending.snapshot_id,
                running.snapshot_id,
                retained_result.snapshot_id,
            }
            <= retained
        )
        self.assertFalse(self.store.snapshot_exists(expired_result.snapshot_id))

    def test_gc_runs_after_result_window_elapses(self) -> None:
        self.publish("v1")
        job = self.manager.plan_job(
            "job-1",
            "plan-a",
            "forecast-model",
            result_retention=timedelta(hours=1),
        )
        self.manager.acquire_job("worker-1")
        base = datetime(2026, 12, 8, 12, 0, tzinfo=UTC)
        self.manager.complete_job("job-1", now=base)
        self.assertEqual(self.manager.garbage_collect(now=base), [])

        later = base + timedelta(hours=2)
        self.assertEqual(self.manager.garbage_collect(now=later), [job.snapshot_id])
        self.assertEqual(self.manager.retained_snapshot_ids(now=later), set())

    def test_journal_survives_restart_with_refs_parseable(self) -> None:
        self.publish("v1")
        job = self.manager.plan_job("job-1", "plan-a", "forecast-model")
        restarted = SnapshotManager(self.store)
        recovered = restarted.get_job("job-1")
        self.assertEqual(recovered.ref, ArtifactRef("forecast-model", "v1"))
        self.assertEqual(recovered.snapshot_id, job.snapshot_id)
        self.assertEqual(ArtifactRef.parse(recovered.to_dict()["ref"]).version, "v1")

    def test_gc_retires_metadata_of_externally_deleted_file(self) -> None:
        self.publish("v1")
        job = self.manager.plan_job(
            "job-1",
            "plan-a",
            "forecast-model",
            result_retention=timedelta(days=7),
        )
        self.manager.acquire_job("worker-1")
        self.manager.complete_job("job-1")
        Path(self.store.get_snapshot(job.snapshot_id).snapshot_path).unlink()

        removed = self.manager.garbage_collect()
        self.assertEqual(removed, [job.snapshot_id])
        self.assertNotIn(job.snapshot_id, self.store.all_snapshot_ids())
        with self.assertRaises(SnapshotConsumedError):
            self.store.open_snapshot(job.snapshot_id)


if __name__ == "__main__":
    unittest.main()
