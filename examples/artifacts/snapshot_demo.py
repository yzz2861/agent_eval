#!/usr/bin/env python3
"""End-to-end demo of versioned model-material snapshots.

Scenario (forecasting center requirements):

1. Monday: the fitting plan is published against model volume v1 and a job is
   queued. The job stores a re-parseable material reference plus an immutable
   snapshot, never a live pointer to the source file.
2. The v1 job is claimed by worker A and then the worker crashes.
3. Wednesday: v2 parameters are published; a replacement plan queues a new job
   which successfully adopts v2 while the interrupted v1 job stays on v1.
4. The retainer process restarts, rebuilds every reference from disk and takes
   over the interrupted v1 job. Retries reuse the same original snapshot.
5. If external cleanup deletes a snapshot file first, the job ends failed with
   an explicit version reason. Garbage collection only removes snapshots with
   no pending/running job and no unexpired result.
"""

from __future__ import annotations

import shutil
import tempfile
from datetime import UTC, datetime, timedelta
from pathlib import Path

from apscheduler.artifacts import (
    JobState,
    LocalSnapshotStore,
    SnapshotConsumedError,
    SnapshotManager,
)


def banner(title: str) -> None:
    print(f"\n=== {title} ===")


def main() -> None:
    workdir = Path(tempfile.mkdtemp(prefix="artifact-demo-"))
    print(f"working directory: {workdir}")
    try:
        store = LocalSnapshotStore(workdir / "store")
        manager = SnapshotManager(store, lease_duration=timedelta(seconds=30))

        monday = datetime(2026, 12, 7, 9, 0, tzinfo=UTC)
        monday_noon = monday + timedelta(hours=3)
        wednesday = monday + timedelta(days=2)
        thursday = monday + timedelta(days=3)
        t0 = thursday + timedelta(hours=1)
        t1 = t0 + timedelta(days=8)

        banner("Monday: publish v1 and plan the fitting job")
        v1_source = workdir / "model_v1.bin"
        v1_source.write_text("forecast parameters version 1", encoding="utf-8")
        store.publish("forecast-model", "v1", v1_source)
        monday_job = manager.plan_job(
            "job-monday",
            "plan-2026-w49",
            "forecast-model",
            result_retention=timedelta(days=7),
        )
        print(f"planned {monday_job.job_id} -> {monday_job.ref}")
        print(f"pinned snapshot: {monday_job.snapshot_id}")
        print("re-parseable ref payload:", monday_job.ref.to_dict())

        banner("Worker A claims the v1 job and then crashes")
        claimed = manager.acquire_job("worker-a", now=monday_noon)
        assert claimed is not None
        handle = manager.open_material(claimed.job_id)
        print(f"{claimed.acquired_by} reads: {handle.read_text()!r}")
        manager.release_job("job-monday", interrupted=True, now=monday_noon)
        print("worker-a crashed; the expired lease is left on disk")

        banner("Wednesday: publish v2 and a replacement plan")
        v2_source = workdir / "model_v2.bin"
        v2_source.write_text("forecast parameters version 2", encoding="utf-8")
        store.publish("forecast-model", "v2", v2_source)
        wednesday_job = manager.replace_plan(
            "plan-2026-w49",
            new_plan_id="plan-2026-w50",
            material="forecast-model",
            job_id="job-wednesday",
            result_retention=timedelta(days=7),
        )
        print(f"replacement job -> {wednesday_job.ref}")
        v2_claim = manager.acquire_job(
            "worker-c", job_id="job-wednesday", now=wednesday
        )
        assert v2_claim is not None
        print("v2 job reads:", repr(manager.open_material(v2_claim.job_id).read_text()))
        manager.complete_job("job-wednesday", now=wednesday)
        print("v2 job published successfully")

        banner("Retainer restarts and takes over the interrupted v1 job")
        # A brand new manager instance models a separate retainer process that
        # only has the on-disk registry and journal to work with.
        manager = SnapshotManager(store, lease_duration=timedelta(seconds=30))
        recovered = manager.acquire_job("retainer-b", job_id="job-monday", now=thursday)
        assert recovered is not None
        print(f"reclaimed job: {recovered.job_id}, attempt #{recovered.attempts}")
        print(f"still pinned to: {recovered.ref}")
        print(
            "v1 snapshot content:",
            repr(manager.open_material(recovered.job_id).read_text()),
        )
        manager.complete_job("job-monday", now=thursday)
        print("recovered v1 job finished using its original snapshot")

        banner("A retry always reuses the original snapshot")
        retry_job = manager.plan_job(
            "job-retry",
            "plan-retry",
            "forecast-model",
            result_retention=timedelta(days=7),
        )
        pinned_snapshot = retry_job.snapshot_id
        manager.acquire_job("worker-d", now=thursday)
        manager.release_job("job-retry", interrupted=True, now=thursday)
        manager.retry_job("job-retry")
        retried = manager.acquire_job("worker-d", now=thursday)
        assert retried is not None and retried.snapshot_id == pinned_snapshot
        print(f"snapshot before crash: {pinned_snapshot}")
        print(f"snapshot after retry:  {retried.snapshot_id}")
        manager.complete_job("job-retry", now=thursday)

        banner("External cleanup removes a snapshot file before acquisition")
        victim = manager.plan_job("job-victim", "plan-victim", "forecast-model")
        snapshot_path = Path(store.get_snapshot(victim.snapshot_id).snapshot_path)
        snapshot_path.unlink()
        print(f"external cleanup deleted {snapshot_path.name}")
        picked = manager.acquire_job("worker-e", now=thursday)
        assert picked is None
        failed = manager.get_job("job-victim")
        print(f"job state: {failed.state.value}")
        print(f"outcome reason: {failed.outcome_reason}")
        assert failed.state is JobState.failed

        banner("Garbage collection follows job and result retention")
        retained_at_t0 = manager.retained_snapshot_ids(now=t0)
        collected_at_t0 = manager.garbage_collect(now=t0)
        healthy_snapshots = {
            job.snapshot_id
            for job in manager.jobs()
            if store.snapshot_exists(job.snapshot_id)
        }
        print(f"healthy snapshots retained at t0: {sorted(healthy_snapshots)}")
        print(f"collected at t0: {collected_at_t0}")
        assert healthy_snapshots == retained_at_t0
        assert collected_at_t0 == [victim.snapshot_id]

        collected_at_t1 = manager.garbage_collect(now=t1)
        print(f"collected after retention windows elapse: {len(collected_at_t1)}")
        print(f"remaining retained snapshots: {manager.retained_snapshot_ids(now=t1)}")
        assert manager.retained_snapshot_ids(now=t1) == set()

        banner("Reading a retired snapshot raises a version-aware error")
        try:
            store.open_snapshot(victim.snapshot_id)
        except SnapshotConsumedError as exc:
            print(f"{type(exc).__name__}: {exc}")

        print("\nDemo completed successfully.")
    finally:
        shutil.rmtree(workdir, ignore_errors=True)


if __name__ == "__main__":
    main()
