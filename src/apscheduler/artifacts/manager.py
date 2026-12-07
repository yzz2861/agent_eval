from __future__ import annotations

import json
import os
import tempfile
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from pathlib import Path
from typing import Any

from ._exceptions import SnapshotMissingError
from .models import ArtifactHandle, ArtifactRef
from .store import LocalSnapshotStore


class JobState(StrEnum):
    pending = "pending"
    running = "running"
    succeeded = "succeeded"
    failed = "failed"


@dataclass(slots=True)
class ArtifactJob:
    # A queued fitting job plus the parameter-material reference captured when
    # the job was planned. The ref is re-parseable text/dict data, and the
    # snapshot id pins the exact immutable copy this job (and every retry of
    # it) is allowed to open.

    job_id: str
    plan_id: str
    ref: ArtifactRef
    snapshot_id: str
    state: JobState = JobState.pending
    acquired_by: str | None = None
    acquired_until: datetime | None = None
    attempts: int = 0
    created_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    finished_at: datetime | None = None
    result_expiration: timedelta = timedelta()
    outcome_reason: str | None = None

    @property
    def expires_at(self) -> datetime | None:
        if self.finished_at is None:
            return None
        return self.finished_at + self.result_expiration

    def is_terminal(self) -> bool:
        return self.state in (JobState.succeeded, JobState.failed)

    def to_dict(self) -> dict[str, Any]:
        payload = asdict(self)
        payload["ref"] = self.ref.to_dict()
        payload["state"] = self.state.value
        payload["created_at"] = self.created_at.isoformat()
        payload["acquired_until"] = (
            self.acquired_until.isoformat() if self.acquired_until else None
        )
        payload["finished_at"] = (
            self.finished_at.isoformat() if self.finished_at else None
        )
        payload["result_expiration"] = self.result_expiration.total_seconds()
        return payload

    @classmethod
    def from_dict(cls, payload: dict[str, Any]) -> ArtifactJob:
        data = dict(payload)
        data["ref"] = ArtifactRef.parse(payload["ref"])
        data["state"] = JobState(payload["state"])
        data["created_at"] = datetime.fromisoformat(payload["created_at"])
        acquired_until = payload.get("acquired_until")
        data["acquired_until"] = (
            datetime.fromisoformat(acquired_until) if acquired_until else None
        )
        finished_at = payload.get("finished_at")
        data["finished_at"] = (
            datetime.fromisoformat(finished_at) if finished_at else None
        )
        data["result_expiration"] = timedelta(
            seconds=float(payload.get("result_expiration", 0.0))
        )
        return cls(**data)


class SnapshotManager:
    # Coordinates snapshots and the jobs/results that retain them.
    #
    # Retention rule: a snapshot is kept while at least one referencing job is
    # still pending/running, or a finished job's result retention window has
    # not elapsed. Retries always reuse the original snapshot; only replacing
    # the plan creates a new job against the current version.

    def __init__(
        self,
        store: LocalSnapshotStore | str | Path,
        *,
        lease_duration: timedelta = timedelta(seconds=30),
        journal_name: str = "jobs.json",
    ):
        self.store = (
            store
            if isinstance(store, LocalSnapshotStore)
            else LocalSnapshotStore(store)
        )
        self.lease_duration = lease_duration
        self._journal_path = self.store.root / journal_name
        self._jobs: dict[str, ArtifactJob] = {}
        self._plans: dict[str, dict[str, Any]] = {}
        self._load()

    def _load(self) -> None:
        if not self._journal_path.is_file():
            return
        with self._journal_path.open("r", encoding="utf-8") as fh:
            payload = json.load(fh)
        self._jobs = {
            item["job_id"]: ArtifactJob.from_dict(item)
            for item in payload.get("jobs", [])
        }
        self._plans = payload.get("plans", {})

    def _save(self) -> None:
        payload = {
            "jobs": [job.to_dict() for job in self._jobs.values()],
            "plans": self._plans,
        }
        fd, tmp_name = tempfile.mkstemp(dir=self._journal_path.parent, suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(payload, fh, indent=2, sort_keys=True)
            os.replace(tmp_name, self._journal_path)
        except BaseException:
            Path(tmp_name).unlink(missing_ok=True)
            raise

    def plan_job(
        self,
        job_id: str,
        plan_id: str,
        material: str,
        *,
        version: str | None = None,
        result_retention: timedelta = timedelta(),
    ) -> ArtifactJob:
        # Pin whatever version is current at planning time (e.g. v1 on Monday),
        # materialize an immutable snapshot and bind the job to it.
        ref = self.store.resolve_ref(material, version)
        snapshot = self.store.create_snapshot(ref)
        job = ArtifactJob(
            job_id=job_id,
            plan_id=plan_id,
            ref=ref,
            snapshot_id=snapshot.snapshot_id,
            result_expiration=result_retention,
        )
        self._jobs[job_id] = job
        self._plans.setdefault(plan_id, {"material": material, "job_ids": []})
        self._plans[plan_id]["job_ids"].append(job_id)
        self._save()
        return job

    def replace_plan(
        self,
        plan_id: str,
        *,
        new_plan_id: str,
        material: str,
        job_id: str,
        result_retention: timedelta = timedelta(),
    ) -> ArtifactJob:
        # A replacement plan is the only path that adopts a newly published
        # version. Existing jobs keep their old snapshot untouched.
        if plan_id not in self._plans:
            raise KeyError(f"unknown plan {plan_id!r}")
        return self.plan_job(
            job_id=job_id,
            plan_id=new_plan_id,
            material=material,
            result_retention=result_retention,
        )

    def acquire_job(
        self,
        worker_id: str,
        *,
        job_id: str | None = None,
        now: datetime | None = None,
    ) -> ArtifactJob | None:
        moment = (now or datetime.now(UTC)).astimezone(UTC)
        for job in self._jobs.values():
            if job_id is not None and job.job_id != job_id:
                continue
            if job.state is not JobState.pending:
                continue
            if job.acquired_by and job.acquired_until and job.acquired_until > moment:
                continue
            try:
                self.store.require_snapshot_file(job.snapshot_id)
            except SnapshotMissingError as exc:
                # External cleanup removed the file: end the job with a clear
                # version reason instead of handing out a broken handle.
                self._finish_with_missing_snapshot(job, exc, moment)
                continue
            job.state = JobState.running
            job.acquired_by = worker_id
            job.acquired_until = moment + self.lease_duration
            job.attempts += 1
            self._save()
            return job
        return None

    def open_material(self, job_id: str) -> ArtifactHandle:
        job = self._jobs[job_id]
        return self.store.open_snapshot(job.snapshot_id)

    def heartbeat(self, job_id: str, *, now: datetime | None = None) -> None:
        moment = (now or datetime.now(UTC)).astimezone(UTC)
        job = self._jobs[job_id]
        job.acquired_until = moment + self.lease_duration
        self._save()

    def release_job(
        self,
        job_id: str,
        *,
        interrupted: bool = False,
        now: datetime | None = None,
    ) -> None:
        # A crash leaves the lease on disk but expired, so a restarted retainer
        # can acquire the same job again.
        moment = (now or datetime.now(UTC)).astimezone(UTC)
        job = self._jobs[job_id]
        if interrupted:
            job.state = JobState.pending
            job.acquired_until = moment
        else:
            job.acquired_by = None
            job.acquired_until = None
        self._save()

    def retry_job(self, job_id: str) -> ArtifactJob:
        # Retries re-enter the pending queue but keep the original snapshot;
        # they must never resolve the latest version again.
        job = self._jobs[job_id]
        job.state = JobState.pending
        job.acquired_by = None
        job.acquired_until = None
        self._save()
        return job

    def complete_job(self, job_id: str, *, now: datetime | None = None) -> ArtifactJob:
        moment = (now or datetime.now(UTC)).astimezone(UTC)
        job = self._jobs[job_id]
        self.store.require_snapshot_file(job.snapshot_id)
        job.state = JobState.succeeded
        job.finished_at = moment
        job.acquired_by = None
        job.acquired_until = None
        self._save()
        return job

    def fail_job(
        self,
        job_id: str,
        reason: str,
        *,
        now: datetime | None = None,
    ) -> ArtifactJob:
        moment = (now or datetime.now(UTC)).astimezone(UTC)
        job = self._jobs[job_id]
        job.state = JobState.failed
        job.finished_at = moment
        job.outcome_reason = reason
        job.acquired_by = None
        job.acquired_until = None
        self._save()
        return job

    def _finish_with_missing_snapshot(
        self, job: ArtifactJob, exc: SnapshotMissingError, moment: datetime
    ) -> None:
        job.state = JobState.failed
        job.finished_at = moment
        job.outcome_reason = (
            f"model material {exc.name!r} version {exc.version!r} unavailable: "
            f"snapshot {exc.snapshot_id} was removed by external cleanup "
            f"({exc.path})"
        )
        job.acquired_by = None
        job.acquired_until = None
        self._save()

    def get_job(self, job_id: str) -> ArtifactJob:
        return self._jobs[job_id]

    def jobs(self) -> list[ArtifactJob]:
        return list(self._jobs.values())

    def _snapshot_is_retained(self, snapshot_id: str, *, now: datetime) -> bool:
        for job in self._jobs.values():
            if job.snapshot_id != snapshot_id:
                continue
            if not job.is_terminal():
                return True
            expires_at = job.expires_at
            if expires_at is not None and expires_at > now:
                return True
        return False

    def garbage_collect(self, *, now: datetime | None = None) -> list[str]:
        # Delete only snapshots with no live job and no unexpired result.
        moment = (now or datetime.now(UTC)).astimezone(UTC)
        removed: list[str] = []
        for snapshot_id in self.store.all_snapshot_ids():
            snapshot = self.store.get_snapshot(snapshot_id)
            if not snapshot.exists():
                # External cleanup already removed the file; retire the
                # metadata regardless of the nominal retention window.
                if self.store.delete_snapshot(snapshot_id):
                    removed.append(snapshot_id)
                continue
            if not self._snapshot_is_retained(snapshot_id, now=moment):
                if self.store.delete_snapshot(snapshot_id):
                    removed.append(snapshot_id)
        return removed

    def retained_snapshot_ids(self, *, now: datetime | None = None) -> set[str]:
        moment = (now or datetime.now(UTC)).astimezone(UTC)
        return {
            snapshot_id
            for snapshot_id in self.store.all_snapshot_ids()
            if self.store.get_snapshot(snapshot_id).exists()
            and self._snapshot_is_retained(snapshot_id, now=moment)
        }
