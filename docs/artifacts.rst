Versioned model material snapshots
==================================

Some deployments store a model volume (or any other parameter material) on a
local file system and update it in place. A job queued on Monday against
version ``v1`` must still open ``v1`` on Wednesday, even though the source
file has been replaced by ``v2``. The :mod:`apscheduler.artifacts` package
solves this by pinning every planned job to an immutable snapshot.

Concepts
--------

* :class:`~apscheduler.artifacts.ArtifactRef` is a re-parseable pointer of the
  form ``name:version``. It is stored with the job and can be serialized to a
  plain dict or text, so a restarted process can resolve it again.
* :class:`~apscheduler.artifacts.ArtifactSnapshot` is a private copy of the
  material taken at planning time, including a SHA-256 checksum. Jobs only
  ever read their snapshot, never the mutable published file.
* :class:`~apscheduler.artifacts.LocalSnapshotStore` publishes versions,
  materializes snapshots in a local directory and keeps a JSON registry that
  survives process restarts.
* :class:`~apscheduler.artifacts.SnapshotManager` binds snapshots to jobs and
  enforces the lifecycle rules below.

Lifecycle rules
---------------

* Planning a job resolves the current version (for example ``v1``) and pins
  the new snapshot to that job. Publishing ``v2`` later never changes an
  existing job's reference.
* Retries re-enter the queue with the *same* snapshot id; they never resolve
  the latest version again.
* Replacing a plan is the only operation that adopts the current version,
  because it creates a brand new job and snapshot.
* A claimed job that loses its worker can be acquired again after the lease
  expires. A restarted manager rebuilds its full state from the on-disk
  journal and registry, and takes the job over still pinned to ``v1``.
* If external cleanup deletes a snapshot file before the job can use it, the
  next acquisition attempt fails the job with a version-aware
  :class:`~apscheduler.artifacts.SnapshotMissingError` reason instead of a
  generic file error.
* Garbage collection keeps a snapshot while any referencing job is pending or
  running, or while a finished job is still inside its result retention
  window. Snapshots whose files are already gone have their metadata retired
  immediately.

Example
-------

A complete, deterministic walkthrough lives in
``examples/artifacts/snapshot_demo.py``. The essential API is::

    from datetime import timedelta

    from apscheduler.artifacts import LocalSnapshotStore, SnapshotManager

    store = LocalSnapshotStore('/var/lib/forecast/snapshots')
    manager = SnapshotManager(store)

    store.publish('forecast-model', 'v1', '/models/model_v1.bin')
    job = manager.plan_job(
        'job-1', 'plan-monday', 'forecast-model',
        result_retention=timedelta(days=7),
    )
    acquired = manager.acquire_job('worker-a')
    handle = manager.open_material(acquired.job_id)
    handle.read_bytes()  # always the v1 snapshot copy

    store.publish('forecast-model', 'v2', '/models/model_v2.bin')
    manager.replace_plan(
        'plan-monday', new_plan_id='plan-wednesday',
        material='forecast-model', job_id='job-2',
    )  # job-2 adopts v2; job-1 stays on v1

    manager.garbage_collect()
