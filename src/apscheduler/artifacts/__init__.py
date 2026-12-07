"""Versioned snapshot handling for local model/parameter materials.

A forecasting center stores the model volume of a fitting task on the local
file system. When the planned parameters are updated (for example from v1 to
v2), jobs that were already queued or running must keep using the version
they were planned against. This package provides:

* ArtifactRef - a re-parseable pointer to a named, versioned material.
* ArtifactSnapshot - an immutable copy captured at job planning time.
* LocalSnapshotStore - directory based store and garbage collection unit.
* SnapshotManager - lifecycle coordinator across restarts, retries and the
  result retention window.
"""

from __future__ import annotations

from ._exceptions import (
    ArtifactAlreadyExistsError,
    ArtifactError,
    ArtifactNotFoundError,
    SnapshotConsumedError,
    SnapshotMissingError,
)
from .manager import ArtifactJob, JobState, SnapshotManager
from .models import ArtifactHandle, ArtifactRef, ArtifactSnapshot
from .store import LocalSnapshotStore

__all__ = [
    "ArtifactAlreadyExistsError",
    "ArtifactError",
    "ArtifactHandle",
    "ArtifactJob",
    "ArtifactNotFoundError",
    "ArtifactRef",
    "ArtifactSnapshot",
    "JobState",
    "LocalSnapshotStore",
    "SnapshotConsumedError",
    "SnapshotManager",
    "SnapshotMissingError",
]
