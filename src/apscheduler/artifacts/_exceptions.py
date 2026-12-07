from __future__ import annotations


class ArtifactError(Exception):
    """Base class for model material / snapshot related failures."""


class ArtifactNotFoundError(ArtifactError, LookupError):
    """Raised when no published version exists for a material name."""

    def __init__(self, name: str, version: str | None = None):
        target = f"{name}:{version}" if version is not None else name
        super().__init__(f"No published model material found for {target!r}")
        self.name = name
        self.version = version


class ArtifactAlreadyExistsError(ArtifactError):
    """Raised when a material version is published a second time."""

    def __init__(self, name: str, version: str):
        super().__init__(f"Model material {name!r} already has version {version!r}")
        self.name = name
        self.version = version


class SnapshotMissingError(ArtifactError):
    """Raised when a pinned snapshot's backing file has been removed externally.

    The message always carries the snapshot identifier and the material version
    so that a job can be finished with an explicit *version reason* instead of a
    generic ``FileNotFoundError``.
    """

    def __init__(self, snapshot_id: str, name: str, version: str, path: str):
        super().__init__(
            f"snapshot {snapshot_id} of {name!r} version {version!r} is missing "
            f"on disk ({path}); the local model file was removed by external "
            "cleanup before the job could use it"
        )
        self.snapshot_id = snapshot_id
        self.name = name
        self.version = version
        self.path = path


class SnapshotConsumedError(ArtifactError):
    """Raised when a retired snapshot is asked to serve another job."""

    def __init__(self, snapshot_id: str):
        super().__init__(f"snapshot {snapshot_id!r} has been garbage collected")
        self.snapshot_id = snapshot_id
