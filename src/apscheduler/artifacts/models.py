from __future__ import annotations

import hashlib
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from ._exceptions import SnapshotMissingError


@dataclass(frozen=True, slots=True)
class ArtifactRef:
    # A re-parseable pointer to a named, versioned model material.
    #
    # The reference is deliberately self contained: it stores the logical
    # material name and the exact version pinned at planning time. It survives
    # serialization to/from a dict or the compact name:version text form, so a
    # planned job can always be parsed again even after the scheduler restarts
    # or newer versions have been published.

    name: str
    version: str

    def __post_init__(self) -> None:
        if not self.name or ":" in self.name:
            raise ValueError("artifact name must be non-empty and contain no ':'")
        if not self.version:
            raise ValueError("artifact version must be non-empty")

    @classmethod
    def parse(cls, value: str | ArtifactRef | dict[str, Any]) -> ArtifactRef:
        if isinstance(value, ArtifactRef):
            return value
        if isinstance(value, dict):
            return cls(name=str(value["name"]), version=str(value["version"]))

        text = str(value)
        if ":" not in text:
            raise ValueError(
                f"artifact reference {text!r} must use the 'name:version' form"
            )
        name, version = text.rsplit(":", 1)
        return cls(name=name, version=version)

    def to_dict(self) -> dict[str, str]:
        return {"name": self.name, "version": self.version}

    def __str__(self) -> str:
        return f"{self.name}:{self.version}"


@dataclass(frozen=True, slots=True)
class ArtifactSnapshot:
    # An immutable copy of a model material captured at planning time.
    #
    # The snapshot records the pinned ArtifactRef, the original source file, the
    # local copy that jobs actually open and a checksum/size so that external
    # tampering is detectable. Snapshots are the unit of retention: they stay
    # alive while any pending/running job or unexpired result points at them.

    snapshot_id: str
    ref: ArtifactRef
    source_path: str
    snapshot_path: str
    checksum: str
    size: int
    created_at: datetime

    @classmethod
    def create(
        cls,
        snapshot_id: str,
        ref: ArtifactRef,
        source_path: Path,
        snapshot_path: Path,
        *,
        created_at: datetime | None = None,
    ) -> ArtifactSnapshot:
        data = snapshot_path.read_bytes()
        checksum = hashlib.sha256(data).hexdigest()
        return cls(
            snapshot_id=snapshot_id,
            ref=ref,
            source_path=str(source_path),
            snapshot_path=str(snapshot_path),
            checksum=checksum,
            size=len(data),
            created_at=(created_at or datetime.now(UTC)).astimezone(UTC),
        )

    def exists(self) -> bool:
        return Path(self.snapshot_path).is_file()

    def verify(self) -> None:
        # Raise SnapshotMissingError if the copy is gone or corrupt.
        path = Path(self.snapshot_path)
        if not path.is_file():
            raise SnapshotMissingError(
                self.snapshot_id, self.ref.name, self.ref.version, self.snapshot_path
            )

        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        if digest != self.checksum:
            raise SnapshotMissingError(
                self.snapshot_id,
                self.ref.name,
                self.ref.version,
                self.snapshot_path,
            )

    def to_dict(self) -> dict[str, Any]:
        payload = asdict(self)
        payload["ref"] = self.ref.to_dict()
        payload["created_at"] = self.created_at.isoformat()
        return payload

    @classmethod
    def from_dict(cls, payload: dict[str, Any]) -> ArtifactSnapshot:
        return cls(
            snapshot_id=payload["snapshot_id"],
            ref=ArtifactRef.parse(payload["ref"]),
            source_path=payload["source_path"],
            snapshot_path=payload["snapshot_path"],
            checksum=payload["checksum"],
            size=payload["size"],
            created_at=datetime.fromisoformat(payload["created_at"]),
        )


class ArtifactHandle:
    # Runtime handle handed to an acquired job.
    #
    # Reads always go through the immutable snapshot copy, never through the
    # mutable source file, so publishing v2 cannot change what a v1 job
    # observes. A missing backing file produces SnapshotMissingError carrying
    # the pinned version, which the worker turns into a version-aware failure.

    def __init__(self, snapshot: ArtifactSnapshot):
        self._snapshot = snapshot

    @property
    def ref(self) -> ArtifactRef:
        return self._snapshot.ref

    @property
    def snapshot_id(self) -> str:
        return self._snapshot.snapshot_id

    @property
    def path(self) -> Path:
        # Path of the snapshot copy, validating that it still exists.
        self._snapshot.verify()
        return Path(self._snapshot.snapshot_path)

    def read_bytes(self) -> bytes:
        self._snapshot.verify()
        return Path(self._snapshot.snapshot_path).read_bytes()

    def read_text(self, encoding: str = "utf-8") -> str:
        return self.read_bytes().decode(encoding)

    def open(self, mode: str = "rb"):
        self._snapshot.verify()
        return Path(self._snapshot.snapshot_path).open(mode)
