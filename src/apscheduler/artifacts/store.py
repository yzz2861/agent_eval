from __future__ import annotations

import json
import os
import tempfile
import uuid
from pathlib import Path
from typing import Any

from ._exceptions import (
    ArtifactAlreadyExistsError,
    ArtifactNotFoundError,
    SnapshotConsumedError,
)
from .models import ArtifactHandle, ArtifactRef, ArtifactSnapshot


class LocalSnapshotStore:
    # Directory based store for model materials and their immutable snapshots.
    #
    # Layout:
    #   root/
    #     registry.json          # published versions + snapshot metadata
    #     materials/<name>/<version>
    #     snapshots/<name>/<version>/<snapshot_id>
    #
    # The store is synchronous and uses atomic file replacement plus an
    # on-disk JSON registry, so a new process (the restarted retainer) can
    # re-parse every reference and recover every snapshot without extra state.

    def __init__(self, root: str | Path):
        self.root = Path(root)
        self._materials_dir = self.root / "materials"
        self._snapshots_dir = self.root / "snapshots"
        self._registry_path = self.root / "registry.json"
        self.root.mkdir(parents=True, exist_ok=True)
        self._materials_dir.mkdir(parents=True, exist_ok=True)
        self._snapshots_dir.mkdir(parents=True, exist_ok=True)
        self._registry = self._load_registry()

    def _load_registry(self) -> dict[str, Any]:
        if self._registry_path.is_file():
            with self._registry_path.open("r", encoding="utf-8") as fh:
                return json.load(fh)
        return {"versions": {}, "snapshots": {}}

    def _save_registry(self) -> None:
        fd, tmp_name = tempfile.mkstemp(dir=self.root, suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(self._registry, fh, indent=2, sort_keys=True)
            os.replace(tmp_name, self._registry_path)
        except BaseException:
            Path(tmp_name).unlink(missing_ok=True)
            raise

    # -- publication -------------------------------------------------------

    def publish(self, name: str, version: str, source: str | Path) -> ArtifactRef:
        # Publish (or re-point the local copy of) a material version.
        source = Path(source)
        if not source.is_file():
            raise ArtifactNotFoundError(name, version)
        ref = ArtifactRef(name=name, version=version)
        key = str(ref)
        target = self._materials_dir / name / version
        if target.exists():
            raise ArtifactAlreadyExistsError(name, version)
        target.parent.mkdir(parents=True, exist_ok=True)
        self._atomic_copy(source, target)
        self._registry["versions"][key] = str(target)
        self._save_registry()
        return ref

    def latest_version(self, name: str) -> str:
        prefix = name + ":"
        versions = [
            key.split(":", 1)[1]
            for key in self._registry["versions"]
            if key.startswith(prefix)
        ]
        if not versions:
            raise ArtifactNotFoundError(name)
        # Version strings are ordered so 'v2' > 'v1'; callers may also pass an
        # explicit version to resolve_ref for absolute pinning.
        return sorted(versions)[-1]

    def resolve_ref(self, name: str, version: str | None = None) -> ArtifactRef:
        pinned = version or self.latest_version(name)
        ref = ArtifactRef(name=name, version=pinned)
        if str(ref) not in self._registry["versions"]:
            raise ArtifactNotFoundError(name, pinned)
        return ref

    def material_path(self, ref: ArtifactRef | str) -> Path:
        parsed = ArtifactRef.parse(ref)
        try:
            return Path(self._registry["versions"][str(parsed)])
        except KeyError:
            raise ArtifactNotFoundError(parsed.name, parsed.version) from None

    # -- snapshots ---------------------------------------------------------

    def create_snapshot(self, ref: ArtifactRef | str) -> ArtifactSnapshot:
        parsed = ArtifactRef.parse(ref)
        source = self.material_path(parsed)
        snapshot_id = uuid.uuid4().hex
        snapshot_path = self._snapshots_dir / parsed.name / parsed.version / snapshot_id
        snapshot_path.parent.mkdir(parents=True, exist_ok=True)
        self._atomic_copy(source, snapshot_path)
        snapshot = ArtifactSnapshot.create(
            snapshot_id=snapshot_id,
            ref=parsed,
            source_path=source,
            snapshot_path=snapshot_path,
        )
        self._registry["snapshots"][snapshot_id] = snapshot.to_dict()
        self._save_registry()
        return snapshot

    def get_snapshot(self, snapshot_id: str) -> ArtifactSnapshot:
        try:
            payload = self._registry["snapshots"][snapshot_id]
        except KeyError:
            raise SnapshotConsumedError(snapshot_id) from None
        return ArtifactSnapshot.from_dict(payload)

    def open_snapshot(self, snapshot_id: str) -> ArtifactHandle:
        # Verify before handing the handle out: external deletion of the file
        # fails here with the pinned version attached to the exception.
        snapshot = self.get_snapshot(snapshot_id)
        snapshot.verify()
        return ArtifactHandle(snapshot)

    def snapshot_exists(self, snapshot_id: str) -> bool:
        try:
            return self.get_snapshot(snapshot_id).exists()
        except SnapshotConsumedError:
            return False

    def delete_snapshot(self, snapshot_id: str) -> bool:
        payload = self._registry["snapshots"].pop(snapshot_id, None)
        removed = False
        if payload is not None:
            path = Path(payload["snapshot_path"])
            path.unlink(missing_ok=True)
            removed = True
            parent = path.parent
            while parent != self._snapshots_dir and not any(parent.iterdir()):
                parent.rmdir()
                parent = parent.parent
        self._save_registry()
        return removed

    def all_snapshot_ids(self) -> set[str]:
        return set(self._registry["snapshots"])

    def require_snapshot_file(self, snapshot_id: str) -> None:
        # Explicit check used by workers before starting a (retried) job.
        self.get_snapshot(snapshot_id).verify()

    @staticmethod
    def _atomic_copy(source: Path, target: Path) -> None:
        target.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(dir=target.parent, suffix=".tmp")
        try:
            with os.fdopen(fd, "wb") as out, source.open("rb") as inp:
                while chunk := inp.read(1024 * 1024):
                    out.write(chunk)
            os.replace(tmp_name, target)
        except BaseException:
            Path(tmp_name).unlink(missing_ok=True)
            raise
