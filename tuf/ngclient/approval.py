# Copyright 2026, The TUF contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Preview and offline delivery approvals for TUF targets.

The normal client workflow downloads and installs targets in one process.
Some environments need a separate security preview: an operator sees exactly
which targets would be accepted, approval is recorded, and installation happens
later (possibly with no network access).  The remote repository may change
between those two steps.

This module makes the preview conclusion explicit and replayable.  A
:class:`PreviewApproval` records, for every requested target:

* the role and role version that supplied the target entry,
* the target path, length, and hashes, and
* the exact local install path.

Delivery only proceeds when all of those values still match.  An approval is
per target entry: adding a new target to the repository never grants that new
target the approval of an existing entry.  New metadata can be perfectly valid
TUF metadata and still be rejected for delivery under an old approval.

The module also contains :class:`LocalFakeReceiver`, a small in-memory fetcher
used for offline bundles and for demonstrating the approval boundary without
network access.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import tempfile
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING
from urllib import parse

from tuf.api.exceptions import DownloadHTTPError, RepositoryError
from tuf.ngclient.fetcher import FetcherInterface
from tuf.ngclient.updater import Updater

if TYPE_CHECKING:
    from collections.abc import Iterator
    from os import PathLike

    from tuf.api.metadata import TargetFile


_APPROVAL_FORMAT = 1
_HASH_PREFIX = re.compile(r"^[0-9a-fA-F]{32,128}$")


class ApprovalError(RepositoryError):
    """A preview or offline delivery approval is invalid."""


class PreviewError(ApprovalError):
    """A requested target could not be included in a preview."""


class ApprovalMismatch(ApprovalError):  # noqa: N818
    """Current metadata no longer matches the approved target entry."""


def _canonical_json(value: object) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def _validate_target_path(target_path: str) -> None:
    if not target_path or target_path.startswith("/"):
        raise ApprovalError(
            f"target path must be relative and non-empty: {target_path!r}"
        )
    if "\\" in target_path or "\x00" in target_path:
        raise ApprovalError(f"unsafe target path: {target_path!r}")
    parts = target_path.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise ApprovalError(f"unsafe target path: {target_path!r}")


def _canonical_install_path(
    install_path: str | PathLike[str],
    install_root: str | PathLike[str] | None = None,
) -> str:
    """Return an absolute, symlink-resolved install path inside ``root``."""
    candidate = Path(os.fspath(install_path))
    if not candidate.is_absolute():
        if install_root is None:
            raise ApprovalError(
                "install_path must be absolute or install_root must be set"
            )
        candidate = Path(os.fspath(install_root)) / candidate

    try:
        candidate = candidate.resolve(strict=False)
        if install_root is not None:
            root = Path(os.fspath(install_root)).resolve(strict=False)
            if candidate == root or root not in candidate.parents:
                raise ApprovalError(
                    f"install path {str(candidate)!r} is outside "
                    f"install root {str(root)!r}"
                )
    except (OSError, RuntimeError) as e:
        raise ApprovalError(f"invalid install path: {install_path!r}") from e

    if candidate.name in ("", ".", ".."):
        raise ApprovalError(f"invalid install path: {install_path!r}")
    return str(candidate)


@dataclass(frozen=True)
class TargetApproval:
    """Exact, verified description of one approved target installation.

    ``role`` and ``role_version`` identify the trusted targets metadata entry
    that supplied the target.  ``hashes`` contains all hash algorithms from the
    target entry, so changing any digest invalidates the approval.  The
    install path is absolute and resolved before it is stored.
    """

    role: str
    role_version: int
    target_path: str
    length: int
    hashes: tuple[tuple[str, str], ...]
    install_path: str

    def __post_init__(self) -> None:
        if not self.role:
            raise ApprovalError("role must not be empty")
        if self.role_version <= 0:
            raise ApprovalError(
                f"role_version must be positive, got {self.role_version}"
            )
        if self.length < 0:
            raise ApprovalError(
                f"length must be non-negative, got {self.length}"
            )
        _validate_target_path(self.target_path)
        if not self.hashes:
            raise ApprovalError("target must include at least one hash")
        algorithms = [algorithm for algorithm, _ in self.hashes]
        if len(set(algorithms)) != len(algorithms):
            raise ApprovalError("target has duplicate hash algorithms")
        if any(not digest for _, digest in self.hashes):
            raise ApprovalError("target hashes must not be empty")
        if not os.path.isabs(self.install_path):
            raise ApprovalError("install_path must be absolute")
        if os.path.normpath(self.install_path) != self.install_path:
            raise ApprovalError("install_path must be normalized")

    @classmethod
    def from_targetinfo(
        cls,
        targetinfo: TargetFile,
        *,
        role: str,
        role_version: int,
        install_path: str | PathLike[str],
        install_root: str | PathLike[str] | None = None,
    ) -> TargetApproval:
        """Create an approval entry from a verified ``TargetFile``."""
        return cls(
            role=role,
            role_version=role_version,
            target_path=targetinfo.path,
            length=targetinfo.length,
            hashes=tuple(sorted(targetinfo.hashes.items())),
            install_path=_canonical_install_path(install_path, install_root),
        )

    @property
    def digest(self) -> str:
        """Return the canonical target digest string."""
        return " ".join(
            f"{algorithm}:{digest}" for algorithm, digest in self.hashes
        )

    def matches(
        self,
        targetinfo: TargetFile,
        *,
        role: str,
        role_version: int,
        install_path: str | PathLike[str] | None = None,
    ) -> bool:
        """Return whether a current target entry matches this approval."""
        if install_path is None:
            expected_install_path = self.install_path
        else:
            expected_install_path = _canonical_install_path(install_path)

        return (
            self.role == role
            and self.role_version == role_version
            and self.target_path == targetinfo.path
            and self.length == targetinfo.length
            and dict(self.hashes) == targetinfo.hashes
            and self.install_path == expected_install_path
        )

    def mismatch(
        self,
        targetinfo: TargetFile,
        *,
        role: str,
        role_version: int,
    ) -> str:
        """Describe the first difference from a current target entry."""
        differences = []
        if self.role != role:
            differences.append(f"role {self.role!r} != {role!r}")
        if self.role_version != role_version:
            differences.append(
                f"role version {self.role_version} != {role_version}"
            )
        if self.target_path != targetinfo.path:
            differences.append(
                f"target path {self.target_path!r} != {targetinfo.path!r}"
            )
        if self.length != targetinfo.length:
            differences.append(f"length {self.length} != {targetinfo.length}")
        if dict(self.hashes) != targetinfo.hashes:
            differences.append("target hashes differ")
        return "; ".join(differences) or "target entry differs"

    def to_dict(self) -> dict[str, object]:
        """Return a JSON-serializable representation of the approval entry."""
        return {
            "role": self.role,
            "role_version": self.role_version,
            "target_path": self.target_path,
            "length": self.length,
            "hashes": dict(self.hashes),
            "install_path": self.install_path,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, object]) -> TargetApproval:
        """Create an approval entry from its JSON representation."""
        try:
            hashes = data["hashes"]
            if not isinstance(hashes, dict):
                raise ApprovalError("hashes must be an object")
            return cls(
                role=str(data["role"]),
                role_version=int(data["role_version"]),  # type: ignore[arg-type]
                target_path=str(data["target_path"]),
                length=int(data["length"]),  # type: ignore[arg-type]
                hashes=tuple(
                    sorted((str(k), str(v)) for k, v in hashes.items())
                ),
                install_path=str(data["install_path"]),
            )
        except (KeyError, TypeError, ValueError) as e:
            raise ApprovalError(f"invalid target approval entry: {e}") from e


@dataclass(frozen=True)
class PreviewApproval:
    """A set of target entries approved by an earlier trusted preview."""

    entries: tuple[TargetApproval, ...]

    def __post_init__(self) -> None:
        install_paths = [entry.install_path for entry in self.entries]
        if len(set(install_paths)) != len(install_paths):
            raise ApprovalError("approval contains duplicate install paths")

    @property
    def approval_id(self) -> str:
        """Return a stable identifier for the exact approved entries."""
        payload = {"entries": [entry.to_dict() for entry in self.entries]}
        return hashlib.sha256(_canonical_json(payload)).hexdigest()

    def find(
        self, target_path: str, install_path: str | PathLike[str]
    ) -> TargetApproval | None:
        """Return the approval entry for an exact target/install-path pair."""
        canonical_install_path = _canonical_install_path(install_path)
        for entry in self.entries:
            if (
                entry.target_path == target_path
                and entry.install_path == canonical_install_path
            ):
                return entry
        return None

    def require(
        self, target_path: str, install_path: str | PathLike[str]
    ) -> TargetApproval:
        """Return an exact entry or explain that the target was not approved."""
        entry = self.find(target_path, install_path)
        if entry is None:
            raise ApprovalMismatch(
                f"target {target_path!r} at {os.fspath(install_path)!r} is not "
                "covered by this approval; run a new preview"
            )
        return entry

    def to_dict(self) -> dict[str, object]:
        """Return a JSON-serializable representation of the approval."""
        return {
            "format": _APPROVAL_FORMAT,
            "approval_id": self.approval_id,
            "entries": [entry.to_dict() for entry in self.entries],
        }

    def to_json(self, *, indent: int | None = 2) -> str:
        """Serialize the approval to JSON."""
        return json.dumps(
            self.to_dict(), sort_keys=True, indent=indent, ensure_ascii=False
        )

    @classmethod
    def from_dict(cls, data: Mapping[str, object]) -> PreviewApproval:
        """Load an approval from its JSON representation and check its ID."""
        if data.get("format") != _APPROVAL_FORMAT:
            raise ApprovalError("unsupported approval format")
        entries = data.get("entries")
        if not isinstance(entries, list):
            raise ApprovalError("approval entries must be a list")
        approval = cls(
            tuple(
                TargetApproval.from_dict(entry)
                for entry in entries
                if isinstance(entry, dict)
            )
        )
        if len(approval.entries) != len(entries):
            raise ApprovalError("approval entry must be an object")
        expected_id = data.get("approval_id")
        if expected_id is not None and expected_id != approval.approval_id:
            raise ApprovalError("approval contents do not match approval_id")
        return approval

    @classmethod
    def from_json(cls, data: str | bytes) -> PreviewApproval:
        """Load an approval from JSON bytes or text."""
        try:
            parsed = json.loads(data)
        except (TypeError, ValueError) as e:
            raise ApprovalError(f"invalid approval JSON: {e}") from e
        if not isinstance(parsed, dict):
            raise ApprovalError("approval JSON must be an object")
        return cls.from_dict(parsed)


def _install_plan(
    plan: Mapping[str, str | PathLike[str]]
    | list[tuple[str, str | PathLike[str]]],
    install_root: str | PathLike[str] | None,
) -> list[tuple[str, str]]:
    items = plan.items() if isinstance(plan, Mapping) else plan
    normalized = []
    for target, path in items:
        _validate_target_path(target)
        normalized.append((target, _canonical_install_path(path, install_root)))
    return normalized


def preview_targets(
    updater: Updater,
    plan: Mapping[str, str | PathLike[str]]
    | list[tuple[str, str | PathLike[str]]],
    *,
    install_root: str | PathLike[str] | None = None,
) -> PreviewApproval:
    """Refresh metadata and record the exact targets that would be accepted.

    The returned :class:`PreviewApproval` is the only authority accepted by
    :func:`deliver_offline`.  No target is downloaded or installed here.

    Args:
        updater: An initialized ``Updater``.  It is refreshed once if needed.
        plan: Mapping of target paths to their intended install paths.  A list
            of ``(target_path, install_path)`` pairs is also accepted.
        install_root: Optional containment root for relative install paths and
            for validating absolute install paths.

    Raises:
        PreviewError: A requested target is missing from the repository.
        ApprovalError: The plan or target entry is unsafe or invalid.
        RepositoryError: TUF metadata verification fails.
    """
    entries = []
    for target_path, install_path in _install_plan(plan, install_root):
        found = updater.get_targetinfo_with_role(target_path)
        if found is None:
            raise PreviewError(
                f"target {target_path!r} was not found during preview"
            )
        targetinfo, role, role_version = found
        entries.append(
            TargetApproval.from_targetinfo(
                targetinfo,
                role=role,
                role_version=role_version,
                install_path=install_path,
            )
        )

    return PreviewApproval(tuple(entries))


def _match_approval(
    approval: PreviewApproval, updater: Updater
) -> list[tuple[TargetApproval, TargetFile]]:
    """Return current targets that exactly match every approved entry."""
    matches: list[tuple[TargetApproval, TargetFile]] = []
    for entry in approval.entries:
        found = updater.get_targetinfo_with_role(entry.target_path)
        if found is None:
            raise ApprovalMismatch(
                f"approved target {entry.target_path!r} is no longer available"
            )
        targetinfo, role, role_version = found
        if not entry.matches(targetinfo, role=role, role_version=role_version):
            detail = entry.mismatch(
                targetinfo, role=role, role_version=role_version
            )
            raise ApprovalMismatch(
                f"approval for {entry.target_path!r} no longer matches: "
                f"{detail}"
            )
        matches.append((entry, targetinfo))
    return matches


def verify_approval(approval: PreviewApproval, updater: Updater) -> None:
    """Require current metadata to match every approved entry exactly.

    This is the decision point for reusing an old approval.  Extra targets in
    the repository are never implicitly approved, and changed role versions,
    target bytes, hashes, or install paths raise :class:`ApprovalMismatch`.
    """
    _match_approval(approval, updater)


def _install_root_path(
    install_root: str | PathLike[str],
) -> Path:
    """Resolve the containment root used by offline delivery."""
    try:
        return Path(os.fspath(install_root)).resolve(strict=False)
    except (OSError, RuntimeError) as e:
        raise ApprovalError(f"invalid install root: {install_root!r}") from e


def _check_install_paths(
    approval: PreviewApproval, install_root_path: Path
) -> None:
    """Require every approved install path to stay inside ``root``."""
    for entry in approval.entries:
        try:
            allowed = _canonical_install_path(
                entry.install_path, install_root_path
            )
        except ApprovalError as e:
            raise ApprovalMismatch(
                f"approved install path {entry.install_path!r} is not allowed "
                f"under {str(install_root_path)!r}"
            ) from e
        if allowed != entry.install_path:
            raise ApprovalMismatch(
                f"approved install path {entry.install_path!r} is not allowed "
                f"under {str(install_root_path)!r}"
            )


def _stage_targets(
    matches: list[tuple[TargetApproval, TargetFile]],
    updater: Updater,
    pending: list[tuple[Path, Path]],
) -> None:
    """Download verified targets into temporary files next to destinations."""
    for entry, targetinfo in matches:
        destination = Path(entry.install_path)
        destination.parent.mkdir(parents=True, exist_ok=True)
        fd, temporary_name = tempfile.mkstemp(
            prefix=f".{destination.name}.",
            dir=destination.parent,
        )
        os.close(fd)
        temporary_path = Path(temporary_name)
        try:
            updater.download_target(targetinfo, str(temporary_path))
        except Exception:
            temporary_path.unlink(missing_ok=True)
            raise
        pending.append((temporary_path, destination))


def deliver_offline(
    approval: PreviewApproval,
    receiver: FetcherInterface,
    *,
    install_root: str | PathLike[str],
    bootstrap: bytes | None = None,
    metadata_dir: str | PathLike[str] | None = None,
) -> list[str]:
    """Verify TUF metadata and install only the exactly approved targets.

    ``receiver`` is normally a :class:`LocalFakeReceiver` or another offline
    ``FetcherInterface``.  Current metadata is still fully TUF-verified before
    the approval check: the point is that valid new metadata is not sufficient
    authority to deliver under an old approval.

    All targets are downloaded and verified before any approved path is
    replaced, so an approval/hash failure cannot partially install the plan.

    Args:
        approval: Exact entries produced by :func:`preview_targets`.
        receiver: Offline fetcher providing metadata and target bytes.
        install_root: Required containment root for every approved path.
        bootstrap: Trusted initial root bytes.  If omitted, a receiver with a
            ``bootstrap_root`` attribute is used.
        metadata_dir: Local metadata directory.  A temporary directory is used
            if omitted.

    Raises:
        ApprovalMismatch: Metadata or target entries differ from the approval.
        RepositoryError: TUF metadata or downloaded target verification fails.
        OSError: A target cannot be written.
    """
    if bootstrap is None:
        bootstrap = getattr(receiver, "bootstrap_root", None)
    if bootstrap is None:
        signed_roots = getattr(receiver, "signed_roots", None)
        if signed_roots:
            bootstrap = signed_roots[0]
    if bootstrap is None:
        raise ValueError("bootstrap root bytes are required")

    install_root_path = _install_root_path(install_root)
    _check_install_paths(approval, install_root_path)

    temporary_metadata_dir: str | None = None
    if metadata_dir is None:
        temporary_metadata_dir = tempfile.mkdtemp(prefix="tuf-approval-")
        metadata_path = Path(temporary_metadata_dir)
    else:
        metadata_path = Path(os.fspath(metadata_dir))
        metadata_path.mkdir(parents=True, exist_ok=True)

    pending: list[tuple[Path, Path]] = []
    try:
        updater = Updater(
            str(metadata_path),
            "https://offline.invalid/metadata/",
            None,
            "https://offline.invalid/targets/",
            fetcher=receiver,
            bootstrap=bootstrap,
        )
        updater.refresh()
        matches = _match_approval(approval, updater)
        _stage_targets(matches, updater, pending)

        for temporary_path, destination in pending:
            os.replace(temporary_path, destination)
        pending.clear()
    finally:
        for temporary_path, _ in pending:
            temporary_path.unlink(missing_ok=True)
        if temporary_metadata_dir is not None:
            shutil.rmtree(temporary_metadata_dir, ignore_errors=True)

    return [entry.install_path for entry in approval.entries]


class LocalFakeReceiver(FetcherInterface):
    """In-memory local receiver for offline approval demonstrations.

    ``metadata`` keys are file names relative to the metadata base URL (for
    example ``"1.root.json"`` and ``"timestamp.json"``).  ``targets`` keys are
    target paths.  This class performs no network I/O and is not a production
    repository server.
    """

    def __init__(
        self,
        metadata: Mapping[str, bytes],
        targets: Mapping[str, bytes],
    ) -> None:
        self.metadata = {
            name.lstrip("/"): bytes(data) for name, data in metadata.items()
        }
        self.targets = {
            name.lstrip("/"): bytes(data) for name, data in targets.items()
        }
        self.requests: list[str] = []

    @property
    def bootstrap_root(self) -> bytes:
        """Return the lowest-version root metadata as the trust anchor."""
        roots = []
        for name, data in self.metadata.items():
            version, separator, role = name.partition(".")
            if separator and role == "root.json" and version.isdigit():
                roots.append((int(version), data))
        if not roots:
            raise ValueError("offline receiver has no versioned root metadata")
        return min(roots, key=lambda item: item[0])[1]

    @classmethod
    def from_directory(
        cls,
        bundle_dir: str | PathLike[str],
        *,
        metadata_subdir: str = "metadata",
        targets_subdir: str = "targets",
    ) -> LocalFakeReceiver:
        """Load a local offline bundle directory into memory."""
        base = Path(os.fspath(bundle_dir))
        metadata = {
            path.name: path.read_bytes()
            for path in (base / metadata_subdir).iterdir()
            if path.is_file()
        }
        target_root = base / targets_subdir
        targets = {
            path.relative_to(target_root).as_posix(): path.read_bytes()
            for path in target_root.rglob("*")
            if path.is_file()
        }
        return cls(metadata, targets)

    def _target_bytes(self, target_path: str) -> bytes | None:
        data = self.targets.get(target_path)
        if data is not None:
            return data

        directory, separator, filename = target_path.rpartition("/")
        prefix, dot, name = filename.partition(".")
        if dot and _HASH_PREFIX.fullmatch(prefix):
            return self.targets.get(f"{directory}{separator}{name}")
        return None

    def _fetch(self, url: str) -> Iterator[bytes]:
        self.requests.append(url)
        path = parse.urlparse(url).path.lstrip("/")
        if path.startswith("metadata/"):
            data = self.metadata.get(path[len("metadata/") :])
        elif path.startswith("targets/"):
            data = self._target_bytes(path[len("targets/") :])
        else:
            data = None

        if data is None:
            raise DownloadHTTPError(f"offline receiver has no {path!r}", 404)
        yield data
