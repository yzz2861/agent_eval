# Copyright 2026, New York University and the TUF contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Offline analysis of delegated-role removal.

The functions in this module answer a repository-maintainer question: if a
delegated targets role is removed from the delegation graph, which targets that
were published before the change can no longer be resolved to a publishing
role? The lookup itself uses the same preorder depth-first walk as ``Updater``,
including role ordering, path matching, terminating delegations, cycle
avoidance, and the delegation-depth limit.

No network access or signature verification is performed: callers provide
metadata that is already trusted, and the removal is only simulated in memory.
"""

from __future__ import annotations

import json
from copy import deepcopy
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING
from urllib import parse

from tuf.api.metadata import Metadata, Targets
from tuf.ngclient._internal.target_lookup import (
    DelegationBasis,
    DelegationEdge,
    ReachedRole,
    TargetLookupTrace,
    walk_target,
)

if TYPE_CHECKING:
    from collections.abc import Iterable, Iterator, Mapping

    from tuf.api.metadata import Delegations


class _DelegationsWithoutRole:
    """Delegation view that hides one succinct hash bin."""

    def __init__(self, delegations: Delegations, removed_role: str) -> None:
        self._delegations = delegations
        self.roles = delegations.roles
        self.succinct_roles = delegations.succinct_roles
        self._removed_role = removed_role

    def get_roles_for_target(
        self, target_filepath: str
    ) -> Iterator[tuple[str, bool]]:
        """Yield matching roles except the removed succinct bin."""
        for role, terminating in self._delegations.get_roles_for_target(
            target_filepath
        ):
            if role != self._removed_role:
                yield role, terminating


def _role_name_from_file(path: Path, version: int) -> str:
    """Return the role name encoded in a metadata filename.

    The version prefix is only stripped when it equals the version inside the
    metadata: this keeps role names that contain dots intact.
    """
    stem = parse.unquote(path.name[: -len(".json")])
    prefix, sep, remainder = stem.partition(".")
    if sep and remainder and prefix.isdigit() and int(prefix) == version:
        return remainder
    return stem


class TargetsMetadataStore:
    """In-memory, offline collection of targets metadata by role name."""

    def __init__(
        self,
        targets: Mapping[str, Targets | Metadata],
        *,
        source: str | Path | None = None,
    ) -> None:
        normalized: dict[str, Targets] = {}
        for role, metadata in targets.items():
            signed = (
                metadata.signed if isinstance(metadata, Metadata) else metadata
            )
            if not isinstance(signed, Targets):
                raise ValueError(f"Role {role} is not targets metadata")
            normalized[role] = signed
        self.targets = {role: deepcopy(md) for role, md in normalized.items()}
        self.source = source

    @classmethod
    def from_metadata(
        cls, targets: Mapping[str, Targets | Metadata]
    ) -> TargetsMetadataStore:
        """Create a store from targets objects or metadata wrappers."""
        return cls(targets)

    @classmethod
    def from_directory(cls, path: str | Path) -> TargetsMetadataStore:
        """Load all targets metadata files from a metadata directory.

        Both version-prefixed (consistent snapshot) and plain filenames are
        accepted. If a role has several versions, the highest signed version is
        used. Non-targets metadata files are ignored.
        """
        metadata_dir = Path(path)
        if (metadata_dir / "metadata").is_dir():
            metadata_dir = metadata_dir / "metadata"
        if not metadata_dir.is_dir():
            raise FileNotFoundError(f"Metadata directory not found: {path}")

        loaded: dict[str, Metadata] = {}
        for filepath in sorted(metadata_dir.glob("*.json")):
            try:
                metadata = Metadata.from_file(str(filepath))
            except (OSError, ValueError, TypeError, KeyError) as e:
                raise ValueError(
                    f"Failed to load metadata file {filepath}: {e}"
                ) from e

            signed = metadata.signed
            if not isinstance(signed, Targets):
                continue

            role = _role_name_from_file(filepath, signed.version)
            previous = loaded.get(role)
            if previous is None or previous.signed.version < signed.version:
                loaded[role] = metadata
            elif (
                previous.signed.version == signed.version
                and filepath.name == f"{role}.json"
            ):
                # Prefer the canonical plain filename on a version tie.
                loaded[role] = metadata

        if Targets.type not in loaded:
            raise ValueError(
                f"No top-level targets metadata found in {metadata_dir}"
            )

        return cls(
            {
                role: metadata.signed
                for role, metadata in loaded.items()
                if isinstance(metadata.signed, Targets)
            },
            source=metadata_dir,
        )

    def __contains__(self, role: object) -> bool:
        return role in self.targets

    def load(self, role: str, parent_role: str) -> Targets:
        """Return targets metadata for ``role`` for the offline walk."""
        try:
            return self.targets[role]
        except KeyError:
            raise KeyError(
                f"Role {role} (delegated by {parent_role}) has no metadata "
                "in the supplied metadata set"
            ) from None

    def all_target_paths(self) -> set[str]:
        """Return all target paths present in the supplied old metadata."""
        return {
            target_path
            for metadata in self.targets.values()
            for target_path in metadata.targets
        }

    def analyze_removal(
        self,
        target_paths: Iterable[str] | None,
        role: str,
        *,
        parent: str | None = None,
        max_delegations: int = 32,
    ) -> DelegationRemovalReport:
        """Analyze removing ``role`` from the delegation graph."""
        return analyze_delegation_removal(
            self,
            target_paths,
            role,
            parent=parent,
            max_delegations=max_delegations,
        )


def _remove_role(
    targets: Mapping[str, Targets], role: str, parent: str | None
) -> tuple[dict[str, Targets], list[DelegationEdge]]:
    """Return a modified copy of ``targets`` and the removed edges."""
    if role in {"root", "snapshot", "targets", "timestamp"}:
        raise ValueError(f"Cannot remove top-level role {role}")

    modified = {name: deepcopy(md) for name, md in targets.items()}
    removed: list[DelegationEdge] = []
    for name, metadata in modified.items():
        if parent is not None and name != parent:
            continue
        delegations = metadata.delegations
        if delegations is None:
            continue

        if delegations.roles is None:
            succinct = delegations.succinct_roles
            if succinct is None or not succinct.is_delegated_role(role):
                continue
            removed.append(
                DelegationEdge(
                    name,
                    role,
                    DelegationBasis("succinct_roles", role),
                    True,
                )
            )
            metadata.delegations = _DelegationsWithoutRole(delegations, role)  # type: ignore[assignment]
            continue

        delegated_role = delegations.roles.get(role)
        if delegated_role is None:
            continue

        basis = DelegationBasis("delegated_role", role)
        removed.append(
            DelegationEdge(
                name,
                role,
                basis,
                delegated_role.terminating,
            )
        )
        del delegations.roles[role]

    if not removed:
        where = "any delegator" if parent is None else f"delegator {parent}"
        raise ValueError(f"Role {role} is not delegated by {where}")

    return modified, removed


@dataclass(eq=False)
class TargetRemovalResult:
    """Before/after lookup information for one target path."""

    target_path: str
    existed_before: bool
    before: TargetLookupTrace
    after: TargetLookupTrace

    def __str__(self) -> str:
        """Return the target path."""
        return self.target_path

    def __eq__(self, other: object) -> bool:
        """Compare results, and allow comparison with a target path string."""
        if isinstance(other, str):
            return self.target_path == other
        if not isinstance(other, TargetRemovalResult):
            return NotImplemented
        return (
            self.target_path == other.target_path
            and self.existed_before == other.existed_before
            and self.before == other.before
            and self.after == other.after
        )

    def __hash__(self) -> int:
        """Hash by target path."""
        return hash(self.target_path)

    @property
    def publisher_before(self) -> str | None:
        """Return the role that published the target before removal."""
        return self.before.found_in

    @property
    def publisher_after(self) -> str | None:
        """Return the role that publishes the target after removal."""
        return self.after.found_in

    @property
    def loses_publisher(self) -> bool:
        """Return whether a previously published target is unpublished."""
        return (
            self.publisher_before is not None and self.publisher_after is None
        )

    @property
    def would_lose_publisher(self) -> bool:
        """Alias for :attr:`loses_publisher`."""
        return self.loses_publisher

    @property
    def status(self) -> str:  # noqa: PLR0911
        """Return a short machine-readable description of the change."""
        if not self.existed_before:
            return "not-in-old-index"
        if self.publisher_before is None:
            return "already-unpublished"
        if self.after.error is not None:
            return "lookup-error"
        if self.publisher_after is None:
            if self.after.max_delegations_exceeded:
                return "delegation-limit"
            if self.after.blocking_delegation is not None:
                return "blocked-by-terminating-delegation"
            return "no-verifiable-publisher"
        if self.publisher_after != self.publisher_before:
            return "reassigned"
        return "unchanged"

    def to_dict(self) -> dict[str, object]:
        """Return the dict representation of self."""
        return {
            "target_path": self.target_path,
            "existed_before": self.existed_before,
            "publisher_before": self.publisher_before,
            "publisher_after": self.publisher_after,
            "loses_publisher": self.loses_publisher,
            "status": self.status,
            "before": self.before.to_dict(),
            "after": self.after.to_dict(),
        }


@dataclass
class DelegationRemovalReport:
    """Result of simulating one delegation removal against a target list."""

    removed_role: str
    removed_delegations: list[DelegationEdge]
    results: list[TargetRemovalResult] = field(default_factory=list)

    @property
    def removed_parents(self) -> list[str]:
        """Return the delegators from which the role was removed."""
        return [edge.parent for edge in self.removed_delegations]

    @property
    def lost_targets(self) -> list[TargetRemovalResult]:
        """Return targets that had a publisher before and have none after."""
        return [result for result in self.results if result.loses_publisher]

    @property
    def targets_losing_publisher(self) -> list[TargetRemovalResult]:
        """Alias for :attr:`lost_targets`."""
        return self.lost_targets

    @property
    def lost_target_paths(self) -> list[str]:
        """Return the paths of targets that lose their publisher."""
        return [result.target_path for result in self.lost_targets]

    @property
    def blocked_targets(self) -> list[TargetRemovalResult]:
        """Return lost targets blocked by a terminating delegation."""
        return [
            result
            for result in self.lost_targets
            if result.after.blocking_delegation is not None
        ]

    @property
    def blocking_delegations(self) -> list[DelegationEdge]:
        """Return terminating delegations that blocked lost target lookups."""
        return [
            result.after.blocking_delegation
            for result in self.lost_targets
            if result.after.blocking_delegation is not None
        ]

    @property
    def unknown_targets(self) -> list[str]:
        """Return input paths absent from the supplied old metadata."""
        return [
            result.target_path
            for result in self.results
            if not result.existed_before
        ]

    @property
    def safe(self) -> bool:
        """Return whether no previously published target loses its publisher."""
        return not self.lost_targets

    def to_dict(self) -> dict[str, object]:
        """Return the dict representation of self."""
        return {
            "removed_role": self.removed_role,
            "removed_parents": self.removed_parents,
            "removed_delegations": [
                edge.to_dict() for edge in self.removed_delegations
            ],
            "safe": self.safe,
            "lost_targets": [
                result.target_path for result in self.lost_targets
            ],
            "unknown_targets": self.unknown_targets,
            "targets": [result.to_dict() for result in self.results],
        }


def analyze_delegation_removal(
    metadata: str
    | Path
    | Mapping[str, Targets | Metadata]
    | TargetsMetadataStore,
    target_paths: Iterable[str] | str | None = None,
    role: str | None = None,
    *,
    parent: str | None = None,
    max_delegations: int = 32,
) -> DelegationRemovalReport:
    """Simulate removing a delegated role and report affected targets.

    Args:
        metadata: Metadata directory, a mapping of role names to ``Targets``, or
            a :class:`TargetsMetadataStore`.
        target_paths: The existing target list to check. Paths not present in
            the supplied old metadata are reported as unknown and are never
            inferred from delegation path patterns. If omitted, every path
            present in the supplied old metadata is checked.
        role: Name of the delegated role to remove.
        parent: Optional delegator role. If omitted, every delegation to
            ``role`` is removed. If given, only that parent's delegation is
            removed.
        max_delegations: Maximum number of visited roles, matching the client
            configuration.

    Returns:
        A report containing the roles reached, the matching delegation rule for
        each reached role, and any targets that lose their publisher.

    Raises:
        ValueError: The role is top-level, is not delegated, or metadata is
            invalid.
    """
    if role is None:
        if isinstance(target_paths, str):
            role = target_paths
            target_paths = None
        else:
            raise TypeError("role is required")
    elif isinstance(target_paths, str) and not isinstance(role, str):
        # Also accept the role-first order (metadata, role, target_paths).
        target_paths, role = role, target_paths

    if not isinstance(role, str):
        raise TypeError("role must be a string")

    if isinstance(metadata, TargetsMetadataStore):
        store = metadata
    elif isinstance(metadata, (str, Path)):
        store = TargetsMetadataStore.from_directory(metadata)
    else:
        store = TargetsMetadataStore(metadata)

    after_targets, removed = _remove_role(store.targets, role, parent)
    after_store = TargetsMetadataStore(after_targets)

    old_paths = store.all_target_paths()
    if target_paths is None:
        target_paths = sorted(old_paths)
    results: list[TargetRemovalResult] = []
    seen: set[str] = set()
    for target_path in target_paths:
        if target_path in seen:
            continue
        seen.add(target_path)

        existed_before = target_path in old_paths
        _, before = walk_target(
            store.load,
            target_path,
            max_delegations,
            strict_errors=False,
        )
        _, after = walk_target(
            after_store.load,
            target_path,
            max_delegations,
            strict_errors=False,
        )
        results.append(
            TargetRemovalResult(target_path, existed_before, before, after)
        )

    return DelegationRemovalReport(role, removed, results)


def analyze_role_removal(
    metadata: str
    | Path
    | Mapping[str, Targets | Metadata]
    | TargetsMetadataStore,
    role: str,
    target_paths: Iterable[str] | None = None,
    *,
    parent: str | None = None,
    max_delegations: int = 32,
) -> DelegationRemovalReport:
    """Analyze removing ``role`` with a role-first argument order."""
    return analyze_delegation_removal(
        metadata,
        target_paths,
        role,
        parent=parent,
        max_delegations=max_delegations,
    )


def load_target_paths(path: str | Path) -> list[str]:
    """Load a target list from a text or JSON file.

    A JSON file may contain either a list of paths or an object whose
    ``targets`` key is such a list. A text file contains one target path per
    line; empty lines and lines starting with ``#`` are ignored.
    """
    filepath = Path(path)
    text = filepath.read_text(encoding="utf-8")
    if filepath.suffix.lower() == ".json":
        data = json.loads(text)
        if isinstance(data, dict):
            targets = data.get("targets")
            if isinstance(targets, dict):
                return [str(path) for path in targets]
            if isinstance(targets, list):
                return [str(path) for path in targets]
            raise ValueError("JSON target list must contain a 'targets' list")
        if isinstance(data, list):
            return [str(path) for path in data]
        raise ValueError("JSON target list must be a list of paths")

    return [
        line.strip()
        for line in text.splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]


def analyze_removal(
    metadata: str
    | Path
    | Mapping[str, Targets | Metadata]
    | TargetsMetadataStore,
    role: str,
    target_paths: Iterable[str] | None = None,
    *,
    parent: str | None = None,
    max_delegations: int = 32,
) -> DelegationRemovalReport:
    """Role-first alias for :func:`analyze_delegation_removal`."""
    return analyze_role_removal(
        metadata,
        role,
        target_paths,
        parent=parent,
        max_delegations=max_delegations,
    )


def report_to_json(report: DelegationRemovalReport) -> str:
    """Serialize a report as indented JSON."""
    return json.dumps(report.to_dict(), indent=2, sort_keys=False)


DelegationRemovalAnalysis = DelegationRemovalReport
TargetLookupResult = TargetRemovalResult
simulate_delegation_removal = analyze_delegation_removal


__all__ = [
    "DelegationBasis",
    "DelegationEdge",
    "DelegationRemovalAnalysis",
    "DelegationRemovalReport",
    "ReachedRole",
    "TargetLookupResult",
    "TargetLookupTrace",
    "TargetRemovalResult",
    "TargetsMetadataStore",
    "analyze_delegation_removal",
    "analyze_removal",
    "analyze_role_removal",
    "load_target_paths",
    "report_to_json",
    "simulate_delegation_removal",
]
