# Copyright 2024 python-tuf contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Release preflight: signing responsibility checklist.

The checklist answers a question that normal TUF verification does not:
given the current roles, their thresholds and an external mapping of
groups (for example regions) to key ids, which target paths can each group
approve without depending on a key that another group also controls?

The checklist is advisory. It does not replace or relax the signature
verification done by ``Root.verify_delegate()`` and
``Targets.verify_delegate()``: thresholds still have to be met with distinct,
valid signatures, and a key that is shared by two groups still counts only
once in TUF metadata.

Typical use::

    checklist = repository.preflight({"us": [...], "eu": [...]})
    print(checklist.format_text())
    print(checklist.group_targets("us"))
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from typing import TYPE_CHECKING

from tuf.api.metadata import Targets

if TYPE_CHECKING:
    from collections.abc import Iterable, Mapping

    from tuf.api.metadata import Role, Root
    from tuf.repository._repository import Repository


@dataclass(frozen=True)
class TeamRoleCoverage:
    """One group's coverage of one role.

    Attributes:
        group: Name of the external group (for example a region).
        role: Name of the role that needs approval.
        threshold: Threshold defined by the role.
        authorized_keyids: Group keys that the role accepts.
        exclusive_keyids: Authorized keys controlled only by this group.
        shared_keyids: Authorized keys also controlled by another group.
        can_cover: ``True`` if the group has enough accepted keys, even if
            some of them are shared.
        independent: ``True`` if the group can meet the threshold with its
            exclusive keys alone.
        missing: Number of additional exclusive keys required for independent
            coverage (zero when ``independent`` is true).
    """

    group: str
    role: str
    threshold: int
    authorized_keyids: tuple[str, ...]
    exclusive_keyids: tuple[str, ...]
    shared_keyids: tuple[str, ...]
    can_cover: bool
    independent: bool
    missing: int

    @property
    def shared_dependency(self) -> bool:
        """``True`` when coverage only works because of a shared key."""
        return self.can_cover and not self.independent


@dataclass(frozen=True)
class TargetGap:
    """Reason why a group cannot independently approve a target."""

    group: str
    role: str
    missing: int
    shared_keyids: tuple[str, ...]
    can_cover: bool


@dataclass(frozen=True)
class RoleResponsibility:
    """Responsibility information for one TUF role."""

    role: str
    threshold: int
    keyids: tuple[str, ...]
    parent: str | None
    paths: tuple[str, ...] | None
    path_hash_prefixes: tuple[str, ...] | None
    coverage: tuple[TeamRoleCoverage, ...]

    def for_group(self, group: str) -> TeamRoleCoverage:
        """Return coverage details for ``group``.

        Raises:
            KeyError: if ``group`` was not part of the team mapping.
        """
        for coverage in self.coverage:
            if coverage.group == group:
                return coverage
        raise KeyError(group)


@dataclass(frozen=True)
class TargetResponsibility:
    """Responsibility information for one target path.

    ``chains`` lists the possible role paths that can approve the target. A
    group independently covers the target when at least one complete chain is
    independently covered.
    """

    target: str
    chains: tuple[tuple[str, ...], ...]
    independently_covered_by: tuple[str, ...]
    shared_signer_dependency: tuple[str, ...]
    not_covered_by: tuple[str, ...]
    gaps: tuple[TargetGap, ...]


@dataclass(frozen=True)
class ResponsibilityChecklist:
    """Result of a repository signing responsibility preflight."""

    groups: tuple[str, ...]
    roles: tuple[RoleResponsibility, ...]
    targets: tuple[TargetResponsibility, ...]

    def role(self, role: str) -> RoleResponsibility:
        """Return responsibility information for ``role``.

        Raises:
            KeyError: if the role is not part of the checklist.
        """
        for responsibility in self.roles:
            if responsibility.role == role:
                return responsibility
        raise KeyError(role)

    def group_targets(
        self, group: str, *, independent_only: bool = True
    ) -> tuple[str, ...]:
        """Return target paths covered by ``group``.

        With ``independent_only`` false, targets that can be covered with
        shared keys are included as well.
        """
        if group not in self.groups:
            raise ValueError(f"Unknown group {group}")

        result = []
        for target in self.targets:
            if group in target.independently_covered_by:
                result.append(target.target)
            elif (
                not independent_only
                and group in target.shared_signer_dependency
            ):
                result.append(target.target)
        return tuple(result)

    def missing_independent_targets(self, group: str) -> tuple[str, ...]:
        """Return targets that ``group`` cannot approve independently."""
        if group not in self.groups:
            raise ValueError(f"Unknown group {group}")
        return tuple(
            target.target
            for target in self.targets
            if group not in target.independently_covered_by
        )

    def format_text(self) -> str:
        """Return a human readable checklist suitable for CI output."""
        lines = ["Signing responsibility checklist (advisory)"]
        lines.append(f"Groups: {', '.join(self.groups)}")
        lines.append("")
        lines.append("Roles")
        for responsibility in self.roles:
            lines.append(
                f"  {responsibility.role}: threshold="
                f"{responsibility.threshold} keys="
                f"{list(responsibility.keyids)}"
            )
            for coverage in responsibility.coverage:
                state = (
                    "independent"
                    if coverage.independent
                    else "not-independent"
                )
                lines.append(
                    f"    {coverage.group}: {state} "
                    f"({len(coverage.exclusive_keyids)}/"
                    f"{coverage.threshold} exclusive, "
                    f"missing={coverage.missing})"
                )
                if coverage.shared_keyids:
                    lines.append(
                        "      shared keys: "
                        f"{list(coverage.shared_keyids)}"
                    )

        lines.append("")
        lines.append("Targets")
        for target in self.targets:
            independent = list(target.independently_covered_by) or "none"
            shared = list(target.shared_signer_dependency) or "none"
            uncovered = list(target.not_covered_by) or "none"
            lines.append(f"  {target.target}")
            lines.append(f"    independent: {independent}")
            lines.append(f"    needs shared signers: {shared}")
            lines.append(f"    not covered: {uncovered}")
            for gap in target.gaps:
                shared_keys = list(gap.shared_keyids) or "none"
                lines.append(
                    f"    {gap.group} blocked by {gap.role}: missing="
                    f"{gap.missing} shared-keys={shared_keys}"
                )

        lines.append("")
        lines.append("Missing independent approval")
        missing_targets = [
            target
            for target in self.targets
            if not target.independently_covered_by
        ]
        if not missing_targets:
            lines.append("  none")
        for target in missing_targets:
            shared = list(target.shared_signer_dependency) or "none"
            uncovered = list(target.not_covered_by) or "none"
            lines.append(
                f"  {target.target}: needs-shared-signers={shared} "
                f"uncovered={uncovered}"
            )
        return "\n".join(lines)


@dataclass(frozen=True)
class _RoleDefinition:
    name: str
    role: Role
    parent: str | None
    paths: tuple[str, ...] | None
    path_hash_prefixes: tuple[str, ...] | None


def _add_role_definition(
    definitions: dict[str, _RoleDefinition],
    name: str,
    role: Role,
    parent: str | None,
    paths: tuple[str, ...] | None = None,
    path_hash_prefixes: tuple[str, ...] | None = None,
) -> None:
    if name in definitions:
        return
    definitions[name] = _RoleDefinition(
        name, role, parent, paths, path_hash_prefixes
    )


def _collect_role_definitions(
    root: Root, targets_by_role: Mapping[str, Targets]
) -> dict[str, _RoleDefinition]:
    definitions: dict[str, _RoleDefinition] = {}
    for name in ("root", "targets", "snapshot", "timestamp"):
        role = root.roles.get(name)
        if role is not None:
            _add_role_definition(definitions, name, role, None)

    visited: set[str] = set()

    def visit(role_name: str) -> None:
        if role_name in visited:
            return
        visited.add(role_name)
        targets = targets_by_role.get(role_name)
        if targets is None or targets.delegations is None:
            return

        delegations = targets.delegations
        if delegations.roles is not None:
            for child_name, child_role in delegations.roles.items():
                paths = (
                    tuple(child_role.paths)
                    if child_role.paths is not None
                    else None
                )
                hashes = (
                    tuple(child_role.path_hash_prefixes)
                    if child_role.path_hash_prefixes is not None
                    else None
                )
                _add_role_definition(
                    definitions,
                    child_name,
                    child_role,
                    role_name,
                    paths,
                    hashes,
                )
                visit(child_name)

    visit(Targets.type)
    for role_name in targets_by_role:
        visit(role_name)
    return definitions


def _child_role(
    parent: Targets, child_name: str
) -> tuple[Role, tuple[str, ...] | None, tuple[str, ...] | None]:
    delegations = parent.delegations
    if delegations is None:
        raise ValueError(f"{child_name} is not delegated")

    if delegations.roles is not None and child_name in delegations.roles:
        child = delegations.roles[child_name]
        paths = tuple(child.paths) if child.paths is not None else None
        hashes = (
            tuple(child.path_hash_prefixes)
            if child.path_hash_prefixes is not None
            else None
        )
        return child, paths, hashes

    succinct = delegations.succinct_roles
    if succinct is not None and succinct.is_delegated_role(child_name):
        return succinct, None, None

    raise ValueError(f"{child_name} is not delegated")


def _target_chains(
    target: str,
    targets_by_role: Mapping[str, Targets],
    definitions: dict[str, _RoleDefinition],
) -> tuple[tuple[str, ...], ...]:
    def walk(role_name: str) -> list[tuple[str, ...]]:
        targets = targets_by_role.get(role_name)
        if targets is None:
            return []
        if target in targets.targets:
            return [(role_name,)]
        if targets.delegations is None:
            return []

        chains: list[tuple[str, ...]] = []
        for child_name, terminating in targets.delegations.get_roles_for_target(
            target
        ):
            if child_name not in definitions:
                child, paths, hashes = _child_role(targets, child_name)
                _add_role_definition(
                    definitions, child_name, child, role_name, paths, hashes
                )
            child_chains = walk(child_name)
            chains.extend((role_name, *chain) for chain in child_chains)
            if terminating:
                break
        return chains

    chains = walk(Targets.type)
    return tuple(sorted(set(chains)))


def _role_coverage(
    name: str,
    role: Role,
    groups: tuple[str, ...],
    team_keys: Mapping[str, Iterable[str]],
    key_owner_count: Counter[str],
) -> tuple[TeamRoleCoverage, ...]:
    accepted = set(role.keyids)
    coverage = []
    for group in groups:
        authorized = tuple(sorted(set(team_keys[group]) & accepted))
        shared = tuple(
            keyid for keyid in authorized if key_owner_count[keyid] > 1
        )
        exclusive = tuple(
            keyid for keyid in authorized if key_owner_count[keyid] == 1
        )
        can_cover = len(authorized) >= role.threshold
        independent = len(exclusive) >= role.threshold
        coverage.append(
            TeamRoleCoverage(
                group=group,
                role=name,
                threshold=role.threshold,
                authorized_keyids=authorized,
                exclusive_keyids=exclusive,
                shared_keyids=shared,
                can_cover=can_cover,
                independent=independent,
                missing=max(0, role.threshold - len(exclusive)),
            )
        )
    return tuple(coverage)


def build_responsibility_checklist(
    root: Root,
    targets_by_role: Mapping[str, Targets],
    team_keys: Mapping[str, Iterable[str]],
) -> ResponsibilityChecklist:
    """Build a signing responsibility checklist for a repository release.

    Args:
        root: Current root metadata. Its role definitions provide the keys and
            thresholds for the top-level roles.
        targets_by_role: Current targets metadata keyed by role name. The
            ``targets`` entry is the top-level targets role; other entries are
            delegated targets roles. Delegation path patterns and thresholds
            are read from these objects.
        team_keys: External mapping of group (for example region) to the key
            ids it controls. Keys listed by more than one group are considered
            shared and cannot provide independent approval.

    Returns:
        A checklist with role-level coverage and the target paths each group
        can cover independently.

    Raises:
        ValueError: if no group is defined.
    """
    groups = tuple(sorted(team_keys))
    if not groups:
        raise ValueError("team_keys must define at least one group")

    key_sets = {group: frozenset(team_keys[group]) for group in groups}
    key_owner_count: Counter[str] = Counter()
    for group in groups:
        key_owner_count.update(key_sets[group])

    definitions = _collect_role_definitions(root, targets_by_role)

    all_targets: set[str] = set()
    for targets in targets_by_role.values():
        all_targets.update(targets.targets)

    chains_by_target = {
        target: _target_chains(target, targets_by_role, definitions)
        for target in sorted(all_targets)
    }

    role_responsibilities = []
    coverage_by_role: dict[str, dict[str, TeamRoleCoverage]] = {}
    for name, definition in definitions.items():
        coverage = _role_coverage(
            name, definition.role, groups, key_sets, key_owner_count
        )
        coverage_by_role[name] = {item.group: item for item in coverage}
        role_responsibilities.append(
            RoleResponsibility(
                role=name,
                threshold=definition.role.threshold,
                keyids=tuple(definition.role.keyids),
                parent=definition.parent,
                paths=definition.paths,
                path_hash_prefixes=definition.path_hash_prefixes,
                coverage=coverage,
            )
        )

    target_responsibilities = []
    for target, chains in chains_by_target.items():
        independent_groups = []
        shared_groups = []
        uncovered_groups = []
        gaps = []

        for group in groups:
            status, group_gaps = _evaluate_target_group(
                group, chains, coverage_by_role
            )
            if status == "independent":
                independent_groups.append(group)
            elif status == "shared":
                shared_groups.append(group)
            else:
                uncovered_groups.append(group)
            gaps.extend(group_gaps)

        target_responsibilities.append(
            TargetResponsibility(
                target=target,
                chains=chains,
                independently_covered_by=tuple(independent_groups),
                shared_signer_dependency=tuple(shared_groups),
                not_covered_by=tuple(uncovered_groups),
                gaps=tuple(gaps),
            )
        )

    return ResponsibilityChecklist(
        groups=groups,
        roles=tuple(role_responsibilities),
        targets=tuple(target_responsibilities),
    )


def _evaluate_target_group(
    group: str,
    chains: tuple[tuple[str, ...], ...],
    coverage_by_role: Mapping[str, Mapping[str, TeamRoleCoverage]],
) -> tuple[str, tuple[TargetGap, ...]]:
    best_chain: tuple[str, ...] | None = None
    best_coverages: tuple[TeamRoleCoverage, ...] = ()
    best_score: tuple[int, int, int] | None = None
    best_independent = False
    best_can_cover = False

    for chain in chains:
        coverages = []
        complete = True
        for role in chain:
            role_coverage = coverage_by_role.get(role)
            if role_coverage is None or group not in role_coverage:
                complete = False
                break
            coverages.append(role_coverage[group])
        if not complete:
            continue

        independent = all(item.independent for item in coverages)
        can_cover = all(item.can_cover for item in coverages)
        score = (
            0 if independent else 1,
            sum(1 for item in coverages if not item.can_cover),
            sum(item.missing for item in coverages),
        )
        if best_score is None or score < best_score:
            best_score = score
            best_chain = chain
            best_coverages = tuple(coverages)
            best_independent = independent
            best_can_cover = can_cover

    if best_independent:
        return "independent", ()
    if best_can_cover:
        return "shared", _target_gaps(group, best_chain, best_coverages)
    return "uncovered", _target_gaps(group, best_chain, best_coverages)


def _target_gaps(
    group: str,
    chain: tuple[str, ...] | None,
    coverages: tuple[TeamRoleCoverage, ...],
) -> tuple[TargetGap, ...]:
    if chain is None:
        return ()
    return tuple(
        TargetGap(
            group=group,
            role=role,
            missing=coverage.missing,
            shared_keyids=coverage.shared_keyids,
            can_cover=coverage.can_cover,
        )
        for role, coverage in zip(chain, coverages, strict=True)
        if not coverage.independent
    )


responsibility_checklist = build_responsibility_checklist


def preflight_repository(
    repository: Repository,
    team_keys: Mapping[str, Iterable[str]],
    targets_by_role: Mapping[str, Targets] | None = None,
) -> ResponsibilityChecklist:
    """Run the responsibility checklist against a ``Repository``.

    By default the current top-level targets metadata and every targets role
    advertised by ``repository.targets_infos`` are loaded through the
    repository API. Callers with custom storage can pass ``targets_by_role``
    explicitly.

    Args:
        repository: Repository whose current metadata should be checked.
        team_keys: External mapping of group to controlled key ids.
        targets_by_role: Optional pre-loaded targets metadata keyed by role
            name.

    Returns:
        The signing responsibility checklist for the current release state.
    """
    if targets_by_role is None:
        loaded = {Targets.type: repository.targets(Targets.type)}
        try:
            targets_infos = repository.targets_infos
        except NotImplementedError:
            targets_infos = {}
        for meta_name in targets_infos:
            role_name = meta_name.removesuffix(".json")
            if role_name not in loaded:
                loaded[role_name] = repository.targets(role_name)
        targets_by_role = loaded

    return build_responsibility_checklist(
        repository.root(), targets_by_role, team_keys
    )


preflight = preflight_repository
