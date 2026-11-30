# Copyright 2026, New York University and the TUF contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Target lookup traversal shared by the Updater and offline analysis tools."""

from __future__ import annotations

import hashlib
import logging
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from tuf.api.metadata import Delegations, Root, TargetFile, Targets

if TYPE_CHECKING:
    from collections.abc import Callable

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class DelegationBasis:
    """Why a delegated role was considered for a target path.

    ``kind`` is one of ``paths``, ``path_hash_prefixes``, ``succinct_roles`` or
    ``top_level``. ``value`` is the matching path pattern, hash prefix, succinct
    bin name, or ``None`` for the top-level targets role.
    """

    kind: str
    value: str | None = None

    def __str__(self) -> str:
        if self.kind == "top_level":
            return "top-level targets role"
        if self.value is None:
            return self.kind
        return f"{self.kind}: {self.value}"

    def to_dict(self) -> dict[str, str | None]:
        """Return the dict representation of self."""
        return {"kind": self.kind, "value": self.value}


@dataclass(frozen=True)
class DelegationEdge:
    """A matching delegation from ``parent`` to ``child`` for one target."""

    parent: str
    child: str
    basis: DelegationBasis
    terminating: bool

    @property
    def reason(self) -> DelegationBasis:
        """Alias for :attr:`basis`."""
        return self.basis

    def to_dict(self) -> dict[str, object]:
        """Return the dict representation of self."""
        return {
            "parent": self.parent,
            "child": self.child,
            "basis": self.basis.to_dict(),
            "terminating": self.terminating,
        }


@dataclass(frozen=True)
class ReachedRole:
    """A role whose targets metadata was inspected during a lookup."""

    role: str
    parent: str | None
    basis: DelegationBasis
    terminating: bool = False

    @property
    def reason(self) -> DelegationBasis:
        """Alias for :attr:`basis`."""
        return self.basis

    def to_dict(self) -> dict[str, object]:
        """Return the dict representation of self."""
        return {
            "role": self.role,
            "parent": self.parent,
            "basis": self.basis.to_dict(),
            "terminating": self.terminating,
        }


@dataclass
class TargetLookupTrace:
    """The exact role traversal performed while looking up one target."""

    target_path: str
    reached: list[ReachedRole] = field(default_factory=list)
    edges: list[DelegationEdge] = field(default_factory=list)
    skipped_roles: list[str] = field(default_factory=list)
    found_in: str | None = None
    blocking_delegation: DelegationEdge | None = None
    error: str | None = None
    max_delegations_exceeded: bool = False

    @property
    def reached_roles(self) -> list[str]:
        """Return the names of roles whose metadata was inspected."""
        return [reached.role for reached in self.reached]

    @property
    def roles_reached(self) -> list[str]:
        """Alias for :attr:`reached_roles`."""
        return self.reached_roles

    @property
    def publisher(self) -> str | None:
        """Return the role that published the target, if any."""
        return self.found_in

    @property
    def is_blocked(self) -> bool:
        """Return whether a terminating delegation stopped the search."""
        return self.blocking_delegation is not None

    @property
    def terminating_delegation(self) -> DelegationEdge | None:
        """Alias for :attr:`blocking_delegation`."""
        return self.blocking_delegation

    @property
    def blocking_termination(self) -> DelegationEdge | None:
        """Alias for :attr:`blocking_delegation`."""
        return self.blocking_delegation

    @property
    def failure_reason(self) -> str | None:
        """Return why the lookup failed, or ``None`` if it succeeded."""
        if self.found_in is not None:
            return None
        if self.error is not None:
            return "error"
        if self.blocking_delegation is not None:
            return "terminating-delegation"
        if self.max_delegations_exceeded:
            return "max-delegations"
        return "not-found"

    def to_dict(self) -> dict[str, object]:
        """Return the dict representation of self."""
        return {
            "target_path": self.target_path,
            "found_in": self.found_in,
            "reached": [reached.to_dict() for reached in self.reached],
            "edges": [edge.to_dict() for edge in self.edges],
            "blocking_delegation": (
                None
                if self.blocking_delegation is None
                else self.blocking_delegation.to_dict()
            ),
            "skipped_roles": list(self.skipped_roles),
            "failure_reason": self.failure_reason,
            "error": self.error,
            "max_delegations_exceeded": self.max_delegations_exceeded,
        }


def _delegation_basis(
    delegations: Delegations, child_name: str, target_path: str
) -> DelegationBasis:
    """Describe the matching rule that selected ``child_name``.

    This is only used for reporting: the child selection itself is done by
    ``Delegations.get_roles_for_target()`` so the client ordering and
    terminating rules are preserved exactly.
    """
    if delegations.roles is not None:
        role = delegations.roles.get(child_name)
        if role is not None:
            if role.path_hash_prefixes is not None:
                digest = hashlib.sha256(target_path.encode("utf-8"))
                target_hash = digest.hexdigest()
                for prefix in role.path_hash_prefixes:
                    if target_hash.startswith(prefix):
                        return DelegationBasis("path_hash_prefixes", prefix)
            elif role.paths is not None:
                for pathpattern in role.paths:
                    if role._is_target_in_pathpattern(  # noqa: SLF001
                        target_path, pathpattern
                    ):
                        return DelegationBasis("paths", pathpattern)

    if delegations.succinct_roles is not None:
        return DelegationBasis("succinct_roles", child_name)

    return DelegationBasis("unknown")


def walk_target(  # noqa: C901
    load_targets: Callable[[str, str], Targets],
    target_path: str,
    max_delegations: int,
    *,
    strict_errors: bool = True,
) -> tuple[TargetFile | None, TargetLookupTrace]:
    """Walk the delegation graph exactly as the ngclient Updater does.

    ``load_targets`` receives ``(role, parent_role)`` and must return verified
    ``Targets`` metadata. When ``strict_errors`` is false, loader exceptions are
    recorded in the trace instead of raised.
    """
    delegations_to_visit: list[tuple[str, str, DelegationEdge | None]] = [
        (Targets.type, Root.type, None)
    ]
    visited_role_names: set[str] = set()
    trace = TargetLookupTrace(target_path)

    while (
        len(visited_role_names) <= max_delegations
        and len(delegations_to_visit) > 0
    ):
        role_name, parent_role, incoming_edge = delegations_to_visit.pop(-1)

        if role_name in visited_role_names:
            logger.debug("Skipping visited current role %s", role_name)
            trace.skipped_roles.append(role_name)
            continue

        try:
            targets = load_targets(role_name, parent_role)
        except Exception as e:
            trace.error = f"{type(e).__name__}: {e}"
            if strict_errors:
                raise
            return None, trace

        if incoming_edge is None:
            trace.reached.append(
                ReachedRole(
                    role_name, parent_role, DelegationBasis("top_level")
                )
            )
        else:
            trace.reached.append(
                ReachedRole(
                    role_name,
                    parent_role,
                    incoming_edge.basis,
                    incoming_edge.terminating,
                )
            )

        target = targets.targets.get(target_path)
        if target is not None:
            logger.debug("Found target in current role %s", role_name)
            trace.found_in = role_name
            return target, trace

        visited_role_names.add(role_name)

        if targets.delegations is not None:
            child_roles_to_visit: list[
                tuple[str, str, DelegationEdge | None]
            ] = []
            for (
                child_name,
                terminating,
            ) in targets.delegations.get_roles_for_target(target_path):
                logger.debug("Adding child role %s", child_name)
                edge = DelegationEdge(
                    role_name,
                    child_name,
                    _delegation_basis(
                        targets.delegations, child_name, target_path
                    ),
                    terminating,
                )
                trace.edges.append(edge)
                child_roles_to_visit.append((child_name, role_name, edge))
                if terminating:
                    logger.debug("Not backtracking to other roles")
                    trace.blocking_delegation = edge
                    delegations_to_visit = []
                    break

            child_roles_to_visit.reverse()
            delegations_to_visit.extend(child_roles_to_visit)

    if len(delegations_to_visit) > 0:
        trace.max_delegations_exceeded = True
        logger.debug(
            "%d roles left to visit, but allowed at most %d delegations",
            len(delegations_to_visit),
            max_delegations,
        )

    return None, trace
