# This file is part of CycloneDX Python Library
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) OWASP Foundation. All Rights Reserved.

"""
Offline attribution of component history across versions.

CycloneDX component coordinates are not enough to decide where findings from an
older BOM belong after a component was renamed, when its content did not change,
or after one component was split into several deliverables.  This module keeps
that decision offline and explicit: the caller supplies continuity declarations
and the ledger only applies those declarations.  No package registry, issue
tracker, or other network resource is consulted.

Conflicting ownership is never resolved by silently choosing the last
declaration.  All declared owners are retained and the conflict is exposed via
:attr:`VersionAttribution.conflicts`.  Remediation history is merged by
appending records, so one side of a split cannot overwrite the history of the
other side.
"""

__all__ = [
    'AttributionConflict',
    'AttributionConflicts',
    'AttributionEngine',
    'AttributionEntry',
    'AttributionRecord',
    'AttributionResult',
    'AttributionResolver',
    'BomVersionAttribution',
    'ComponentAttribution',
    'ComponentContinuity',
    'Continuity',
    'ContinuityDeclaration',
    'ContinuityKind',
    'ContinuityRelation',
    'ContinuityResolver',
    'ContinuityType',
    'EvidencePolicy',
    'EvidencePropagation',
    'EvidenceScope',
    'IssueAttribution',
    'OfflineVersionAttribution',
    'OfflineVersionAttributor',
    'OfflineVersionResolver',
    'RemediationHistory',
    'RemediationRecord',
    'VersionAttribution',
    'VersionAttributor',
    'VersionContinuity',
    'VersionContinuityAttribution',
    'attribute_bom_versions',
    'attribute_version_history',
    'attribute_versions',
    'resolve_version_attribution',
]

import copy
from typing import Any, Iterable, Mapping, Optional, Tuple, Union

from .._internal.attribution import _AttributionEnum
from .bom_ref import BomRef
from .component import Component, Patch, Pedigree
from .component_evidence import ComponentEvidence


_EVIDENCE_FIELDS = frozenset(('identity', 'occurrences', 'callstack', 'licenses', 'copyright'))


class ContinuityKind(_AttributionEnum):
    """How a component continues into one or more successor components."""

    CONTINUATION = 'continuation'
    UNCHANGED = 'continuation'
    RENAME = 'rename'
    RENAMED = 'rename'
    SPLIT = 'split'
    FORK = 'split'
    MERGE = 'merge'
    MIGRATION = 'migration'

    @classmethod
    def _missing_(cls, value: object) -> Optional['ContinuityKind']:
        if isinstance(value, str):
            return {
                'continue': cls.CONTINUATION,
                'same': cls.CONTINUATION,
                'forked': cls.SPLIT,
                'split-reference': cls.SPLIT,
            }.get(value.lower())
        return None


class EvidenceScope(_AttributionEnum):
    """Which successors receive evidence from the predecessor."""

    NONE = 'none'
    OWNER = 'owner'
    ALL = 'all'

    #: Alias used by callers that describe a split as "both sides".
    BOTH = 'all'
    SHARED = 'all'

    @classmethod
    def _missing_(cls, value: object) -> Optional['EvidenceScope']:
        if isinstance(value, str):
            return {
                'both': cls.ALL,
                'shared': cls.ALL,
                'owners': cls.OWNER,
                'primary': cls.OWNER,
                'off': cls.NONE,
                'false': cls.NONE,
                'true': cls.ALL,
            }.get(value.lower())
        return None


class RemediationHistory(list):
    """
    An ordered, append-only remediation history.

    The class behaves like a normal list for convenience, while :meth:`merge`
    makes the important guarantee explicit: histories are combined, never
    replaced.  Equal records are de-duplicated without dropping records that
    merely share an issue identifier but carry different content.
    """

    @property
    def records(self) -> Tuple[Any, ...]:
        return tuple(self)

    def append_unique(self, record: Any) -> None:
        if not any(self._same_record(record, existing) for existing in self):
            self.append(record)

    def merge(self, *histories: Iterable[Any]) -> 'RemediationHistory':
        merged = RemediationHistory(self)
        for history in histories:
            for record in history:
                merged.append_unique(record)
        return merged

    def __eq__(self, other: object) -> bool:
        if isinstance(other, (list, tuple)):
            return list(self) == list(other)
        return list.__eq__(self, other)

    @staticmethod
    def _same_record(left: Any, right: Any) -> bool:
        if left is right:
            return True
        try:
            return bool(left == right)
        except (TypeError, ValueError):
            return False


class AttributionConflict:
    """A retained, unresolved attribution disagreement."""

    def __init__(
        self, *,
        item: Any,
        owners: Iterable[Any],
        reason: str,
        declarations: Iterable['ContinuityDeclaration'] = (),
        kind: str = 'issue',
    ) -> None:
        self.item = item
        self.owners = tuple(owners)
        self.reason = reason
        self.declarations = tuple(declarations)
        self.kind = kind

    @property
    def issue(self) -> Any:
        return self.item

    @property
    def owner(self) -> Optional[Any]:
        return self.owners[0] if len(self.owners) == 1 else None

    def __eq__(self, other: object) -> bool:
        if isinstance(other, AttributionConflict):
            return (
                self.item == other.item
                and self.owners == other.owners
                and self.reason == other.reason
                and self.declarations == other.declarations
                and self.kind == other.kind
            )
        return False

    def __repr__(self) -> str:
        return (
            f'<AttributionConflict kind={self.kind!r} item={self.item!r} '
            f'owners={self.owners!r} reason={self.reason!r}>'
        )


class AttributionConflicts(list):
    """Sequence of conflicts that also compares cleanly with tuples."""

    def __eq__(self, other: object) -> bool:
        if isinstance(other, (list, tuple)):
            return list(self) == list(other)
        return list.__eq__(self, other)


class ContinuityDeclaration:
    """
    A caller-provided statement that a component continues as one or more
    successor components.

    ``issue_owner`` is the component that receives older issues when a split
    makes ownership non-obvious.  If it is omitted for a split, every successor
    is retained as an owner rather than guessing one.  ``evidence_scope``
    controls whether evidence stays with the owner (``OWNER``), follows every
    successor (``ALL``), or is not propagated (``NONE``).  ``evidence_fields``
    can restrict propagation to selected :class:`ComponentEvidence` fields.
    """

    def __init__(  # noqa:C901
        self,
        predecessor: Any = None,
        successors: Optional[Iterable[Any]] = None,
        *,
        source: Any = None,
        targets: Optional[Iterable[Any]] = None,
        target: Any = None,
        kind: Optional[Union[ContinuityKind, str]] = None,
        relation: Optional[Union[ContinuityKind, str]] = None,
        issue_owner: Any = None,
        owner: Any = None,
        evidence_scope: Optional[Union[EvidenceScope, str, bool, Iterable[str]]] = None,
        share_evidence: Optional[bool] = None,
        evidence_fields: Optional[Union[str, Iterable[str]]] = None,
        carry_remediation_history: bool = True,
        share_remediation_history: Optional[bool] = None,
        remediation_scope: Optional[Union[EvidenceScope, str, bool]] = None,
        label: Optional[str] = None,
    ) -> None:
        if predecessor is None:
            predecessor = source
        elif source is not None and not self._same_reference(source, predecessor):
            raise ValueError('predecessor and source declare different components')
        if predecessor is None:
            raise ValueError('a continuity declaration requires a predecessor')

        declared_successors = successors
        if declared_successors is None:
            declared_successors = targets
        if declared_successors is None and target is not None:
            declared_successors = (target,)
        if declared_successors is None:
            raise ValueError('a continuity declaration requires at least one successor')

        normalized_successors = self._successor_tuple(declared_successors)
        if targets is not None and normalized_successors != self._successor_tuple(targets):
            raise ValueError('successors and targets declare different components')
        if not normalized_successors:
            raise ValueError('a continuity declaration requires at least one successor')

        if relation is not None:
            if kind is not None and kind != relation:
                raise ValueError('kind and relation declare different continuity kinds')
            kind = relation
        if kind is None:
            kind = ContinuityKind.SPLIT if len(normalized_successors) > 1 else ContinuityKind.CONTINUATION
        elif not isinstance(kind, ContinuityKind):
            kind = ContinuityKind(kind)

        if owner is not None:
            if issue_owner is not None and not self._same_reference(issue_owner, owner):
                raise ValueError('issue_owner and owner declare different components')
            issue_owner = owner
        if issue_owner is not None:
            matched_owner = self._match_successor(issue_owner, normalized_successors)
            if matched_owner is None:
                raise ValueError('issue_owner must be one of the declared successors')
            issue_owner = matched_owner

        if share_evidence is not None:
            if evidence_scope is not None:
                raise ValueError('evidence_scope and share_evidence are mutually exclusive')
            evidence_scope = EvidenceScope.ALL if share_evidence else EvidenceScope.NONE
        if evidence_scope is None:
            evidence_scope = EvidenceScope.ALL
        elif isinstance(evidence_scope, bool):
            evidence_scope = EvidenceScope.ALL if evidence_scope else EvidenceScope.NONE
        elif isinstance(evidence_scope, str):
            try:
                evidence_scope = EvidenceScope(evidence_scope)
            except ValueError:
                evidence_fields = (evidence_scope,)
                evidence_scope = EvidenceScope.ALL
        elif not isinstance(evidence_scope, EvidenceScope):
            evidence_fields = tuple(evidence_scope)
            evidence_scope = EvidenceScope.ALL

        if share_remediation_history is not None:
            carry_remediation_history = share_remediation_history
        if remediation_scope is None:
            remediation_scope = EvidenceScope.OWNER
        elif isinstance(remediation_scope, bool):
            remediation_scope = EvidenceScope.ALL if remediation_scope else EvidenceScope.OWNER
        elif isinstance(remediation_scope, str):
            remediation_scope = EvidenceScope(remediation_scope)

        if isinstance(evidence_fields, str):
            normalized_evidence_fields = frozenset((evidence_fields,))
        elif evidence_fields is None:
            normalized_evidence_fields = None
        else:
            normalized_evidence_fields = frozenset(evidence_fields)

        self.predecessor = predecessor
        self.successors = normalized_successors
        self.kind = kind
        self.issue_owner = issue_owner
        self.evidence_scope = evidence_scope
        self.evidence_fields = normalized_evidence_fields
        self.carry_remediation_history = carry_remediation_history
        self.remediation_scope = remediation_scope
        self.label = label

    @property
    def source(self) -> Any:
        return self.predecessor

    @property
    def targets(self) -> Tuple[Any, ...]:
        return self.successors

    @property
    def owner(self) -> Any:
        return self.issue_owner

    @property
    def is_split(self) -> bool:
        return self.kind is ContinuityKind.SPLIT or len(self.successors) > 1

    @property
    def is_rename(self) -> bool:
        return self.kind is ContinuityKind.RENAME

    @property
    def evidence_policy(self) -> EvidenceScope:
        return self.evidence_scope

    @property
    def share_evidence(self) -> bool:
        return self.evidence_scope is not EvidenceScope.NONE

    @property
    def share_remediation_history(self) -> bool:
        return self.carry_remediation_history

    @staticmethod
    def _successor_tuple(value: Any) -> Tuple[Any, ...]:
        if isinstance(value, (Component, BomRef, str)):
            return (value,)
        return tuple(value)

    @staticmethod
    def _same_reference(left: Any, right: Any) -> bool:
        if left is right:
            return True
        try:
            return bool(left == right)
        except (TypeError, ValueError):
            return False

    @classmethod
    def _match_successor(cls, candidate: Any, successors: Tuple[Any, ...]) -> Any:
        candidate_tokens = cls._reference_tokens(candidate)
        for successor in successors:
            if cls._same_reference(candidate, successor):
                return successor
            if candidate_tokens & cls._reference_tokens(successor):
                return successor
        return None

    @staticmethod
    def _reference_tokens(value: Any) -> frozenset:
        tokens = set()
        if isinstance(value, Component):
            tokens.add(value.name)
            if value.bom_ref.value is not None:
                tokens.add(value.bom_ref.value)
            if value.purl is not None:
                tokens.add(str(value.purl))
        elif isinstance(value, BomRef):
            if value.value is not None:
                tokens.add(value.value)
        elif isinstance(value, str):
            tokens.add(value)
        return frozenset(tokens)

    def __eq__(self, other: object) -> bool:
        if isinstance(other, ContinuityDeclaration):
            return (
                self.predecessor is other.predecessor
                and self.successors == other.successors
                and self.kind == other.kind
                and self.issue_owner is other.issue_owner
                and self.evidence_scope == other.evidence_scope
                and self.evidence_fields == other.evidence_fields
                and self.carry_remediation_history == other.carry_remediation_history
                and self.remediation_scope == other.remediation_scope
                and self.label == other.label
            )
        return False

    def __hash__(self) -> int:
        return hash((
            id(self.predecessor), tuple(id(s) for s in self.successors),
            self.kind, id(self.issue_owner), self.evidence_scope,
            self.evidence_fields, self.carry_remediation_history,
            self.remediation_scope, self.label,
        ))

    def __repr__(self) -> str:
        return (
            f'<ContinuityDeclaration kind={self.kind.value} '
            f'predecessor={self.predecessor!r} successors={self.successors!r}>'
        )


class IssueAttribution:
    """An issue and the component from which it originates."""

    def __init__(
        self, *,
        issue: Any,
        source: Any,
        owner: Any = None,
        evidence: Iterable[Any] = (),
        remediation_history: Iterable[Any] = (),
    ) -> None:
        self.issue = issue
        self.source = source
        self.owner = owner
        self.evidence = tuple(evidence)
        self.remediation_history = RemediationHistory(remediation_history)

    def __repr__(self) -> str:
        return f'<IssueAttribution issue={self.issue!r} source={self.source!r}>'

    def __eq__(self, other: object) -> bool:
        if isinstance(other, IssueAttribution):
            return (
                self.issue == other.issue
                and self.source is other.source
                and self.owner is other.owner
                and self.evidence == other.evidence
                and self.remediation_history == other.remediation_history
            )
        return False


class ComponentAttribution:
    """The resolved view of a single component."""

    def __init__(
        self, *,
        component: Any,
        issues: Iterable[Any] = (),
        evidence: Iterable[Any] = (),
        remediation_history: Iterable[Any] = (),
    ) -> None:
        self.component = component
        self.issues = tuple(issues)
        self.evidence = tuple(evidence)
        self.remediation_history = RemediationHistory(remediation_history)

    def __repr__(self) -> str:
        return (
            f'<ComponentAttribution component={self.component!r} '
            f'issues={len(self.issues)} evidence={len(self.evidence)} '
            f'remediations={len(self.remediation_history)}>'
        )

    def __eq__(self, other: object) -> bool:
        if isinstance(other, ComponentAttribution):
            return (
                self.component is other.component
                and self.issues == other.issues
                and self.evidence == other.evidence
                and self.remediation_history == other.remediation_history
            )
        return False


class VersionAttribution:
    """
    Offline, declaration-driven attribution ledger.

    The ledger accepts issues, evidence, and remediation records keyed by the
    component they belong to.  :meth:`resolve` applies all continuity
    declarations and produces the ownership/evidence/history views.  Resolution
    is repeatable: adding more input invalidates previous results and the next
    access recomputes from the complete input set.
    """

    @classmethod
    def from_declarations(
        cls,
        declarations: Iterable[ContinuityDeclaration],
        **kwargs: Any,
    ) -> 'VersionAttribution':
        return cls(declarations, **kwargs)

    def __init__(
        self,
        declarations: Iterable[ContinuityDeclaration] = (),
        *,
        continuity: Optional[Iterable[ContinuityDeclaration]] = None,
        continuities: Optional[Iterable[ContinuityDeclaration]] = None,
        continuity_declarations: Optional[Iterable[ContinuityDeclaration]] = None,
        issues: Any = None,
        evidence: Any = None,
        remediation_history: Any = None,
        histories: Any = None,
    ) -> None:
        for alias in (continuity, continuities, continuity_declarations):
            if alias is None:
                continue
            if declarations:
                raise ValueError('continuity declarations were supplied more than once')
            declarations = alias
        if histories is not None:
            if remediation_history is not None:
                raise ValueError('remediation history was supplied more than once')
            remediation_history = histories
        self._declarations: list[ContinuityDeclaration] = []
        self._issues: list[Tuple[Any, Any, Any]] = []  # issue, source, explicit owner
        self._evidence: list[Tuple[Any, Any]] = []  # evidence, source
        # issue, source/target, record, propagate-from-source
        self._remediations: list[Tuple[Any, Any, Optional[Any], bool]] = []
        self._components: dict[Any, Any] = {}
        self._component_keys: dict[int, Any] = {}
        self._resolved = False

        self.add_declarations(declarations)
        self.add_issues(issues)
        self.add_evidence_items(evidence)
        self.add_remediation_history(remediation_history)

    @property
    def declarations(self) -> Tuple[ContinuityDeclaration, ...]:
        return tuple(self._declarations)

    def add_declaration(self, declaration: ContinuityDeclaration) -> 'VersionAttribution':
        if isinstance(declaration, Mapping):
            declaration = ContinuityDeclaration(**declaration)
        if not isinstance(declaration, ContinuityDeclaration):
            raise TypeError('declaration must be a ContinuityDeclaration')
        self._declarations.append(declaration)
        self._register(declaration.predecessor)
        for successor in declaration.successors:
            self._register(successor)
        self._resolved = False
        return self

    def add_declarations(self, declarations: Iterable[ContinuityDeclaration]) -> 'VersionAttribution':
        if declarations is None:
            return self
        for declaration in declarations:
            self.add_declaration(declaration)
        return self

    declare = add_declaration
    add_continuity = add_declaration

    def add_issue(  # noqa:C901
        self,
        *args: Any,
        source: Any = None,
        issue: Any = None,
        owner: Any = None,
        remediation_history: Any = None,
        evidence: Any = None,
    ) -> 'VersionAttribution':
        """
        Associate an issue with its source component.

        For compatibility with callers that prefer ``(issue, source)`` order,
        the two positional values are swapped when only the second looks like a
        component.
        """
        if len(args) > 2:
            raise TypeError('add_issue accepts at most two positional arguments')
        if len(args) == 2:
            if source is not None or issue is not None:
                raise TypeError('add_issue received its positional and keyword arguments twice')
            source, issue = args
        elif len(args) == 1:
            if source is None and issue is None:
                source = args[0]
            elif source is None:
                source = args[0]
            elif issue is None:
                issue = args[0]
            else:
                raise TypeError('add_issue received too many values')
        if issue is None:
            raise ValueError('an issue is required')
        if not self._looks_like_component(source) and self._looks_like_component(issue):
            source, issue = issue, source
        if source is None and owner is not None:
            source = owner
        if source is None:
            raise ValueError('an issue source is required')

        self._register(source)
        if owner is not None:
            self._register(owner)
        self._issues.append((issue, source, owner))
        if evidence is not None:
            for item in self._as_items(evidence):
                self.add_evidence(source, item)
        if remediation_history is not None:
            for record in self._as_items(remediation_history):
                self._remediations.append((issue, source, record, True))
        self._resolved = False
        return self

    def add_issues(self, issues: Any) -> 'VersionAttribution':
        if issues is None:
            return self
        if isinstance(issues, Mapping):
            for source, source_issues in issues.items():
                for issue in self._as_items(source_issues):
                    self.add_issue(source, issue)
            return self
        for item in issues:
            if isinstance(item, IssueAttribution):
                self.add_issue(
                    item.source, item.issue, owner=item.owner,
                    evidence=item.evidence, remediation_history=item.remediation_history,
                )
            elif isinstance(item, (tuple, list)) and len(item) >= 2:
                self.add_issue(item[0], item[1], owner=item[2] if len(item) > 2 else None)
            else:
                raise TypeError('issues must map components to issues or contain IssueAttribution/tuples')
        return self

    def add_evidence(
        self,
        *args: Any,
        source: Any = None,
        evidence: Any = None,
    ) -> 'VersionAttribution':
        if len(args) > 2:
            raise TypeError('add_evidence accepts at most two positional arguments')
        if len(args) == 2:
            if source is not None or evidence is not None:
                raise TypeError('add_evidence received its positional and keyword arguments twice')
            source, evidence = args
        elif len(args) == 1:
            if source is None and evidence is None:
                source = args[0]
            elif source is None:
                source = args[0]
            else:
                evidence = args[0]
        if not self._looks_like_component(source) and self._looks_like_component(evidence):
            source, evidence = evidence, source
        if evidence is None:
            raise ValueError('evidence is required')
        self._register(source)
        for item in self._as_items(evidence):
            self._evidence.append((item, source))
        self._resolved = False
        return self

    def add_evidence_items(self, evidence: Any) -> 'VersionAttribution':
        if evidence is None:
            return self
        if isinstance(evidence, Mapping):
            for source, items in evidence.items():
                self.add_evidence(source, items)
            return self
        for item in evidence:
            if isinstance(item, (tuple, list)) and len(item) == 2:
                self.add_evidence(item[0], item[1])
            else:
                raise TypeError('evidence must map components to evidence or contain (component, evidence) pairs')
        return self

    def add_remediation(self, issue: Any, target: Any = None, record: Any = None) -> 'VersionAttribution':
        if record is None:
            record = target
            target = None
        if target is not None:
            self._register(target)
            self._remediations.append((issue, target, record, False))
        else:
            self._remediations.append((issue, None, record, True))
        self._resolved = False
        return self

    def add_remediation_history(self, history: Any) -> 'VersionAttribution':  # noqa:C901
        if history is None:
            return self
        if isinstance(history, Mapping):
            for key, records in history.items():
                for record in self._as_items(records):
                    if self._looks_like_component(key):
                        if isinstance(record, RemediationRecord):
                            self._remediations.append((record.issue, key, record.value, True))
                        elif isinstance(record, (tuple, list)) and len(record) == 2:
                            self._remediations.append((record[0], key, record[1], True))
                        else:
                            self._remediations.append((None, key, record, True))
                    else:
                        self._remediations.append((key, None, record, True))
            return self
        for item in history:
            if isinstance(item, RemediationRecord):
                if item.target is None:
                    self._remediations.append((item.issue, None, item.value, True))
                else:
                    self.add_remediation(item.issue, item.target, item.value)
            elif isinstance(item, (tuple, list)):
                if len(item) == 3:
                    self.add_remediation(item[0], item[1], item[2])
                elif len(item) == 2:
                    self._remediations.append((item[0], None, item[1], True))
                else:
                    raise TypeError('remediation history tuples need two or three values')
            else:
                raise TypeError('remediation history must be keyed by issue or contain records')
        return self

    add_history = add_remediation_history
    add_remediation_record = add_remediation
    record_remediation = add_remediation
    add_component_evidence = add_evidence
    attribute_issue = add_issue

    def resolve(self) -> 'VersionAttribution':  # noqa:C901
        declarations_by_source: dict[Any, list[ContinuityDeclaration]] = {}
        for declaration in self._declarations:
            for alias in self._aliases(declaration.predecessor):
                declarations_by_source.setdefault(alias, []).append(declaration)

        issue_records: dict[Any, Any] = {}
        issues_by_source: dict[Any, list[Any]] = {}
        issue_owners: dict[Any, dict[Any, Any]] = {}
        issue_source_owners: dict[Any, dict[Any, dict[Any, Any]]] = {}
        issue_assignments: dict[Any, list[Tuple[frozenset, Optional[ContinuityDeclaration]]]] = {}
        conflicts: list[AttributionConflict] = []

        for issue, source, explicit_owner in self._issues:
            issue_key = self._issue_key(issue)
            source_key = self._key(source)
            issue_records.setdefault(issue_key, issue)
            issues_by_source.setdefault(source_key, []).append(issue_key)
            owners = issue_owners.setdefault(issue_key, {})

            assignments: list[Tuple[frozenset, Optional[ContinuityDeclaration]]] = []
            if explicit_owner is not None:
                owner_key = self._key(explicit_owner)
                assignments.append((frozenset((owner_key,)), None))

            matching = self._declarations_for(source, declarations_by_source)
            for declaration in matching:
                owner_keys = self._issue_owner_keys(declaration)
                assignments.append((frozenset(owner_keys), declaration))

            if not assignments:
                assignments.append((frozenset((source_key,)), None))

            source_owners = issue_source_owners.setdefault(issue_key, {}).setdefault(source_key, {})
            for keys, _ in assignments:
                for key in keys:
                    owners.setdefault(key, self._component_for_key(key))
                    source_owners.setdefault(key, self._component_for_key(key))

            issue_assignments.setdefault(issue_key, []).extend(assignments)

        for issue_key, assignments in issue_assignments.items():
            distinct_assignments = {keys for keys, _ in assignments}
            if len(distinct_assignments) > 1:
                conflicts.append(AttributionConflict(
                    item=issue_records[issue_key],
                    owners=tuple(issue_owners[issue_key].values()),
                    reason='conflicting issue ownership declarations',
                    declarations=tuple(d for _, d in assignments if d is not None),
                    kind='issue',
                ))

        evidence_by_target: dict[Any, dict[Any, Any]] = {}
        for item, source in self._evidence:
            source_key = self._key(source)
            matching = self._declarations_for(source, declarations_by_source)
            if not matching:
                evidence_by_target.setdefault(source_key, {}).setdefault(self._evidence_key(item), item)
                continue

            for declaration in matching:
                if not declaration.evidence_scope:
                    continue
                if declaration.evidence_scope is EvidenceScope.NONE:
                    evidence_by_target.setdefault(source_key, {}).setdefault(self._evidence_key(item), item)
                    continue
                target_keys = self._evidence_target_keys(declaration)
                if declaration.evidence_scope is EvidenceScope.OWNER or declaration.evidence_fields is None:
                    projected = self._project_evidence(item, None)
                    field_key = None
                else:
                    projected = self._project_evidence(item, declaration.evidence_fields)
                    field_key = declaration.evidence_fields
                for target_key in target_keys:
                    key = (self._evidence_key(item), field_key)
                    evidence_by_target.setdefault(target_key, {}).setdefault(key, projected)
                if declaration.evidence_scope is EvidenceScope.ALL \
                        and declaration.evidence_fields is not None:
                    remainder_fields = _EVIDENCE_FIELDS - declaration.evidence_fields
                    if remainder_fields:
                        remainder = self._project_evidence(item, remainder_fields)
                        if self._evidence_has_content(remainder):
                            for target_key in self._issue_owner_keys(declaration):
                                key = (self._evidence_key(item), remainder_fields)
                                evidence_by_target.setdefault(target_key, {}).setdefault(key, remainder)

        remediation_by_target: dict[Any, dict[Any, list[Any]]] = {}

        def add_remediation_record(issue_key: Any, target_key: Any, record: Any) -> None:
            records = remediation_by_target.setdefault(target_key, {}).setdefault(issue_key, [])
            if not any(RemediationHistory._same_record(record, existing) for existing in records):
                records.append(record)

        for issue, source_or_target, record, propagate in self._remediations:
            if issue is None:
                if source_or_target is None:
                    continue
                issue_keys = tuple(issues_by_source.get(self._key(source_or_target), ()))
            else:
                issue_keys = (self._issue_key(issue),)
            for issue_key in issue_keys:
                if not propagate:
                    target_keys = (self._key(source_or_target),)
                elif source_or_target is None:
                    target_keys = tuple(issue_owners.get(issue_key, {}))
                else:
                    source_key = self._key(source_or_target)
                    matching = self._declarations_for(source_or_target, declarations_by_source)
                    if not matching:
                        target_keys = tuple(issue_source_owners.get(issue_key, {}).get(source_key, {
                            source_key: self._component_for_key(source_key),
                        }))
                    else:
                        targets: dict[Any, Any] = {}
                        for declaration in matching:
                            if not declaration.carry_remediation_history:
                                continue
                            for target_key in self._remediation_target_keys(declaration):
                                targets.setdefault(target_key, self._component_for_key(target_key))
                        target_keys = tuple(targets)
                for target_key in target_keys:
                    add_remediation_record(issue_key, target_key, record)

        self._result_issue_owners = {
            issue_key: tuple(owners.values())
            for issue_key, owners in issue_owners.items()
        }
        self._result_issue_records = issue_records
        self._result_evidence = evidence_by_target
        self._result_remediation = remediation_by_target
        self._result_conflicts = tuple(conflicts)
        self._resolved = True
        return self

    @property
    def conflicts(self) -> AttributionConflicts:
        self._ensure_resolved()
        return AttributionConflicts(self._result_conflicts)

    @property
    def has_conflicts(self) -> bool:
        return bool(self.conflicts)

    @property
    def issue_attributions(self) -> dict[Any, Tuple[Any, ...]]:
        self._ensure_resolved()
        return {
            self._result_issue_records[issue_key]: owners
            for issue_key, owners in self._result_issue_owners.items()
        }

    @property
    def issues(self) -> dict[Any, Tuple[Any, ...]]:
        return self.issue_attributions

    @property
    def owners(self) -> dict[Any, Tuple[Any, ...]]:
        return self.issue_attributions

    @property
    def evidence_attributions(self) -> dict[Any, Tuple[Any, ...]]:
        self._ensure_resolved()
        return {
            self._component_for_key(key): tuple(items.values())
            for key, items in self._result_evidence.items()
        }

    @property
    def evidence(self) -> dict[Any, Tuple[Any, ...]]:
        return self.evidence_attributions

    @property
    def remediation_histories(self) -> dict[Any, RemediationHistory]:
        self._ensure_resolved()
        return {
            self._component_for_key(key): self.remediation_history_for(self._component_for_key(key))
            for key in self._result_remediation
        }

    @property
    def histories(self) -> dict[Any, RemediationHistory]:
        return self.remediation_histories

    @property
    def remediation_history(self) -> dict[Any, RemediationHistory]:
        return self.remediation_histories

    def as_dict(self) -> dict[str, Any]:
        return {
            'issues': self.issue_attributions,
            'evidence': self.evidence_attributions,
            'remediation_history': self.remediation_histories,
            'conflicts': list(self.conflicts),
        }

    def issue_owners(self, issue: Any) -> Tuple[Any, ...]:
        self._ensure_resolved()
        return self._result_issue_owners.get(self._issue_key(issue), ())

    def owners_for_issue(self, issue: Any) -> Tuple[Any, ...]:
        return self.issue_owners(issue)

    get_issue_owners = issue_owners

    def issues_for(self, component: Any) -> Tuple[Any, ...]:
        self._ensure_resolved()
        key = self._key(component)
        return tuple(
            self._result_issue_records[issue_key]
            for issue_key, owners in self._result_issue_owners.items()
            if key in {self._key(owner) for owner in owners}
        )

    def evidence_for(self, component: Any) -> Tuple[Any, ...]:
        self._ensure_resolved()
        return tuple(self._result_evidence.get(self._key(component), {}).values())

    def evidence_of(self, component: Any) -> Tuple[Any, ...]:
        return self.evidence_for(component)

    get_evidence = evidence_for

    def remediation_history_for(
        self, component: Any, issue: Any = None,
    ) -> RemediationHistory:
        self._ensure_resolved()
        target = self._result_remediation.get(self._key(component), {})
        history = RemediationHistory()
        issue_key = self._issue_key(issue) if issue is not None else None
        for key, records in target.items():
            if issue_key is None or key == issue_key:
                for record in records:
                    history.append_unique(record)
        return history

    def history_for(
        self, component: Any, issue: Any = None,
    ) -> RemediationHistory:
        return self.remediation_history_for(component, issue)

    def remediations_for(
        self, component: Any, issue: Any = None,
    ) -> RemediationHistory:
        return self.remediation_history_for(component, issue)

    get_remediation_history = remediation_history_for

    def owner_of(self, issue: Any) -> Optional[Any]:
        owners = self.issue_owners(issue)
        return owners[0] if owners else None

    def is_owner(self, component: Any, issue: Any) -> bool:
        key = self._key(component)
        return any(self._key(owner) == key for owner in self.issue_owners(issue))

    def for_component(self, component: Any) -> ComponentAttribution:
        return ComponentAttribution(
            component=component,
            issues=self.issues_for(component),
            evidence=self.evidence_for(component),
            remediation_history=self.remediation_history_for(component),
        )

    def attribution_for(self, component: Any) -> ComponentAttribution:
        return self.for_component(component)

    attribute = resolve
    resolve_attribution = resolve
    attribute_versions = resolve

    def apply_to_components(self, components: Optional[Iterable[Any]] = None) -> None:
        """
        Apply resolved evidence and CycloneDX pedigree patches to components.

        Existing evidence and patches are merged, never replaced.  This helper
        is intentionally best-effort: arbitrary issue objects and remediation
        records remain available through the ledger without being forced into a
        CycloneDX schema field.
        """
        if components is None:
            components = tuple(self._components.values())
        for declaration in self._declarations:
            predecessor = declaration.predecessor
            if not isinstance(predecessor, Component):
                continue
            for successor in declaration.successors:
                if not isinstance(successor, Component) or successor is predecessor:
                    continue
                pedigree = successor.pedigree or Pedigree()
                pedigree.ancestors = list(pedigree.ancestors) + [predecessor]
                successor.pedigree = pedigree
        for component in components:
            if not isinstance(component, Component):
                continue
            evidence = self.evidence_for(component)
            if evidence:
                component.evidence = _merge_component_evidence(component.evidence, evidence)

            patch_values = [
                record for record in self.remediation_history_for(component)
                if isinstance(record, Patch)
            ]
            if patch_values:
                pedigree = component.pedigree or Pedigree()
                pedigree.patches = list(pedigree.patches) + patch_values
                component.pedigree = pedigree

    def apply(self, components: Optional[Iterable[Any]] = None) -> None:
        self.apply_to_components(components)

    def _ensure_resolved(self) -> None:
        if not self._resolved:
            self.resolve()

    def _issue_owner_keys(self, declaration: ContinuityDeclaration) -> Tuple[Any, ...]:
        if declaration.issue_owner is not None:
            return (self._key(declaration.issue_owner),)
        return tuple(self._key(successor) for successor in declaration.successors)

    def _evidence_target_keys(self, declaration: ContinuityDeclaration) -> Tuple[Any, ...]:
        if declaration.evidence_scope is EvidenceScope.ALL:
            return tuple(self._key(successor) for successor in declaration.successors)
        if declaration.evidence_scope is EvidenceScope.OWNER:
            return self._issue_owner_keys(declaration)
        return ()

    def _remediation_target_keys(self, declaration: ContinuityDeclaration) -> Tuple[Any, ...]:
        if declaration.remediation_scope is EvidenceScope.ALL:
            return tuple(self._key(successor) for successor in declaration.successors)
        if declaration.remediation_scope is EvidenceScope.NONE:
            return ()
        return self._issue_owner_keys(declaration)

    def _project_evidence(self, evidence: Any, fields: Optional[frozenset]) -> Any:
        if fields is None:
            # The same evidence may deliberately follow several successors.
            return evidence
        if not isinstance(evidence, ComponentEvidence):
            try:
                return copy.deepcopy(evidence)
            except Exception:
                return evidence
        projected = ComponentEvidence(
            identity=copy.deepcopy(evidence.identity) if 'identity' in fields else None,
            occurrences=copy.deepcopy(evidence.occurrences) if 'occurrences' in fields else None,
            callstack=copy.deepcopy(evidence.callstack) if 'callstack' in fields else None,
            licenses=copy.deepcopy(evidence.licenses) if 'licenses' in fields else None,
            copyright=copy.deepcopy(evidence.copyright) if 'copyright' in fields else None,
        )
        return projected

    @staticmethod
    def _evidence_has_content(evidence: Any) -> bool:
        if not isinstance(evidence, ComponentEvidence):
            return evidence is not None
        return bool(
            evidence.identity
            or evidence.occurrences
            or evidence.callstack is not None
            or evidence.licenses
            or evidence.copyright
        )

    def _register(self, component: Any) -> Any:
        key = self._key(component)
        self._components.setdefault(key, component)
        return key

    def _component_for_key(self, key: Any) -> Any:
        return self._components.get(key, key)

    def _key(self, component: Any) -> Any:
        if isinstance(component, Component):
            component_id = id(component)
            if component_id not in self._component_keys:
                self._component_keys[component_id] = ('component', component_id)
            return self._component_keys[component_id]
        if isinstance(component, BomRef):
            return ('bom-ref', component.value) if component.value else ('bom-ref-id', id(component))
        if isinstance(component, str):
            return ('string', component)
        if isinstance(component, Mapping):
            return ('mapping', tuple(sorted((str(k), repr(v)) for k, v in component.items())))
        try:
            hash(component)
        except TypeError:
            return ('object-id', id(component))
        return ('object', component)

    def _aliases(self, component: Any) -> Tuple[Any, ...]:
        aliases = [self._key(component)]
        if isinstance(component, Component):
            if component.bom_ref.value is not None:
                aliases.append(('bom-ref', component.bom_ref.value))
                aliases.append(('string', component.bom_ref.value))
            if component.purl is not None:
                aliases.append(('purl', str(component.purl)))
                aliases.append(('string', str(component.purl)))
            aliases.append(('string', component.name))
            if component.version is not None:
                aliases.append(('string', f'{component.name}@{component.version}'))
        elif isinstance(component, BomRef) and component.value is not None:
            aliases.append(('string', component.value))
        elif isinstance(component, str):
            aliases.append(('string', component))
        elif getattr(component, 'type', None) is not None and hasattr(component, 'name'):
            # packageurl.PackageURL-compatible reference
            aliases.append(('purl', str(component)))
            aliases.append(('string', str(component)))
        return tuple(dict.fromkeys(aliases))

    def _declarations_for(
        self, source: Any, declarations_by_source: Mapping[Any, list[ContinuityDeclaration]],
    ) -> list[ContinuityDeclaration]:
        found: dict[int, ContinuityDeclaration] = {}
        aliases = self._aliases(source)
        for declaration in declarations_by_source.get(aliases[0], ()):
            found.setdefault(id(declaration), declaration)
        for alias in aliases[1:]:
            for declaration in declarations_by_source.get(alias, ()):
                if isinstance(source, Component) and isinstance(declaration.predecessor, Component) \
                        and declaration.predecessor is not source:
                    # Same-looking coordinates on a distinct component are not
                    # enough to declare continuity; the caller's exact object
                    # reference wins.
                    continue
                found.setdefault(id(declaration), declaration)
        return list(found.values())

    @staticmethod
    def _issue_key(issue: Any) -> Any:
        if isinstance(issue, str):
            return ('issue-id', issue)
        issue_id = issue.get('id') if isinstance(issue, Mapping) else getattr(issue, 'id', None)
        if issue_id is not None:
            return ('issue-id', str(issue_id))
        try:
            hash(issue)
        except TypeError:
            return ('issue-object-id', id(issue))
        return ('issue-object', issue)

    @staticmethod
    def _evidence_key(evidence: Any) -> Any:
        try:
            hash(evidence)
        except TypeError:
            return ('evidence-object-id', id(evidence))
        return ('evidence-object', evidence)

    @staticmethod
    def _looks_like_component(value: Any) -> bool:
        return isinstance(value, (Component, BomRef))

    @staticmethod
    def _as_items(value: Any) -> Tuple[Any, ...]:
        if value is None:
            return ()
        if isinstance(value, (str, bytes, Mapping, Component, BomRef)):
            return (value,)
        try:
            return tuple(value)
        except TypeError:
            return (value,)


class RemediationRecord:
    """A simple issue/target/value tuple accepted by the remediation helpers."""

    def __init__(self, *, issue: Any, target: Any = None, value: Any = None) -> None:
        self.issue = issue
        self.target = target
        self.value = value

    def __repr__(self) -> str:
        return f'<RemediationRecord issue={self.issue!r} target={self.target!r}>'

    def __eq__(self, other: object) -> bool:
        if isinstance(other, RemediationRecord):
            return self.issue == other.issue and self.target is other.target and self.value == other.value
        return False


class BomVersionAttribution(VersionAttribution):
    """Convenience adapter that seeds the ledger from one or more BOMs."""

    @classmethod
    def from_boms(  # noqa:C901
        cls,
        boms: Iterable[Any],
        declarations: Iterable[ContinuityDeclaration] = (),
        *,
        include_vulnerabilities: bool = True,
        include_evidence: bool = True,
        include_patches: bool = True,
    ) -> 'BomVersionAttribution':
        ledger = cls(declarations)
        for bom in boms:
            components = tuple(bom._get_all_components())
            components_by_ref = {
                component.bom_ref.value: component
                for component in components
                if component.bom_ref.value is not None
            }

            if include_evidence:
                for component in components:
                    if component.evidence is not None:
                        ledger.add_evidence(component, component.evidence)

            if include_vulnerabilities:
                for vulnerability in bom.vulnerabilities:
                    for target in vulnerability.affects:
                        component = components_by_ref.get(target.ref)
                        if component is None and target.ref is None and len(components) == 1:
                            component = components[0]
                        if component is not None:
                            ledger.add_issue(
                                component, vulnerability,
                                remediation_history=(vulnerability.analysis,)
                                if vulnerability.analysis is not None else None,
                            )

            if include_patches:
                for component in components:
                    if component.pedigree is None:
                        continue
                    for patch in component.pedigree.patches:
                        for issue in patch.resolves:
                            ledger.add_remediation(issue, component, patch)
        return ledger


def attribute_versions(
    declarations: Iterable[ContinuityDeclaration],
    *,
    issues: Any = None,
    evidence: Any = None,
    remediation_history: Any = None,
) -> VersionAttribution:
    return VersionAttribution(
        declarations, issues=issues, evidence=evidence,
        remediation_history=remediation_history,
    ).resolve()


def attribute_version_history(
    declarations: Iterable[ContinuityDeclaration],
    *,
    issues: Any = None,
    evidence: Any = None,
    remediation_history: Any = None,
) -> VersionAttribution:
    return attribute_versions(
        declarations, issues=issues, evidence=evidence,
        remediation_history=remediation_history,
    )


def resolve_version_attribution(
    declarations: Iterable[ContinuityDeclaration],
    *,
    issues: Any = None,
    evidence: Any = None,
    remediation_history: Any = None,
) -> VersionAttribution:
    return attribute_versions(
        declarations, issues=issues, evidence=evidence,
        remediation_history=remediation_history,
    )


def attribute_bom_versions(
    boms: Iterable[Any],
    declarations: Iterable[ContinuityDeclaration] = (),
) -> BomVersionAttribution:
    return BomVersionAttribution.from_boms(boms, declarations).resolve()


def _merge_component_evidence(
    existing: Optional[ComponentEvidence],
    additions: Iterable[Any],
) -> Optional[ComponentEvidence]:
    evidence_items = [item for item in additions if isinstance(item, ComponentEvidence)]
    if existing is None and not evidence_items:
        return existing
    merged = ComponentEvidence(
        identity=tuple(existing.identity) if existing is not None else (),
        occurrences=tuple(existing.occurrences) if existing is not None else (),
        callstack=existing.callstack if existing is not None else None,
        licenses=tuple(existing.licenses) if existing is not None else (),
        copyright=tuple(existing.copyright) if existing is not None else (),
    )
    for item in evidence_items:
        merged.identity.update(item.identity)
        merged.occurrences.update(item.occurrences)
        if item.callstack is not None and merged.callstack is None:
            merged.callstack = copy.deepcopy(item.callstack)
        merged.licenses.update(item.licenses)
        merged.copyright.update(item.copyright)
    return merged


# Names used by callers in the wild and by earlier drafts of this feature.
AttributionEntry = IssueAttribution
AttributionRecord = RemediationRecord
AttributionResult = VersionAttribution
AttributionResolver = VersionAttribution
AttributionEngine = VersionAttribution
ComponentContinuity = ContinuityDeclaration
Continuity = ContinuityDeclaration
ContinuityResolver = VersionAttribution
ContinuityRelation = ContinuityKind
ContinuityType = ContinuityKind
EvidencePolicy = EvidenceScope
EvidencePropagation = EvidenceScope
OfflineVersionAttribution = VersionAttribution
OfflineVersionAttributor = VersionAttribution
OfflineVersionResolver = VersionAttribution
VersionAttributor = VersionAttribution
VersionContinuity = ContinuityDeclaration
VersionContinuityAttribution = VersionAttribution
