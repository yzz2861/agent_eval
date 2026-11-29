from __future__ import annotations

import copy
import re
from collections import defaultdict, deque
from collections.abc import Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import date
from enum import Enum
from typing import Any, TypeAlias
from uuid import UUID

from sigma.collection import SigmaCollection
from sigma.correlations import SigmaCorrelationRule
from sigma.filters import SigmaFilter
from sigma.processing.pipeline import ProcessingPipeline
from sigma.rule import SigmaRuleBase

RuleId: TypeAlias = UUID | str


class _StringEnum(str, Enum):
    def __str__(self) -> str:
        return self.value


class DependencyKind(_StringEnum):
    """Whether a dependency was declared directly, produced by a pipeline, or cannot be
    resolved inside the indexed collection."""

    DIRECT = "direct"
    TRANSFORMED = "transformed"
    EXTERNAL = "external"


class DependencyOrigin(_StringEnum):
    """The document construct that produced a dependency edge."""

    CORRELATION = "correlation"
    RELATED = "related"
    FILTER = "filter"
    PIPELINE = "pipeline"
    ASSOCIATION = "association"


class BlockerCode(_StringEnum):
    """Machine-readable reasons why automatic retirement is not safe."""

    UNKNOWN_TARGET = "unknown_target"
    DUPLICATE_RULE_ID = "duplicate_rule_id"
    DEPENDENCY_CYCLE = "dependency_cycle"
    MISSING_REPLACEMENT = "missing_replacement"
    REPLACEMENT_NOT_FOUND = "replacement_not_found"
    REPLACEMENT_NOT_EFFECTIVE = "replacement_not_effective"
    INCOMPLETE_REPLACEMENT_COVERAGE = "incomplete_replacement_coverage"
    REPLACEMENT_RETIRED = "replacement_retired"
    REPLACEMENT_DEPENDS_ON_RETIRED = "replacement_depends_on_retired"
    UNRESOLVED_EXTERNAL = "unresolved_external"


_UUID_RE = re.compile(
    r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-5][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-" r"[0-9a-fA-F]{12}"
)


def _normalize_rule_id(value: RuleId | str | UUID) -> RuleId:
    if isinstance(value, UUID):
        return value
    text = str(value)
    try:
        return UUID(text)
    except (ValueError, AttributeError):
        return text


def _rule_id(rule: SigmaRuleBase) -> RuleId:
    if rule.id is not None:
        return _normalize_rule_id(rule.id)
    if rule.name:
        return rule.name
    if rule.title:
        return rule.title
    return f"<anonymous:{id(rule)}>"


def _display_rule_id(rule_id: RuleId | None) -> str:
    return str(rule_id) if rule_id is not None else "<external>"


def _as_sequence(value: Any) -> Sequence[Any]:
    if value is None:
        return ()
    if isinstance(value, (str, bytes, UUID, SigmaRuleBase)):
        return (value,)
    if isinstance(value, Mapping):
        return (value,)
    if isinstance(value, Iterable):
        return tuple(value)
    return (value,)


@dataclass(frozen=True)
class RuleDependency:
    """A directed edge from a dependent rule to the rule it consumes.

    ``target`` is ``None`` for an unresolved external reference. ``kind`` is then
    :attr:`DependencyKind.EXTERNAL`, while ``origin`` still records whether the unresolved
    reference came from a correlation, related metadata, or a pipeline transformation.
    """

    source: RuleId
    target: RuleId | None
    kind: DependencyKind
    origin: DependencyOrigin
    reference: str
    relation: str = "reference"
    pipeline: str | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "source", _normalize_rule_id(self.source))
        if self.target is not None:
            object.__setattr__(self, "target", _normalize_rule_id(self.target))

    @property
    def external(self) -> bool:
        return self.target is None

    @property
    def dependent(self) -> RuleId:
        return self.source

    @property
    def dependency(self) -> RuleId | None:
        return self.target

    def to_dict(self) -> dict[str, Any]:
        return {
            "source": str(self.source),
            "target": str(self.target) if self.target is not None else None,
            "kind": self.kind.value,
            "origin": self.origin.value,
            "reference": self.reference,
            "relation": self.relation,
            "pipeline": self.pipeline,
        }


@dataclass(frozen=True)
class RuleAssociation:
    """Explicit association supplied by a caller when it is not represented in Sigma YAML."""

    source: RuleId
    target: RuleId
    relation: str = "associated"

    def __post_init__(self) -> None:
        object.__setattr__(self, "source", _normalize_rule_id(self.source))
        object.__setattr__(self, "target", _normalize_rule_id(self.target))


@dataclass(frozen=True)
class PipelineDependencyError:
    rule_id: RuleId
    pipeline: str
    message: str

    def to_dict(self) -> dict[str, str]:
        return {
            "rule_id": str(self.rule_id),
            "pipeline": self.pipeline,
            "message": self.message,
        }


@dataclass(frozen=True, init=False)
class RuleReplacement:
    """Replacement declaration for a retired rule.

    ``covers`` names the dependent rules whose references the replacement can serve. If it is
    omitted, the caller asserts that the replacement covers every dependent rule. A non-empty set
    is an exact coverage declaration and missing dependents block the plan.
    """

    old_id: RuleId
    new_id: RuleId
    covers: frozenset[RuleId] | None
    effective: bool
    effective_on: date | None
    reason: str | None

    def __init__(
        self,
        old_id: RuleId | None = None,
        new_id: RuleId | None = None,
        *,
        old: RuleId | None = None,
        new: RuleId | None = None,
        covers: Iterable[RuleId] | None = None,
        covered_dependents: Iterable[RuleId] | None = None,
        effective: bool | None = None,
        active: bool | None = None,
        effective_on: date | str | None = None,
        effective_from: date | str | None = None,
        reason: str | None = None,
    ) -> None:
        old_value = old_id if old_id is not None else old
        new_value = new_id if new_id is not None else new
        if old_value is None or new_value is None:
            raise ValueError("RuleReplacement requires old_id and new_id")
        if covers is None and covered_dependents is not None:
            covers = covered_dependents
        if effective_on is None and effective_from is not None:
            effective_on = effective_from
        if isinstance(effective_on, str):
            effective_on = date.fromisoformat(effective_on)
        if effective is None:
            effective = True if active is None else active
        object.__setattr__(self, "old_id", _normalize_rule_id(old_value))
        object.__setattr__(self, "new_id", _normalize_rule_id(new_value))
        object.__setattr__(
            self,
            "covers",
            frozenset(_normalize_rule_id(item) for item in covers) if covers is not None else None,
        )
        object.__setattr__(self, "effective", bool(effective))
        object.__setattr__(self, "effective_on", effective_on)
        object.__setattr__(self, "reason", reason)

    @property
    def old(self) -> RuleId:
        return self.old_id

    @property
    def new(self) -> RuleId:
        return self.new_id

    @property
    def replacement_id(self) -> RuleId:
        return self.new_id

    @property
    def coverage(self) -> frozenset[RuleId] | None:
        return self.covers

    @property
    def active(self) -> bool:
        return self.effective

    def is_effective(self, as_of: date | None = None) -> bool:
        if not self.effective:
            return False
        return self.effective_on is None or self.effective_on <= (as_of or date.today())

    def covers_dependent(self, dependent: RuleId) -> bool:
        return self.covers is None or dependent in self.covers

    def to_dict(self) -> dict[str, Any]:
        return {
            "old_id": str(self.old_id),
            "new_id": str(self.new_id),
            "covers": None if self.covers is None else sorted(str(i) for i in self.covers),
            "effective": self.effective,
            "effective_on": self.effective_on.isoformat() if self.effective_on else None,
            "reason": self.reason,
        }


@dataclass(frozen=True)
class RetirementBlocker:
    code: BlockerCode
    message: str
    target: RuleId | None = None
    dependent: RuleId | None = None
    replacement: RuleId | None = None
    chain: tuple[RuleId, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code.value,
            "message": self.message,
            "target": str(self.target) if self.target is not None else None,
            "dependent": str(self.dependent) if self.dependent is not None else None,
            "replacement": str(self.replacement) if self.replacement is not None else None,
            "chain": [str(rule_id) for rule_id in self.chain],
        }


@dataclass(frozen=True)
class RetirementBatch:
    """A release batch. Batches are ordered; rules inside one batch can be retired together."""

    index: int
    rule_ids: tuple[RuleId, ...]

    @property
    def rules(self) -> tuple[RuleId, ...]:
        return self.rule_ids

    @property
    def ids(self) -> tuple[RuleId, ...]:
        return self.rule_ids

    @property
    def size(self) -> int:
        return len(self.rule_ids)

    def to_dict(self) -> dict[str, Any]:
        return {
            "index": self.index,
            "rule_ids": [str(rule_id) for rule_id in self.rule_ids],
        }


@dataclass(frozen=True)
class RetirementPlan:
    targets: tuple[RuleId, ...]
    batches: tuple[RetirementBatch, ...]
    blockers: tuple[RetirementBlocker, ...]
    blocked_targets: frozenset[RuleId]
    external_items: tuple[RuleDependency, ...] = ()
    replacement_coverage: Mapping[RuleId, frozenset[RuleId]] = field(default_factory=dict)

    @property
    def can_execute(self) -> bool:
        """True only when the complete requested retirement can run without intervention."""
        return not self.blockers

    @property
    def can_auto_execute(self) -> bool:
        return self.can_execute

    @property
    def releasable_batches(self) -> tuple[RetirementBatch, ...]:
        return self.batches

    @property
    def release_batches(self) -> tuple[RetirementBatch, ...]:
        return self.batches

    @property
    def blocked(self) -> bool:
        return not self.can_execute

    def blocker_chains(self) -> dict[BlockerCode, tuple[tuple[RuleId, ...], ...]]:
        result: dict[BlockerCode, list[tuple[RuleId, ...]]] = defaultdict(list)
        for blocker in self.blockers:
            result[blocker.code].append(blocker.chain)
        return {code: tuple(chains) for code, chains in result.items()}

    def to_dict(self) -> dict[str, Any]:
        return {
            "can_execute": self.can_execute,
            "targets": [str(rule_id) for rule_id in self.targets],
            "batches": [batch.to_dict() for batch in self.batches],
            "blockers": [blocker.to_dict() for blocker in self.blockers],
            "blocked_targets": sorted(str(rule_id) for rule_id in self.blocked_targets),
            "external_items": [item.to_dict() for item in self.external_items],
            "replacement_coverage": {
                str(old_id): sorted(str(rule_id) for rule_id in covered)
                for old_id, covered in self.replacement_coverage.items()
            },
        }


_REFERENCE_KEYS = frozenset(
    {
        "base_rule",
        "base_rule_id",
        "correlation",
        "dependants",
        "associated_rule_ids",
        "associated_rules",
        "dependencies",
        "dependency",
        "depends",
        "depends_on",
        "parent",
        "parent_id",
        "parent_rule",
        "ref",
        "refs",
        "related",
        "related_rules",
        "replaced_by",
        "replacement",
        "replacement_id",
        "replacement_rules",
        "replaces",
        "reference",
        "references",
        "rule_id",
        "rule_ids",
        "rule_ref",
        "rule_reference",
        "source_rule",
        "source_rule_id",
        "source_rule_ids",
        "superseded_by",
        "supersedes",
    }
)


def _is_reference_key(key: str) -> bool:
    normalized = key.lower().replace("-", "_")
    return (
        normalized in _REFERENCE_KEYS
        or normalized.endswith("_dependencies")
        or normalized.endswith("_dependency")
        or normalized.endswith("_rule_ids")
        or normalized.endswith("_rule_id")
        or normalized.endswith("_refs")
        or normalized.endswith("_reference")
        or normalized.endswith("_references")
    )


def _reference_tokens(value: Any) -> Iterable[str]:
    if isinstance(value, str):
        matches = _UUID_RE.findall(value)
        if matches:
            yield from matches
        elif value.strip():
            yield value.strip()
    elif isinstance(value, UUID):
        yield str(value)
    elif isinstance(value, Mapping):
        for key, item in value.items():
            if _is_reference_key(str(key)) or str(key) in {"id", "rule", "rule_id", "target"}:
                yield from _reference_tokens(item)
            elif isinstance(item, (Mapping, list, tuple, set)):
                yield from _reference_tokens(item)
    elif isinstance(value, Iterable):
        for item in value:
            yield from _reference_tokens(item)


class RuleDependencyIndex:
    """Explicit dependency graph for a finite Sigma rule collection.

    Collection correlation references and ``related`` metadata become direct edges. Processing
    pipelines are applied to deep copies of the rules and rule references found in transformed
    custom attributes become transformed edges. References that do not resolve to a rule in the
    collection remain in the graph as external edges rather than being discarded.
    """

    def __init__(
        self,
        rules: Iterable[SigmaRuleBase] = (),
        edges: Iterable[RuleDependency] = (),
        duplicates: Mapping[RuleId, Iterable[SigmaRuleBase]] | None = None,
        pipeline_errors: Iterable[PipelineDependencyError] = (),
    ) -> None:
        self._rules: dict[RuleId, SigmaRuleBase] = {}
        self._rule_order: list[RuleId] = []
        self._names: dict[str, RuleId] = {}
        self._duplicates_rules: dict[RuleId, tuple[SigmaRuleBase, ...]] = {
            _normalize_rule_id(rule_id): tuple(items)
            for rule_id, items in (duplicates or {}).items()
        }
        self._pipeline_errors = tuple(pipeline_errors)
        for index, rule in enumerate(rules):
            rule_id = _rule_id(rule) if rule.id is not None else _anonymous_rule_id(rule, index)
            self._rules[rule_id] = rule
            self._rule_order.append(rule_id)
            if rule.name and rule.name not in self._names:
                self._names[rule.name] = rule_id

        unique_edges: dict[tuple[Any, ...], RuleDependency] = {}
        for edge in edges:
            key = (
                edge.source,
                edge.target,
                edge.kind,
                edge.origin,
                edge.reference,
                edge.relation,
                edge.pipeline,
            )
            unique_edges[key] = edge
        self._edges = tuple(unique_edges[key] for key in sorted(unique_edges, key=str))
        self._adjacency: dict[RuleId, list[RuleId]] = defaultdict(list)
        self._reverse: dict[RuleId, list[RuleId]] = defaultdict(list)
        for edge in self._edges:
            if edge.target is not None and edge.target not in self._adjacency[edge.source]:
                self._adjacency[edge.source].append(edge.target)
            if edge.target is not None and edge.source not in self._reverse[edge.target]:
                self._reverse[edge.target].append(edge.source)

    @classmethod
    def from_collection(
        cls,
        collection: SigmaCollection,
        *,
        pipelines: Iterable[ProcessingPipeline] = (),
        associations: Iterable[RuleAssociation | Mapping[str, Any] | Sequence[Any]] = (),
        reference_attributes: Iterable[str] | None = None,
        include_pipeline_errors: bool = True,
    ) -> RuleDependencyIndex:
        """Build an index from a collection, optional processing pipelines, and explicit
        associations.

        Pipeline errors are retained in ``pipeline_errors`` by default. They do not silently turn
        a lost transformed edge into a direct edge.
        """
        rules = [
            rule
            for rule in list(collection.rules) + list(collection.filters)
            if isinstance(rule, (SigmaRuleBase, SigmaFilter))
        ]
        duplicates = _find_duplicate_ids(rules)
        builder = _DependencyBuilder(rules, reference_attributes=reference_attributes)

        builder.add_collection_dependencies(collection)
        pipeline_errors: list[PipelineDependencyError] = []
        for pipeline_index, pipeline in enumerate(pipelines):
            label = pipeline.name or f"pipeline[{pipeline_index}]"
            for rule in rules:
                if isinstance(rule, SigmaFilter):
                    continue
                try:
                    transformed = copy.deepcopy(rule)
                    pipeline.apply(transformed)
                    builder.add_transformed_attributes(transformed, label)
                except Exception as error:  # A pipeline condition or transform can reject a rule.
                    if include_pipeline_errors:
                        pipeline_errors.append(
                            PipelineDependencyError(_rule_id(rule), label, str(error))
                        )

        for association in associations:
            builder.add_association(_coerce_association(association))

        return cls(
            rules=rules,
            edges=builder.edges,
            duplicates=duplicates,
            pipeline_errors=pipeline_errors,
        )

    @classmethod
    def from_rules(
        cls,
        rules: Iterable[SigmaRuleBase],
        *,
        pipelines: Iterable[ProcessingPipeline] = (),
        associations: Iterable[RuleAssociation | Mapping[str, Any] | Sequence[Any]] = (),
        reference_attributes: Iterable[str] | None = None,
    ) -> RuleDependencyIndex:
        rule_list = list(rules)
        collection = SigmaCollection(rule_list, resolve_references=False)
        return cls.from_collection(
            collection,
            pipelines=pipelines,
            associations=associations,
            reference_attributes=reference_attributes,
        )

    build = from_collection

    @property
    def rules(self) -> Mapping[RuleId, SigmaRuleBase]:
        return self._rules

    @property
    def rule_ids(self) -> tuple[RuleId, ...]:
        return tuple(self._rule_order)

    @property
    def edges(self) -> tuple[RuleDependency, ...]:
        return self._edges

    @property
    def duplicates(self) -> Mapping[RuleId, tuple[SigmaRuleBase, ...]]:
        return self._duplicates_rules

    @property
    def pipeline_errors(self) -> tuple[PipelineDependencyError, ...]:
        return self._pipeline_errors

    @property
    def external_items(self) -> tuple[RuleDependency, ...]:
        return tuple(edge for edge in self._edges if edge.external)

    @property
    def external_references(self) -> tuple[RuleDependency, ...]:
        return self.external_items

    def __len__(self) -> int:
        return len(self._rules)

    def __iter__(self) -> Iterator[RuleId]:
        return iter(self._rule_order)

    def __getitem__(self, rule_id: RuleId) -> SigmaRuleBase:
        normalized = self.resolve(rule_id)
        if normalized is None or normalized not in self._rules:
            raise KeyError(rule_id)
        return self._rules[normalized]

    def resolve(self, rule_id: RuleId | SigmaRuleBase) -> RuleId | None:
        if isinstance(rule_id, SigmaRuleBase):
            candidate: RuleId = _rule_id(rule_id)
        else:
            candidate = _normalize_rule_id(rule_id)
        if candidate in self._rules:
            return candidate
        if isinstance(rule_id, str) and rule_id in self._names:
            return self._names[rule_id]
        return None

    def dependencies_of(self, rule_id: RuleId | SigmaRuleBase) -> tuple[RuleId, ...]:
        source = self.resolve(rule_id)
        if source is None:
            return ()
        return tuple(self._adjacency.get(source, ()))

    def dependents_of(self, rule_id: RuleId | SigmaRuleBase) -> tuple[RuleId, ...]:
        target = self.resolve(rule_id)
        if target is None:
            return ()
        return tuple(self._reverse.get(target, ()))

    def _runtime_dependents_of(self, rule_id: RuleId) -> tuple[RuleId, ...]:
        informational = {"related:obsolete", "related:renamed", "related:similar"}
        return tuple(
            dict.fromkeys(
                edge.source
                for edge in self._edges
                if edge.target == rule_id and edge.relation not in informational
            )
        )

    def edges_for(self, rule_id: RuleId | SigmaRuleBase) -> tuple[RuleDependency, ...]:
        resolved = self.resolve(rule_id)
        return tuple(
            edge for edge in self._edges if edge.source == resolved or edge.target == resolved
        )

    def shortest_path(
        self, source: RuleId | SigmaRuleBase, target: RuleId | SigmaRuleBase
    ) -> tuple[RuleId, ...] | None:
        start = self.resolve(source)
        end = self.resolve(target)
        if start is None or end is None:
            return None
        queue: deque[RuleId] = deque([start])
        previous: dict[RuleId, RuleId | None] = {start: None}
        while queue:
            current = queue.popleft()
            if current == end:
                path: list[RuleId] = []
                cursor: RuleId | None = current
                while cursor is not None:
                    path.append(cursor)
                    cursor = previous[cursor]
                return tuple(reversed(path))
            for neighbor in sorted(self._adjacency.get(current, ()), key=str):
                if neighbor not in previous:
                    previous[neighbor] = current
                    queue.append(neighbor)
        return None

    def reachable_dependents(self, seeds: Iterable[RuleId | SigmaRuleBase]) -> frozenset[RuleId]:
        """Return the seeds and everything that (transitively) depends on them."""
        resolved = {resolved for seed in seeds if (resolved := self.resolve(seed)) is not None}
        result = set(resolved)
        queue = deque(resolved)
        while queue:
            current = queue.popleft()
            for dependent in self._reverse.get(current, ()):
                if dependent not in result:
                    result.add(dependent)
                    queue.append(dependent)
        return frozenset(result)

    def strongly_connected_components(self) -> tuple[tuple[RuleId, ...], ...]:
        index = 0
        indices: dict[RuleId, int] = {}
        low_links: dict[RuleId, int] = {}
        stack: list[RuleId] = []
        on_stack: set[RuleId] = set()
        components: list[tuple[RuleId, ...]] = []

        def visit(node: RuleId) -> None:
            nonlocal index
            indices[node] = index
            low_links[node] = index
            index += 1
            stack.append(node)
            on_stack.add(node)
            for neighbor in self._adjacency.get(node, ()):
                if neighbor not in indices:
                    visit(neighbor)
                    low_links[node] = min(low_links[node], low_links[neighbor])
                elif neighbor in on_stack:
                    low_links[node] = min(low_links[node], indices[neighbor])
            if low_links[node] == indices[node]:
                component: list[RuleId] = []
                while True:
                    member = stack.pop()
                    on_stack.remove(member)
                    component.append(member)
                    if member == node:
                        break
                components.append(tuple(reversed(component)))

        for node in self._rule_order:
            if node not in indices:
                visit(node)
        for node in sorted(self._adjacency, key=str):
            if node not in indices:
                visit(node)
        return tuple(components)

    def _shortest_cycle_in_component(self, component: frozenset[RuleId]) -> tuple[RuleId, ...]:
        best: tuple[RuleId, ...] | None = None
        for start in sorted(component, key=str):
            for neighbor in sorted(self._adjacency.get(start, ()), key=str):
                if neighbor not in component:
                    continue
                if neighbor == start:
                    candidate = (start, start)
                else:
                    queue: deque[RuleId] = deque([neighbor])
                    previous: dict[RuleId, RuleId | None] = {neighbor: None}
                    while queue and start not in previous:
                        current = queue.popleft()
                        for next_node in sorted(self._adjacency.get(current, ()), key=str):
                            if next_node not in component or next_node in previous:
                                continue
                            previous[next_node] = current
                            if next_node == start:
                                break
                            queue.append(next_node)
                    if start not in previous:
                        continue
                    reverse_path: list[RuleId] = []
                    cursor: RuleId | None = start
                    while cursor is not None:
                        reverse_path.append(cursor)
                        cursor = previous.get(cursor)
                    candidate = (start, *reversed(reverse_path[1:]), start)
                if best is None or (len(candidate), tuple(map(str, candidate))) < (
                    len(best),
                    tuple(map(str, best)),
                ):
                    best = candidate
        if best is None:
            raise ValueError("component is not cyclic")
        return best

    def cycles(self) -> tuple[tuple[RuleId, ...], ...]:
        cycles: list[tuple[RuleId, ...]] = []
        for component in self.strongly_connected_components():
            component_set = frozenset(component)
            cyclic = len(component) > 1 or any(
                edge.target == component[0]
                for edge in self._edges
                if edge.source == component[0] and edge.target is not None
            )
            if cyclic:
                cycles.append(self._shortest_cycle_in_component(component_set))
        return tuple(cycles)

    def plan_retirement(
        self,
        retire: Iterable[RuleId | SigmaRuleBase] | RuleId | SigmaRuleBase,
        *,
        replacements: Mapping[RuleId, Any] | Iterable[RuleReplacement] = (),
        replacement_coverage: Mapping[RuleId, Iterable[RuleId]] | None = None,
        as_of: date | str | None = None,
        require_replacements: bool = False,
        allow_external_replacements: bool = False,
        strict_external: bool = False,
    ) -> RetirementPlan:
        """Validate and batch a requested retirement without modifying the collection."""
        if isinstance(as_of, str):
            as_of = date.fromisoformat(as_of)
        effective_date = as_of or date.today()
        target_request = _as_sequence(retire)
        targets: list[RuleId] = []
        unknown_targets: list[RuleId] = []
        for target in target_request:
            resolved = self.resolve(target)  # type: ignore[arg-type]
            if resolved is None:
                candidate = (
                    _rule_id(target)
                    if isinstance(target, SigmaRuleBase)
                    else _normalize_rule_id(target)
                )
                unknown_targets.append(candidate)
            elif resolved not in targets:
                targets.append(resolved)
        target_set = frozenset(targets)
        replacement_map = _normalize_replacements(replacements, replacement_coverage)
        blockers: list[RetirementBlocker] = []
        blocked_targets: set[RuleId] = set()

        for target in unknown_targets:
            blockers.append(
                RetirementBlocker(
                    BlockerCode.UNKNOWN_TARGET,
                    f"Retirement target '{target}' is not present in the dependency index",
                    target=target,
                    chain=(target,),
                )
            )

        if target_set:
            for duplicate_id, duplicate_rules in sorted(
                self._duplicates_rules.items(), key=lambda i: str(i[0])
            ):
                if duplicate_id in target_set:
                    blocked_targets.add(duplicate_id)
                locations = ", ".join(
                    str(rule.source) if rule.source is not None else rule.title
                    for rule in duplicate_rules
                )
                blockers.append(
                    RetirementBlocker(
                        BlockerCode.DUPLICATE_RULE_ID,
                        f"Rule id '{duplicate_id}' is defined {len(duplicate_rules)} times: {locations}",
                        target=duplicate_id,
                        chain=(duplicate_id,),
                    )
                )

        impacted = self.reachable_dependents(targets)
        for component in self.strongly_connected_components():
            component_set = frozenset(component)
            if not component_set.intersection(impacted):
                continue
            cyclic = len(component) > 1 or any(
                edge.source == component[0] and edge.target == component[0] for edge in self._edges
            )
            if not cyclic:
                continue
            cycle = self._shortest_cycle_in_component(component_set)
            cycle_targets = component_set.intersection(target_set)
            if not cycle_targets:
                # A kept dependent that is part of a cycle still prevents a safe automatic plan.
                cycle_targets = {
                    target
                    for target in targets
                    if any(self.shortest_path(component[0], target) is not None for _ in (0,))
                }
            blocked_targets.update(cycle_targets)
            blockers.append(
                RetirementBlocker(
                    BlockerCode.DEPENDENCY_CYCLE,
                    "Dependency cycle prevents automatic retirement: "
                    + " -> ".join(_display_rule_id(item) for item in cycle),
                    target=next(iter(sorted(cycle_targets, key=str)), component[0]),
                    chain=cycle,
                )
            )

        for target in targets:
            if target in blocked_targets:
                continue
            dependent_rules = [
                dependent
                for dependent in self._runtime_dependents_of(target)
                if dependent not in target_set and dependent != target
            ]
            declared = replacement_map.get(target, ())
            effective_replacements = [rep for rep in declared if rep.is_effective(effective_date)]

            if not dependent_rules:
                if require_replacements and not declared:
                    blocked_targets.add(target)
                    blockers.append(
                        RetirementBlocker(
                            BlockerCode.MISSING_REPLACEMENT,
                            f"Rule '{target}' requires an explicit replacement",
                            target=target,
                            chain=(target,),
                        )
                    )
                elif declared and not effective_replacements:
                    blocked_targets.add(target)
                    blockers.append(
                        RetirementBlocker(
                            BlockerCode.REPLACEMENT_NOT_EFFECTIVE,
                            f"No declared replacement for rule '{target}' is effective on {effective_date}",
                            target=target,
                            replacement=declared[0].new_id,
                            chain=(target, declared[0].new_id),
                        )
                    )
                continue

            if not declared:
                blocked_targets.add(target)
                for dependent in sorted(dependent_rules, key=str):
                    chain = self._chain_from(dependent, target)
                    blockers.append(
                        RetirementBlocker(
                            BlockerCode.MISSING_REPLACEMENT,
                            f"Rule '{dependent}' still depends on retired rule '{target}' and no replacement is declared",
                            target=target,
                            dependent=dependent,
                            chain=chain,
                        )
                    )
                continue

            if not effective_replacements:
                blocked_targets.add(target)
                for dependent in sorted(dependent_rules, key=str):
                    blockers.append(
                        RetirementBlocker(
                            BlockerCode.REPLACEMENT_NOT_EFFECTIVE,
                            f"Replacement for '{target}' is not effective on {effective_date} while '{dependent}' still depends on it",
                            target=target,
                            dependent=dependent,
                            replacement=declared[0].new_id,
                            chain=self._chain_from(dependent, target) + (declared[0].new_id,),
                        )
                    )
                continue

            missing_dependents = [
                dependent
                for dependent in dependent_rules
                if not any(rep.covers_dependent(dependent) for rep in effective_replacements)
            ]
            if missing_dependents:
                blocked_targets.add(target)
                for dependent in sorted(missing_dependents, key=str):
                    blockers.append(
                        RetirementBlocker(
                            BlockerCode.INCOMPLETE_REPLACEMENT_COVERAGE,
                            f"Declared replacement for '{target}' does not cover dependent '{dependent}'",
                            target=target,
                            dependent=dependent,
                            replacement=effective_replacements[0].new_id,
                            chain=self._chain_from(dependent, target),
                        )
                    )

            for replacement in declared:
                if replacement.new_id in target_set:
                    blocked_targets.add(target)
                    blockers.append(
                        RetirementBlocker(
                            BlockerCode.REPLACEMENT_RETIRED,
                            f"Replacement '{replacement.new_id}' for '{target}' is itself retired",
                            target=target,
                            replacement=replacement.new_id,
                            chain=self._chain_from(target, replacement.new_id),
                        )
                    )
                if replacement.new_id not in self._rules and not allow_external_replacements:
                    blocked_targets.add(target)
                    blockers.append(
                        RetirementBlocker(
                            BlockerCode.REPLACEMENT_NOT_FOUND,
                            f"Replacement '{replacement.new_id}' for '{target}' is not present in the collection",
                            target=target,
                            replacement=replacement.new_id,
                            chain=(target, replacement.new_id),
                        )
                    )
                dependency_path = self._runtime_path(replacement.new_id, target)
                if dependency_path is not None and replacement.new_id not in target_set:
                    blocked_targets.add(target)
                    blockers.append(
                        RetirementBlocker(
                            BlockerCode.REPLACEMENT_DEPENDS_ON_RETIRED,
                            f"Replacement '{replacement.new_id}' still depends on retired rule '{target}'",
                            target=target,
                            replacement=replacement.new_id,
                            chain=dependency_path,
                        )
                    )

        relevant_external = tuple(edge for edge in self.external_items if edge.source in impacted)
        if strict_external:
            for edge in relevant_external:
                matching_targets = [
                    target
                    for target in targets
                    if self.shortest_path(edge.source, target) is not None
                ]
                blocked_targets.update(matching_targets)
                blockers.append(
                    RetirementBlocker(
                        BlockerCode.UNRESOLVED_EXTERNAL,
                        f"Rule '{edge.source}' references unresolved external item '{edge.reference}'",
                        target=matching_targets[0] if matching_targets else None,
                        dependent=edge.source,
                        chain=(edge.source, edge.reference),
                    )
                )

        blockers = sorted(
            _deduplicate_blockers(blockers),
            key=lambda blocker: (
                blocker.code.value,
                tuple(map(str, blocker.chain)),
                str(blocker.message),
            ),
        )
        eligible = [target for target in targets if target not in blocked_targets]
        batches = self._retirement_batches(eligible)
        coverage = {
            old_id: frozenset(
                dependent
                for rep in reps
                if rep.is_effective(effective_date)
                for dependent in (
                    rep.covers
                    if rep.covers is not None
                    else set(
                        dependent
                        for dependent in self._runtime_dependents_of(old_id)
                        if dependent not in target_set and dependent != old_id
                    )
                )
            )
            for old_id, reps in replacement_map.items()
        }
        return RetirementPlan(
            targets=tuple(targets),
            batches=batches,
            blockers=tuple(blockers),
            blocked_targets=frozenset(blocked_targets),
            external_items=relevant_external,
            replacement_coverage=coverage,
        )

    plan = plan_retirement

    def _chain_from(self, source: RuleId, target: RuleId) -> tuple[RuleId, ...]:
        return self.shortest_path(source, target) or (source, target)

    def _runtime_path(self, source: RuleId, target: RuleId) -> tuple[RuleId, ...] | None:
        """Find a consumption path, ignoring informational related-rule links."""
        start = self.resolve(source)
        end = self.resolve(target)
        if start is None or end is None:
            return None
        informational = {"related:obsolete", "related:renamed", "related:similar"}
        runtime_adjacency: dict[RuleId, list[RuleId]] = defaultdict(list)
        for edge in self._edges:
            if edge.target is not None and edge.relation not in informational:
                runtime_adjacency[edge.source].append(edge.target)
        queue: deque[RuleId] = deque([start])
        previous: dict[RuleId, RuleId | None] = {start: None}
        while queue:
            current = queue.popleft()
            if current == end:
                path: list[RuleId] = []
                cursor: RuleId | None = current
                while cursor is not None:
                    path.append(cursor)
                    cursor = previous[cursor]
                return tuple(reversed(path))
            for neighbor in sorted(set(runtime_adjacency.get(current, ())), key=str):
                if neighbor not in previous:
                    previous[neighbor] = current
                    queue.append(neighbor)
        return None

    def _retirement_batches(self, targets: Iterable[RuleId]) -> tuple[RetirementBatch, ...]:
        remaining = set(targets)
        order = {rule_id: index for index, rule_id in enumerate(self._rule_order)}
        batches: list[RetirementBatch] = []
        while remaining:
            layer = [
                rule_id
                for rule_id in remaining
                if not any(dependent in remaining for dependent in self._reverse.get(rule_id, ()))
            ]
            if not layer:
                raise RuntimeError("cycle remained after cycle blockers were applied")
            layer.sort(key=lambda rule_id: (order.get(rule_id, len(order)), str(rule_id)))
            batches.append(RetirementBatch(len(batches), tuple(layer)))
            remaining.difference_update(layer)
        return tuple(batches)

    def to_dict(self) -> dict[str, Any]:
        return {
            "rules": [
                {
                    "id": str(rule_id),
                    "title": self._rules[rule_id].title,
                    "type": type(self._rules[rule_id]).__name__,
                }
                for rule_id in self._rule_order
            ],
            "edges": [edge.to_dict() for edge in self._edges],
            "duplicates": {
                str(rule_id): [rule.title for rule in rules]
                for rule_id, rules in self._duplicates_rules.items()
            },
            "pipeline_errors": [error.to_dict() for error in self._pipeline_errors],
        }


def _anonymous_rule_id(rule: SigmaRuleBase, index: int) -> RuleId:
    return rule.name or rule.title or f"<anonymous:{index}>"


def _find_duplicate_ids(rules: Iterable[SigmaRuleBase]) -> dict[RuleId, tuple[SigmaRuleBase, ...]]:
    seen: dict[RuleId, list[SigmaRuleBase]] = defaultdict(list)
    for rule in rules:
        if rule.id is not None:
            seen[_normalize_rule_id(rule.id)].append(rule)
    return {rule_id: tuple(items) for rule_id, items in seen.items() if len(items) > 1}


def _coerce_association(
    association: RuleAssociation | Mapping[str, Any] | Sequence[Any],
) -> RuleAssociation:
    if isinstance(association, RuleAssociation):
        return association
    if isinstance(association, Mapping):
        return RuleAssociation(
            source=association["source"],
            target=association["target"],
            relation=str(association.get("relation", "associated")),
        )
    if len(association) < 2:
        raise ValueError("Association sequence requires source and target")
    return RuleAssociation(
        source=association[0],
        target=association[1],
        relation=str(association[2]) if len(association) > 2 else "associated",
    )


class _DependencyBuilder:
    def __init__(
        self,
        rules: Iterable[SigmaRuleBase],
        *,
        reference_attributes: Iterable[str] | None = None,
    ) -> None:
        self.rules = list(rules)
        self.edges: list[RuleDependency] = []
        self._rules_by_id: dict[RuleId, SigmaRuleBase] = {}
        self._names: dict[str, RuleId] = {}
        for index, rule in enumerate(self.rules):
            rule_id = _rule_id(rule) if rule.id is not None else _anonymous_rule_id(rule, index)
            self._rules_by_id.setdefault(rule_id, rule)
            if rule.name and rule.name not in self._names:
                self._names[rule.name] = rule_id
        self.reference_attributes = (
            frozenset(reference_attributes) if reference_attributes is not None else None
        )

    def _source_id(self, rule: SigmaRuleBase, index: int) -> RuleId:
        return _rule_id(rule) if rule.id is not None else _anonymous_rule_id(rule, index)

    def _resolve_reference(self, reference: str, resolved_rule: Any = None) -> RuleId | None:
        if isinstance(resolved_rule, SigmaRuleBase):
            candidate = _rule_id(resolved_rule)
            if candidate in self._rules_by_id:
                return candidate
        normalized = _normalize_rule_id(reference)
        if normalized in self._rules_by_id:
            return normalized
        return self._names.get(reference)

    def _add_reference(
        self,
        *,
        source: RuleId,
        reference: str,
        origin: DependencyOrigin,
        relation: str,
        resolved_rule: Any = None,
        pipeline: str | None = None,
    ) -> None:
        target = self._resolve_reference(reference, resolved_rule)
        kind = (
            DependencyKind.EXTERNAL
            if target is None
            else (
                DependencyKind.TRANSFORMED
                if origin is DependencyOrigin.PIPELINE
                else DependencyKind.DIRECT
            )
        )
        self.edges.append(
            RuleDependency(
                source=source,
                target=target,
                kind=kind,
                origin=origin,
                reference=reference,
                relation=relation,
                pipeline=pipeline,
            )
        )

    def add_collection_dependencies(self, collection: SigmaCollection) -> None:
        for index, rule in enumerate(self.rules):
            if isinstance(rule, SigmaFilter):
                filter_rules = getattr(getattr(rule, "filter", None), "rules", None)
                if isinstance(filter_rules, str):
                    continue
                for reference in filter_rules or ():
                    self._add_reference(
                        source=self._source_id(rule, index),
                        reference=reference.reference,
                        resolved_rule=getattr(reference, "rule", None),
                        origin=DependencyOrigin.FILTER,
                        relation="filter",
                    )
                continue

            if isinstance(rule, SigmaCorrelationRule):
                references = list(rule.referenced_rules)
                if not references and rule.rules is not None:
                    references = list(rule.rules)
                if not references and isinstance(rule.condition, Any):
                    getter = getattr(rule.condition, "get_referenced_rules", None)
                    if callable(getter):
                        references = [SigmaReferenceLike(item) for item in getter()]
                for reference in references:
                    self._add_reference(
                        source=self._source_id(rule, index),
                        reference=reference.reference,
                        resolved_rule=getattr(reference, "rule", None),
                        origin=DependencyOrigin.CORRELATION,
                        relation="correlation",
                    )

            related = getattr(rule, "related", None)
            if related is not None:
                for item in getattr(related, "related", ()):
                    self._add_reference(
                        source=self._source_id(rule, index),
                        reference=str(item.id),
                        origin=DependencyOrigin.RELATED,
                        relation=f"related:{item.type}",
                    )

    def add_transformed_attributes(self, rule: SigmaRuleBase, pipeline: str) -> None:
        source = self._source_id(rule, 0)
        for key, value in rule.custom_attributes.items():
            if self.reference_attributes is not None:
                if key not in self.reference_attributes:
                    continue
            elif not _is_reference_key(key):
                continue
            for reference in _reference_tokens(value):
                if self._resolve_reference(reference) == source:
                    continue
                self._add_reference(
                    source=source,
                    reference=reference,
                    origin=DependencyOrigin.PIPELINE,
                    relation=f"pipeline:{key}",
                    pipeline=pipeline,
                )

    def add_association(self, association: RuleAssociation) -> None:
        source = self._resolve_reference(str(association.source)) or association.source
        target = self._resolve_reference(str(association.target)) or association.target
        self._add_reference(
            source=source,
            reference=str(target),
            origin=DependencyOrigin.ASSOCIATION,
            relation=association.relation,
        )


@dataclass(frozen=True)
class SigmaReferenceLike:
    """Small adapter for rule names extracted from an extended correlation condition."""

    reference: str
    rule: Any = None


def _normalize_replacements(
    replacements: Mapping[RuleId, Any] | Iterable[RuleReplacement],
    coverage: Mapping[RuleId, Iterable[RuleId]] | None,
) -> dict[RuleId, tuple[RuleReplacement, ...]]:
    result: dict[RuleId, list[RuleReplacement]] = defaultdict(list)
    items: Iterable[tuple[RuleId | None, Any]]
    if isinstance(replacements, Mapping):
        items = replacements.items()
    else:
        items = ((None, replacement) for replacement in replacements)
    for old_id, value in items:
        values = _as_sequence(value)
        for item in values:
            if isinstance(item, RuleReplacement):
                replacement = item
            elif isinstance(item, Mapping):
                replacement = RuleReplacement(
                    old_id=old_id or item["old_id"],
                    new_id=item.get("new_id", item.get("new")),
                    covers=item.get("covers"),
                    effective=item.get("effective", True),
                    effective_on=item.get("effective_on"),
                    reason=item.get("reason"),
                )
            else:
                if old_id is None:
                    raise ValueError("Replacement iterable requires RuleReplacement items")
                replacement = RuleReplacement(old_id=old_id, new_id=item)
            result[replacement.old_id].append(replacement)

    for old_id, covered_dependents in (coverage or {}).items():
        normalized_old = _normalize_rule_id(old_id)
        normalized_coverage = frozenset(_normalize_rule_id(item) for item in covered_dependents)
        if normalized_old in result:
            result[normalized_old] = [
                RuleReplacement(
                    old_id=replacement.old_id,
                    new_id=replacement.new_id,
                    covers=normalized_coverage,
                    effective=replacement.effective,
                    effective_on=replacement.effective_on,
                    reason=replacement.reason,
                )
                for replacement in result[normalized_old]
            ]
    return {old_id: tuple(items) for old_id, items in result.items()}


def _deduplicate_blockers(blockers: Iterable[RetirementBlocker]) -> list[RetirementBlocker]:
    result: list[RetirementBlocker] = []
    seen: set[tuple[Any, ...]] = set()
    for blocker in blockers:
        key = (blocker.code, blocker.target, blocker.dependent, blocker.replacement, blocker.chain)
        if key not in seen:
            seen.add(key)
            result.append(blocker)
    return result


def build_dependency_index(
    collection: SigmaCollection,
    *,
    pipelines: Iterable[ProcessingPipeline] = (),
    associations: Iterable[RuleAssociation | Mapping[str, Any] | Sequence[Any]] = (),
    reference_attributes: Iterable[str] | None = None,
) -> RuleDependencyIndex:
    """Convenience wrapper around :meth:`RuleDependencyIndex.from_collection`."""
    return RuleDependencyIndex.from_collection(
        collection,
        pipelines=pipelines,
        associations=associations,
        reference_attributes=reference_attributes,
    )


def plan_retirement(
    collection_or_index: SigmaCollection | RuleDependencyIndex,
    retire: Iterable[RuleId | SigmaRuleBase] | RuleId | SigmaRuleBase,
    *,
    pipelines: Iterable[ProcessingPipeline] = (),
    associations: Iterable[RuleAssociation | Mapping[str, Any] | Sequence[Any]] = (),
    reference_attributes: Iterable[str] | None = None,
    **plan_kwargs: Any,
) -> RetirementPlan:
    """Build an index if needed and return a validated retirement plan."""
    index = (
        collection_or_index
        if isinstance(collection_or_index, RuleDependencyIndex)
        else build_dependency_index(
            collection_or_index,
            pipelines=pipelines,
            associations=associations,
            reference_attributes=reference_attributes,
        )
    )
    return index.plan_retirement(retire, **plan_kwargs)


Dependency = RuleDependency
RuleDependencyGraph = RuleDependencyIndex
Replacement = RuleReplacement
RetirementReport = RetirementPlan


__all__ = [
    "BlockerCode",
    "DependencyKind",
    "DependencyOrigin",
    "Dependency",
    "PipelineDependencyError",
    "RetirementBatch",
    "RetirementBlocker",
    "RetirementPlan",
    "RetirementReport",
    "RuleAssociation",
    "RuleDependency",
    "RuleDependencyGraph",
    "RuleDependencyIndex",
    "RuleId",
    "RuleReplacement",
    "Replacement",
    "build_dependency_index",
    "plan_retirement",
]
