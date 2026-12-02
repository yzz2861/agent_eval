"""
Relationship-driven deactivation (retirement) planning built on Peewee.

Domain scenario
----------------
When a sample project (``SampleProject`` / 样本项目) is retired it deactivates
its own tags (``ProjectTag`` / 标签) and import batches (``ImportBatch`` /
导入批次). Sampling locations (``SamplingLocation`` / 取样地点) are shared by
several projects through ``ProjectLocationLink`` rows.

The entry point in this module generates an explicit, auditable *deactivation
plan* from the Peewee model relationship graph and can submit it:

    plan = preview_project_retirement(project_id)   # dry run, no writes
    result = submit_plan(plan)                        # re-validate + execute

A one-call form is also available:

    plan_or_result = retire_project(project_id, preview=False)

Safety properties implemented here
---------------------------------
* Every deactivation is an explicit, parameterised ``UPDATE`` derived from the
  relationship graph. Database-native cascade (``ON DELETE CASCADE`` /
  recursive ORM deletion) is never used unless an edge is explicitly listed in
  ``allowed_native_edges``. Edge keys are accepted as
  ``"Source.field -> Target"`` strings, ``("Source", "field")`` tuples,
  :class:`EdgeKey` or :class:`RelationEdge`.
* The model relationship graph is analysed for cycles before submission. A
  cycle makes the plan unsubmittable; :class:`CycleDetectedError` carries the
  exact path (with the FK field on every hop) that causes the failure.
* Submission re-plans against the live database inside one transaction.
  Therefore a reference inserted by a second connection between preview and
  submit is observed: a sampling location still referenced by an active project
  is kept in the active roster instead of being deactivated.

The module also ships the canonical domain models and a small CLI::

    python deactivation_plan.py --db retirement.sqlite3 init-db --seed
    python deactivation_plan.py --db retirement.sqlite3 plan 1
    python deactivation_plan.py --db retirement.sqlite3 retire 1
"""

from __future__ import annotations

import argparse
import dataclasses
import hashlib
import json
import os
import sys
from collections import defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Callable, Iterable, Optional, Sequence

from peewee import (
    BooleanField,
    CharField,
    DateTimeField,
    ForeignKeyField,
    Model,
    SqliteDatabase,
)

__all__ = [
    # Exceptions
    'DeactivationPlanError', 'RootNotFoundError', 'CycleDetectedError',
    'PlanBlockedError',
    # Graph / model-relationship primitives
    'EdgeKey', 'RelationEdge', 'Cycle', 'RelationshipGraph',
    'normalize_edge_allowlist', 'edge_is_allowed',
    'apply_native_cascade_edges', 'create_tables_with_policy',
    # Plan objects
    'PlannedAction', 'DeactivationPlan', 'SubmissionResult',
    'GuardContext', 'KeepDecision', 'shared_active_reference_guard',
    # Core entry points
    'build_plan', 'generate_deactivation_plan', 'preview_retirement',
    'submit_plan', 'execute_plan', 'commit_plan', 'retire',
    # Domain models / helpers
    'database', 'SampleProject', 'ProjectTag', 'Tag', 'ImportBatch',
    'SamplingLocation', 'Location', 'ProjectLocationLink',
    'ProjectLocation', 'DOMAIN_MODELS', 'seed_demo',
    'preview_project_retirement', 'submit_project_retirement',
    'retire_project', 'main',
]

DEFAULT_DEACTIVATE_FIELD = 'is_active'

ACTION_DEACTIVATE = 'deactivate'
ACTION_KEEP = 'keep'
ACTION_NATIVE_CASCADE = 'native_cascade'
ACTION_SKIP = 'skip'


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------

class DeactivationPlanError(Exception):
    """Base class for all deactivation-planning errors."""


class RootNotFoundError(DeactivationPlanError):
    """The root row of the retirement plan does not exist."""


class PlanBlockedError(DeactivationPlanError):
    """A plan cannot be submitted (for example because the graph has a cycle)."""


class CycleDetectedError(PlanBlockedError):
    """Raised when a cyclic relationship graph prevents submission."""

    def __init__(self, cycles: Sequence['Cycle'], message: Optional[str] = None):
        self.cycles = list(cycles)
        self.cycle_paths = [cycle.path_text for cycle in self.cycles]
        self.cycle_path = self.cycle_paths[0] if self.cycle_paths else ''
        if message is None:
            message = (
                'Relationship cycle detected; deactivation plan cannot be '
                'submitted. Offending path: '
                + ' | '.join(self.cycle_paths)
            )
        super().__init__(message)


# ---------------------------------------------------------------------------
# Relationship graph derived from Peewee model metadata
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class EdgeKey:
    """Stable identifier of a foreign-key edge.

    ``target="*"`` is a wildcard used for two-part ``(source, field)`` specs.
    """

    source: str
    field: str
    target: str = '*'

    def __str__(self) -> str:
        if self.target == '*':
            return f'{self.source}.{self.field}'
        return f'{self.source}.{self.field} -> {self.target}'

    @classmethod
    def from_edge(cls, edge: 'RelationEdge') -> 'EdgeKey':
        return cls(edge.source.__name__, edge.field.name, edge.target.__name__)

    @classmethod
    def parse(cls, spec: Any) -> 'EdgeKey':
        """Parse a user-supplied edge specification."""
        if isinstance(spec, EdgeKey):
            return spec
        if isinstance(spec, RelationEdge):
            return cls.from_edge(spec)
        if isinstance(spec, ForeignKeyField):
            return cls(spec.model.__name__, spec.name, spec.rel_model.__name__)
        if isinstance(spec, str):
            text = spec.strip()
            if '->' in text or '→' in text:
                left, right = text.replace('→', '->').split('->', 1)
                source, field_name = _split_member(left)
                target = right.strip()
                return cls(source, field_name, target)
            source, field_name = _split_member(text)
            return cls(source, field_name, '*')
        if isinstance(spec, (tuple, list)):
            if len(spec) == 2:
                source, field_name = spec
                if isinstance(source, type) and issubclass(source, Model):
                    source = source.__name__
                return cls(str(source), str(field_name), '*')
            if len(spec) == 3:
                source, field_name, target = spec
                if isinstance(source, type) and issubclass(source, Model):
                    source = source.__name__
                if isinstance(target, type) and issubclass(target, Model):
                    target = target.__name__
                return cls(str(source), str(field_name), str(target))
        raise ValueError(f'Cannot interpret cascade edge specification: {spec!r}')


def _split_member(text: str) -> tuple[str, str]:
    text = text.strip()
    if '.' in text:
        source, field_name = text.rsplit('.', 1)
        return source.strip(), field_name.strip()
    return text, ''


@dataclass
class RelationEdge:
    """One foreign-key relationship: the FK lives on ``source`` and points to
    ``target``."""

    source: type[Model]
    field: ForeignKeyField
    target: type[Model]

    @property
    def key(self) -> EdgeKey:
        return EdgeKey.from_edge(self)

    @property
    def label(self) -> str:
        return str(self.key)

    @property
    def fk_column(self) -> str:
        return self.field.column_name

    @property
    def object_id_name(self) -> str:
        return self.field.object_id_name or self.fk_column

    @property
    def native_on_delete(self) -> str:
        return (self.field.on_delete or 'NO ACTION').upper()


@dataclass
class Cycle:
    """A directed cycle in the model relationship graph."""

    edges: list[RelationEdge]

    @property
    def models(self) -> list[type[Model]]:
        return [edge.source for edge in self.edges] + [self.edges[-1].target]

    @property
    def path_text(self) -> str:
        parts: list[str] = []
        for index, edge in enumerate(self.edges):
            if index == 0:
                parts.append(edge.source.__name__)
            parts.append(f'.{edge.field.name}')
            parts.append(' -> ')
            if index == len(self.edges) - 1:
                parts.append(edge.target.__name__)
            else:
                parts.append(edge.target.__name__)
        return ''.join(parts)

    def to_dict(self) -> dict[str, Any]:
        return {
            'path': self.path_text,
            'edges': [edge.label for edge in self.edges],
        }


class RelationshipGraph:
    """Directed graph of Peewee foreign-key edges among a set of models."""

    def __init__(self, models: Iterable[type[Model]]):
        self.models: list[type[Model]] = list(dict.fromkeys(list(models)))
        self.edges: list[RelationEdge] = []
        seen_keys: set[EdgeKey] = set()
        for model in self.models:
            for fk_field, rel_model in model._meta.refs.items():
                if not isinstance(fk_field, ForeignKeyField):
                    continue
                edge = RelationEdge(model, fk_field, rel_model)
                if edge.key in seen_keys:
                    continue
                seen_keys.add(edge.key)
                self.edges.append(edge)
        self._outgoing: dict[type[Model], list[RelationEdge]] = defaultdict(list)
        self._incoming: dict[type[Model], list[RelationEdge]] = defaultdict(list)
        for edge in self.edges:
            self._outgoing[edge.source].append(edge)
            self._incoming[edge.target].append(edge)

    @classmethod
    def for_root(cls, root_model: type[Model]) -> 'RelationshipGraph':
        """Collect the whole relationship component reachable from ``root_model``."""
        seen: list[type[Model]] = [root_model]
        seen_set: set[type[Model]] = {root_model}
        queue: deque[type[Model]] = deque([root_model])
        while queue:
            model = queue.popleft()
            for fk_field, rel_model in model._meta.refs.items():
                if isinstance(fk_field, ForeignKeyField) and rel_model not in seen_set:
                    seen_set.add(rel_model)
                    seen.append(rel_model)
                    queue.append(rel_model)
            for fk_field, owner_model in model._meta.backrefs.items():
                if isinstance(fk_field, ForeignKeyField) and owner_model not in seen_set:
                    seen_set.add(owner_model)
                    seen.append(owner_model)
                    queue.append(owner_model)
        return cls(seen)

    def outgoing(self, model: type[Model]) -> list[RelationEdge]:
        return list(self._outgoing.get(model, ()))

    def incoming(self, model: type[Model]) -> list[RelationEdge]:
        return list(self._incoming.get(model, ()))

    def find_cycles(self) -> list[Cycle]:
        """Return all unique directed cycles (DFS with the current path stack)."""
        color: dict[type[Model], int] = {model: 0 for model in self.models}
        path_models: list[type[Model]] = []
        path_edges: list[RelationEdge] = []
        cycles: list[Cycle] = []
        seen_cycle_keys: set[frozenset[EdgeKey]] = set()

        def visit(model: type[Model]) -> None:
            color[model] = 1
            path_models.append(model)
            for edge in self.outgoing(model):
                target = edge.target
                if target not in color:
                    # Edge points outside the collected component; treat the
                    # target as an extra node so self/outer cycles still show.
                    color[target] = 0
                    self.models.append(target)
                if color[target] == 1:
                    try:
                        start = len(path_models) - 1 - path_models[::-1].index(target)
                    except ValueError:
                        start = 0
                    cycle_edges = path_edges[start:] + [edge]
                    signature = frozenset(item.key for item in cycle_edges)
                    if signature not in seen_cycle_keys:
                        seen_cycle_keys.add(signature)
                        cycles.append(Cycle(cycle_edges))
                elif color[target] == 0:
                    path_edges.append(edge)
                    visit(target)
                    path_edges.pop()
            path_models.pop()
            color[model] = 2

        for model in list(self.models):
            if color.get(model, 0) == 0:
                visit(model)
        return cycles


def normalize_edge_allowlist(
    allowed: Optional[Iterable[Any]],
) -> set[EdgeKey]:
    """Normalize the user's explicit native-cascade edge allowlist."""
    if not allowed:
        return set()
    return {EdgeKey.parse(spec) for spec in allowed}


def edge_is_allowed(edge: RelationEdge, allowed: Iterable[EdgeKey]) -> bool:
    """Whether ``edge`` is explicitly permitted to use native cascade."""
    key = edge.key
    for spec in allowed:
        if spec.source != key.source or spec.field != key.field:
            continue
        if spec.target in ('*', key.target):
            return True
    return False


def apply_native_cascade_edges(
    models: Iterable[type[Model]],
    allowed_native_edges: Optional[Iterable[Any]] = None,
) -> RelationshipGraph:
    """Mutate FK fields on allowed edges to ``ON DELETE CASCADE``.

    Call before ``database.create_tables(...)`` so the emitted DDL carries the
    native cascade clause only for explicitly allowed edges.
    """
    graph = RelationshipGraph(models)
    allowed = normalize_edge_allowlist(allowed_native_edges)
    for edge in graph.edges:
        if edge_is_allowed(edge, allowed):
            edge.field.on_delete = 'CASCADE'
    return graph


def create_tables_with_policy(
    database: SqliteDatabase,
    models: Iterable[type[Model]],
    allowed_native_edges: Optional[Iterable[Any]] = None,
    *, safe: bool = True,
) -> RelationshipGraph:
    """Create tables, enabling native ``ON DELETE CASCADE`` only on allow-listed
    relationship edges."""
    models = list(models)
    graph = apply_native_cascade_edges(models, allowed_native_edges)
    database.create_tables(models, safe=safe)
    return graph


# ---------------------------------------------------------------------------
# Plan data structures
# ---------------------------------------------------------------------------

@dataclass
class PlannedAction:
    """One step of the deactivation plan."""

    kind: str
    model: type[Model]
    pk: Any = None
    field: str = DEFAULT_DEACTIVATE_FIELD
    value: Any = False
    reason: str = ''
    edge_label: Optional[str] = None
    detail: dict[str, Any] = dataclasses.field(default_factory=dict)

    @property
    def target_name(self) -> str:
        return f'{self.model.__name__}#{self.pk}'

    def statement(self) -> tuple[str, tuple[Any, ...]]:
        table = self.model._meta.table_name
        pk_column = self.model._meta.primary_key.column_name
        if self.kind == ACTION_DEACTIVATE:
            sql = (
                f'UPDATE "{table}" SET "{self.field}" = ? '
                f'WHERE "{pk_column}" = ?'
            )
            return sql, (self.value, self.pk)
        return f'-- {self.kind}: {self.target_name}', ()

    def to_dict(self) -> dict[str, Any]:
        sql, params = self.statement()
        return {
            'kind': self.kind,
            'model': self.model.__name__,
            'table': self.model._meta.table_name,
            'pk': self.pk,
            'field': self.field,
            'value': self.value,
            'reason': self.reason,
            'edge': self.edge_label,
            'sql': sql,
            'params': list(params),
            'detail': self.detail,
        }


@dataclass
class GuardContext:
    graph: RelationshipGraph
    database: Any
    candidate_model: type[Model]
    candidate_pk: Any
    candidate_row: Optional[Model]
    via_edge: Optional[RelationEdge]
    via_row: Optional[Model]
    root_model: type[Model]
    root_pk: Any
    deactivate_field: str
    deactivate_fields: dict[type[Model], str]


@dataclass
class KeepDecision:
    keep: bool
    reason: str = ''


Guard = Callable[[GuardContext], Any]


def _deactivate_field_for(
    model: type[Model],
    default_field: str,
    overrides: Optional[dict[type[Model], str]] = None,
) -> Optional[str]:
    if overrides and model in overrides:
        return overrides[model]
    if default_field in model._meta.fields:
        return default_field
    return None


def _row_pk(row: Model) -> Any:
    return row.get_id()


def shared_active_reference_guard(ctx: GuardContext) -> KeepDecision:
    """Keep a candidate resource while any *other active project/owner* still
    references it.

    Works for direct references (an active row has a FK to the candidate) and
    for association/connector rows (e.g. ``ProjectLocationLink``) whose other
    foreign key points at an active owner (e.g. ``SampleProject``). The
    retirement root itself is never counted as an external owner.
    """
    reasons: list[str] = []
    root_key = (ctx.root_model, ctx.root_pk)
    candidate_label = f'{ctx.candidate_model.__name__}#{ctx.candidate_pk}'

    for edge in ctx.graph.incoming(ctx.candidate_model):
        referencing_rows = list(
            edge.source.select().where(edge.field == ctx.candidate_pk)
        )
        for ref_row in referencing_rows:
            ref_pk = _row_pk(ref_row)
            ref_label = f'{edge.source.__name__}#{ref_pk}'
            ref_field = _deactivate_field_for(
                edge.source, ctx.deactivate_field, ctx.deactivate_fields
            )
            if ref_field is not None and bool(getattr(ref_row, ref_field)):
                if (edge.source, ref_pk) != root_key:
                    reasons.append(
                        f'active {ref_label} references {candidate_label} '
                        f'via {edge.label}'
                    )
                continue

            # Connector row: follow its other FKs to the owning entity.
            for owner_edge in ctx.graph.outgoing(edge.source):
                if owner_edge is edge:
                    continue
                owner_id = getattr(ref_row, owner_edge.object_id_name, None)
                if owner_id is None:
                    continue
                owner_model = owner_edge.target
                if (owner_model, owner_id) == root_key:
                    continue
                owner_field = _deactivate_field_for(
                    owner_model, ctx.deactivate_field, ctx.deactivate_fields
                )
                if owner_field is None:
                    continue
                owner_row = owner_model.get_or_none(
                    owner_model._meta.primary_key == owner_id
                )
                if owner_row is not None and bool(getattr(owner_row, owner_field)):
                    reasons.append(
                        f'active {owner_model.__name__}#{owner_id} references '
                        f'{candidate_label} through {ref_label} '
                        f'({owner_edge.label})'
                    )
    if reasons:
        return KeepDecision(True, '; '.join(reasons))
    return KeepDecision(False)


def _coerce_guard_result(result: Any) -> KeepDecision:
    if isinstance(result, KeepDecision):
        return result
    if isinstance(result, bool):
        return KeepDecision(result, 'custom guard kept the candidate' if result else '')
    if isinstance(result, str):
        return KeepDecision(bool(result), result)
    if result is None:
        return KeepDecision(False)
    if isinstance(result, tuple) and len(result) == 2:
        return KeepDecision(bool(result[0]), str(result[1] or ''))
    return KeepDecision(False)


@dataclass
class DeactivationPlan:
    """The generated (previewable, submittable) deactivation plan."""

    root_model: type[Model]
    root_pk: Any
    database: Any = field(default=None, repr=False, compare=False)
    deactivate_field: str = DEFAULT_DEACTIVATE_FIELD
    deactivate_fields: dict[type[Model], str] = field(
        default_factory=dict, repr=False, compare=False)
    allowed_native_edges: tuple[EdgeKey, ...] = ()
    guards: list[Guard] = field(default_factory=list, repr=False, compare=False)
    use_shared_guard: bool = True
    actions: list[PlannedAction] = field(default_factory=list)
    cycles: list[Cycle] = field(default_factory=list)
    generated_at: str = ''
    note: str = ''
    preview_counts: dict[str, int] = field(default_factory=dict)

    @property
    def blocked(self) -> bool:
        return bool(self.cycles)

    @property
    def cycle_path(self) -> str:
        return self.cycles[0].path_text if self.cycles else ''

    def actions_of(self, kind: str) -> list[PlannedAction]:
        return [action for action in self.actions if action.kind == kind]

    def deactivate_actions(self) -> list[PlannedAction]:
        return self.actions_of(ACTION_DEACTIVATE)

    def keep_actions(self) -> list[PlannedAction]:
        return self.actions_of(ACTION_KEEP)

    def native_actions(self) -> list[PlannedAction]:
        return self.actions_of(ACTION_NATIVE_CASCADE)

    def target_keys(self, kind: Optional[str] = None) -> set[tuple[str, str]]:
        actions = self.actions if kind is None else self.actions_of(kind)
        return {(action.model.__name__, str(action.pk)) for action in actions}

    def fingerprint(self) -> str:
        payload = [
            f'{self.root_model.__name__}:{self.root_pk}',
            self.deactivate_field,
            '|'.join(str(key) for key in sorted(self.allowed_native_edges, key=str)),
        ]
        for action in sorted(self.actions, key=lambda a: (a.kind, a.model.__name__, str(a.pk))):
            payload.append(f'{action.kind}:{action.model.__name__}:{action.pk}:'
                           f'{action.field}:{action.reason}')
        return hashlib.sha256('\n'.join(payload).encode('utf-8')).hexdigest()[:16]

    def options_kwargs(self) -> dict[str, Any]:
        return {
            'deactivate_field': self.deactivate_field,
            'deactivate_fields': dict(self.deactivate_fields),
            'allowed_native_edges': list(self.allowed_native_edges),
            'guards': list(self.guards),
            'use_shared_guard': self.use_shared_guard,
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            'root': f'{self.root_model.__name__}#{self.root_pk}',
            'generated_at': self.generated_at,
            'fingerprint': self.fingerprint(),
            'status': 'blocked' if self.blocked else 'ready',
            'note': self.note,
            'cycles': [cycle.to_dict() for cycle in self.cycles],
            'deactivate_field': self.deactivate_field,
            'allowed_native_edges': [str(key) for key in self.allowed_native_edges],
            'counts': self.preview_counts,
            'actions': [action.to_dict() for action in self.actions],
        }

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), ensure_ascii=False, indent=indent, default=str)

    def render_text(self) -> str:
        lines: list[str] = []
        lines.append('=' * 72)
        lines.append('Deactivation plan / 停用计划')
        lines.append('-' * 72)
        lines.append(f'Root / 根对象: {self.root_model.__name__}#{self.root_pk}')
        lines.append(f'Generated at / 生成时间: {self.generated_at}')
        lines.append(f'Deactivation field / 停用字段: {self.deactivate_field}')
        allowed = ', '.join(str(key) for key in self.allowed_native_edges) or '(none)'
        lines.append(f'Native-cascade edges / 原生级联白名单: {allowed}')
        lines.append(f'Fingerprint: {self.fingerprint()}')

        if self.blocked:
            lines.append('')
            lines.append('STATUS: BLOCKED - submission is refused / 状态: 已阻断，禁止提交')
            for cycle in self.cycles:
                lines.append('')
                lines.append('Cycle path causing failure / 导致无法提交的环路径:')
                lines.append(f'  ! {cycle.path_text}')
            lines.append('=' * 72)
            return '\n'.join(lines)

        lines.append('STATUS: READY / 状态: 可提交')
        deactivates = self.deactivate_actions()
        keeps = self.keep_actions()
        natives = self.native_actions()
        lines.append('')
        lines.append(f'Explicit deactivation steps / 显式停用步骤 ({len(deactivates)}):')
        if not deactivates:
            lines.append('  (none)')
        for index, action in enumerate(self._execution_order(deactivates), start=1):
            sql, params = action.statement()
            lines.append(f'  {index:>2}. [{action.model.__name__}#{action.pk}] '
                         f'set {action.field}={action.value!r}')
            lines.append(f'      SQL: {sql}')
            lines.append(f'      PARAMS: {tuple(params)}')
            if action.reason:
                lines.append(f'      REASON: {action.reason}')

        lines.append('')
        lines.append(f'Kept in active roster / 保留在有效清单 ({len(keeps)}):')
        if not keeps:
            lines.append('  (none)')
        for action in keeps:
            lines.append(f'  - {action.target_name} ({action.model._meta.table_name})')
            if action.reason:
                lines.append(f'      REASON: {action.reason}')

        lines.append('')
        lines.append(f'Native-cascade delegated edges / 原生级联边 ({len(natives)}):')
        if not natives:
            lines.append('  (none - all propagation is planned explicitly)')
        for action in natives:
            lines.append(f'  - {action.edge_label}: {action.reason}')
        lines.append('=' * 72)
        return '\n'.join(lines)

    @staticmethod
    def _execution_order(actions: Sequence[PlannedAction]) -> list[PlannedAction]:
        root_actions = [a for a in actions if a.detail.get('is_root')]
        others = [a for a in actions if not a.detail.get('is_root')]
        return others + root_actions


@dataclass
class SubmissionResult:
    """Outcome of submitting a :class:`DeactivationPlan`."""

    plan: DeactivationPlan
    preview_plan: Optional[DeactivationPlan] = None
    executed: list[PlannedAction] = field(default_factory=list)
    kept: list[PlannedAction] = field(default_factory=list)
    native_actions: list[PlannedAction] = field(default_factory=list)
    drift: list[str] = field(default_factory=list)
    updated_counts: dict[str, int] = field(default_factory=dict)
    committed: bool = False
    database: Any = field(default=None, repr=False, compare=False)

    def active_pks(self, model: type[Model], field_name: str = DEFAULT_DEACTIVATE_FIELD) -> list[Any]:
        return [row.get_id() for row in model.select().where(getattr(model, field_name) == True)]  # noqa: E712

    def render_text(self) -> str:
        lines = ['=' * 72, 'Submission result / 提交结果', '-' * 72]
        lines.append(f'Committed / 已提交: {self.committed}')
        lines.append(f'Executed updates / 执行停用: {len(self.executed)}')
        for table, count in sorted(self.updated_counts.items()):
            lines.append(f'  - {table}: {count} row(s) updated')
        lines.append(f'Kept / 保留: {len(self.kept)}')
        for action in self.kept:
            lines.append(f'  - {action.target_name} — {action.reason}')
        lines.append(f'Native cascade edges / 原生级联边: {len(self.native_actions)}')
        for action in self.native_actions:
            lines.append(f'  - {action.edge_label} — {action.reason}')
        if self.drift:
            lines.append('')
            lines.append('Reconciliation vs preview / 与预览的差异:')
            for item in self.drift:
                lines.append(f'  * {item}')
        lines.append('=' * 72)
        return '\n'.join(lines)


# ---------------------------------------------------------------------------
# Plan generation
# ---------------------------------------------------------------------------

class _ClosureCollector:
    """Walks relationship rows and collects deactivation/keep actions."""

    def __init__(
        self,
        database: Any,
        graph: RelationshipGraph,
        plan: DeactivationPlan,
        allowed: set[EdgeKey],
    ):
        self.db = database
        self.graph = graph
        self.plan = plan
        self.allowed = allowed
        self.actions: list[PlannedAction] = []
        self.owned_seen: set[tuple[type[Model], Any]] = set()
        self.resource_seen: set[tuple[type[Model], Any]] = set()
        self.native_emitted: set[EdgeKey] = set()

    def collect(self, root_row: Model) -> list[PlannedAction]:
        root_model = type(root_row)
        root_pk = _row_pk(root_row)
        root_key = (root_model, root_pk)

        root_field = _deactivate_field_for(
            root_model, self.plan.deactivate_field, self.plan.deactivate_fields
        )
        if root_field is None:
            raise DeactivationPlanError(
                f'Root model {root_model.__name__} has no deactivation field '
                f'{self.plan.deactivate_field!r}'
            )
        root_action = PlannedAction(
            kind=ACTION_DEACTIVATE,
            model=root_model,
            pk=root_pk,
            field=root_field,
            reason='retirement root / 退场根对象',
            detail={'is_root': True},
        )
        self.actions.append(root_action)
        self.owned_seen.add(root_key)

        worklist: deque[tuple[type[Model], Any, Model]] = deque(
            [(root_model, root_pk, root_row)]
        )
        while worklist:
            model, pk, row = worklist.popleft()
            self._expand_incoming(model, pk, row, root_key, worklist)
            if (model, pk) != root_key:
                self._scan_outgoing_resources(model, pk, row, root_key)

        return self.actions

    def _expand_incoming(
        self,
        model: type[Model],
        pk: Any,
        row: Model,
        root_key: tuple[type[Model], Any],
        worklist: deque,
    ) -> None:
        for edge in self.graph.incoming(model):
            if edge_is_allowed(edge, self.allowed):
                if edge.key not in self.native_emitted:
                    self.native_emitted.add(edge.key)
                    self.actions.append(PlannedAction(
                        kind=ACTION_NATIVE_CASCADE,
                        model=edge.source,
                        pk=None,
                        edge_label=edge.label,
                        reason=(
                            'explicitly allowed native cascade; propagation '
                            f'delegated to FK {edge.field.column_name} '
                            f'(ON DELETE {edge.native_on_delete})'
                        ),
                        detail={'on_delete': edge.native_on_delete},
                    ))
                continue

            child_rows = list(edge.source.select().where(edge.field == pk))
            for child in child_rows:
                child_pk = _row_pk(child)
                child_key = (edge.source, child_pk)
                if child_key in self.owned_seen:
                    continue
                self.owned_seen.add(child_key)
                child_field = _deactivate_field_for(
                    edge.source, self.plan.deactivate_field, self.plan.deactivate_fields
                )
                if child_field is not None:
                    self.actions.append(PlannedAction(
                        kind=ACTION_DEACTIVATE,
                        model=edge.source,
                        pk=child_pk,
                        field=child_field,
                        reason=(f'owned dependent of {model.__name__}#{pk} '
                                f'via {edge.label}'),
                        edge_label=edge.label,
                    ))
                worklist.append((edge.source, child_pk, child))

    def _scan_outgoing_resources(
        self,
        model: type[Model],
        pk: Any,
        row: Model,
        root_key: tuple[type[Model], Any],
    ) -> None:
        for edge in self.graph.outgoing(model):
            fk_value = getattr(row, edge.object_id_name, None)
            if fk_value is None:
                continue
            candidate_model = edge.target
            candidate_key = (candidate_model, fk_value)
            if candidate_key == root_key or candidate_key in self.resource_seen:
                continue
            self.resource_seen.add(candidate_key)

            candidate_row = candidate_model.get_or_none(
                candidate_model._meta.primary_key == fk_value
            )
            ctx = GuardContext(
                graph=self.graph,
                database=self.db,
                candidate_model=candidate_model,
                candidate_pk=fk_value,
                candidate_row=candidate_row,
                via_edge=edge,
                via_row=row,
                root_model=root_key[0],
                root_pk=root_key[1],
                deactivate_field=self.plan.deactivate_field,
                deactivate_fields=self.plan.deactivate_fields,
            )
            kept, reason = self._evaluate_guards(ctx)
            if kept:
                self.actions.append(PlannedAction(
                    kind=ACTION_KEEP,
                    model=candidate_model,
                    pk=fk_value,
                    reason=reason or 'protected by a relationship guard',
                    edge_label=edge.label,
                ))
                continue

            candidate_field = _deactivate_field_for(
                candidate_model, self.plan.deactivate_field, self.plan.deactivate_fields
            )
            if candidate_field is None:
                self.actions.append(PlannedAction(
                    kind=ACTION_SKIP,
                    model=candidate_model,
                    pk=fk_value,
                    reason='model has no deactivation field; nothing to deactivate',
                    edge_label=edge.label,
                ))
            else:
                self.actions.append(PlannedAction(
                    kind=ACTION_DEACTIVATE,
                    model=candidate_model,
                    pk=fk_value,
                    field=candidate_field,
                    reason=(f'related resource reached via {model.__name__}#{pk} '
                            f'-> {edge.label}; no active external reference'),
                    edge_label=edge.label,
                ))

    def _evaluate_guards(self, ctx: GuardContext) -> tuple[bool, str]:
        guards = list(self.plan.guards)
        if self.plan.use_shared_guard:
            guards.insert(0, shared_active_reference_guard)
        reasons: list[str] = []
        for guard in guards:
            decision = _coerce_guard_result(guard(ctx))
            if decision.keep:
                reasons.append(decision.reason)
        if reasons:
            return True, ' | '.join(r for r in reasons if r)
        return False, ''


def build_plan(
    database: Any,
    root_model: type[Model],
    root_pk: Any,
    *,
    deactivate_field: str = DEFAULT_DEACTIVATE_FIELD,
    deactivate_fields: Optional[dict[type[Model], str]] = None,
    allowed_native_edges: Optional[Iterable[Any]] = None,
    guards: Optional[Sequence[Guard]] = None,
    use_shared_guard: bool = True,
    graph: Optional[RelationshipGraph] = None,
    raise_on_cycle: bool = False,
    generated_at: Optional[datetime] = None,
) -> DeactivationPlan:
    """Generate the deactivation plan for retiring ``root_model`` row
    ``root_pk``.

    This is the preview entry point: it only reads the database and returns a
    :class:`DeactivationPlan`; no rows are modified.
    """
    graph = graph or RelationshipGraph.for_root(root_model)
    cycles = graph.find_cycles()
    allowed = normalize_edge_allowlist(allowed_native_edges)
    plan = DeactivationPlan(
        root_model=root_model,
        root_pk=root_pk,
        database=database,
        deactivate_field=deactivate_field,
        deactivate_fields=dict(deactivate_fields or {}),
        allowed_native_edges=tuple(sorted(allowed, key=str)),
        guards=list(guards or []),
        use_shared_guard=use_shared_guard,
        cycles=cycles,
        generated_at=(generated_at or datetime.now()).isoformat(timespec='seconds'),
    )
    if cycles:
        plan.note = (
            'Relationship cycle detected; submit_plan() will refuse to execute.'
        )
        if raise_on_cycle:
            raise CycleDetectedError(cycles)
        plan.preview_counts = {
            'cycle': len(cycles),
            ACTION_DEACTIVATE: 0,
            ACTION_KEEP: 0,
            ACTION_NATIVE_CASCADE: 0,
        }
        return plan

    root_row = root_model.get_or_none(root_model._meta.primary_key == root_pk)
    if root_row is None:
        raise RootNotFoundError(
            f'{root_model.__name__} with primary key {root_pk!r} does not exist'
        )

    collector = _ClosureCollector(database, graph, plan, allowed)
    plan.actions = collector.collect(root_row)
    counts: dict[str, int] = defaultdict(int)
    tables: dict[str, int] = defaultdict(int)
    for action in plan.actions:
        counts[action.kind] += 1
        if action.kind == ACTION_DEACTIVATE:
            tables[action.model._meta.table_name] += 1
    counts['tables'] = len(tables)
    counts['rows'] = sum(tables.values())
    plan.preview_counts = dict(counts)
    plan.preview_counts['tables_detail'] = dict(tables)
    return plan


# Readable aliases for the preview/generation entry.
generate_deactivation_plan = build_plan
preview_retirement = build_plan


def _plan_drift(preview: DeactivationPlan, live: DeactivationPlan) -> list[str]:
    def index(plan: DeactivationPlan) -> dict[tuple[str, str], PlannedAction]:
        return {
            (action.kind, action.model.__name__, str(action.pk)): action
            for action in plan.actions
        }

    before = index(preview)
    after = index(live)
    drift: list[str] = []
    for key, old_action in before.items():
        new_action = after.get((key[0], key[1], key[2]))
        if new_action is None:
            replacement = next(
                (a for a in live.actions
                 if a.model.__name__ == key[1] and str(a.pk) == key[2]),
                None,
            )
            if replacement is not None and replacement.kind != old_action.kind:
                drift.append(
                    f'{key[1]}#{key[2]}: preview={old_action.kind} -> '
                    f'submit={replacement.kind}'
                    + (f' ({replacement.reason})' if replacement.reason else '')
                )
        elif new_action.kind != old_action.kind:
            drift.append(
                f'{key[1]}#{key[2]}: preview={old_action.kind} -> '
                f'submit={new_action.kind}'
                + (f' ({new_action.reason})' if new_action.reason else '')
            )
    for key, new_action in after.items():
        target = (new_action.model.__name__, str(new_action.pk))
        before_targets = {(action.model.__name__, str(action.pk))
                          for action in preview.actions}
        if key not in before and target not in before_targets:
            drift.append(
                f'{key[1]}#{key[2]}: added during re-plan as {new_action.kind}'
                + (f' ({new_action.reason})' if new_action.reason else '')
            )
    return drift


def submit_plan(
    plan: DeactivationPlan,
    database: Any = None,
    *,
    reconcile: bool = True,
) -> SubmissionResult:
    """Submit a previewed plan.

    By default the plan is reconciled against the live database first: the same
    root and options are re-planned inside the submission transaction. This is
    what makes a reference added by another connection between preview and
    submit take effect. Pass ``reconcile=False`` to execute the frozen preview
    steps verbatim (not recommended for shared resources).
    """
    db = database or plan.database
    if db is None:
        raise DeactivationPlanError(
            'No database available for submission: pass database= or build '
            'the plan with a Peewee Database instance.'
        )

    preview_plan = plan
    drift: list[str] = []
    if reconcile:
        live_plan = build_plan(db, plan.root_model, plan.root_pk,
                               graph=None, **plan.options_kwargs())
        drift = _plan_drift(preview_plan, live_plan)
    else:
        live_plan = plan

    if live_plan.blocked:
        raise CycleDetectedError(live_plan.cycles)

    result = SubmissionResult(
        plan=live_plan,
        preview_plan=preview_plan if reconcile else None,
        drift=drift,
        database=db,
    )

    with db.atomic():
        ordered = DeactivationPlan._execution_order(live_plan.deactivate_actions())
        for action in ordered:
            pk_field = action.model._meta.primary_key
            # The action's model is bound to the same Database passed to
            # build_plan/submit_plan (standard Peewee binding); executing the
            # model query participates in db.atomic() below.
            update_query = action.model.update(
                {action.field: action.value}
            ).where(pk_field == action.pk)
            rowcount = update_query.execute()
            action.detail['rowcount'] = rowcount
            result.executed.append(action)
            table = action.model._meta.table_name
            result.updated_counts[table] = (
                result.updated_counts.get(table, 0) + int(rowcount or 0)
            )
        result.kept = list(live_plan.keep_actions())
        result.native_actions = list(live_plan.native_actions())
    result.committed = True
    return result


# Readable aliases for the submission entry.
execute_plan = submit_plan
commit_plan = submit_plan


def retire(
    database: Any,
    root_model: type[Model],
    root_pk: Any,
    *,
    preview: bool = False,
    **plan_kwargs: Any,
) -> Any:
    """One-call entry: preview returns the plan; otherwise plan and submit."""
    plan = build_plan(database, root_model, root_pk, **plan_kwargs)
    if preview:
        return plan
    return submit_plan(plan, database)


# ---------------------------------------------------------------------------
# Canonical domain models: sample projects, tags, import batches,
# sampling locations and the project/location sharing link.
# ---------------------------------------------------------------------------

# Lazy database: bind models with ``database.init(path)`` (CLI) or
# ``db.bind(DOMAIN_MODELS)`` in tests/embedding applications.
database = SqliteDatabase(None)


class SampleProject(Model):
    """样本项目: a sampling/study project that can be retired."""

    code = CharField(max_length=64, unique=True)
    name = CharField(max_length=200)
    is_active = BooleanField(default=True, index=True)
    created_at = DateTimeField(default=datetime.now)

    class Meta:
        database = database
        table_name = 'sample_project'


class ProjectTag(Model):
    """标签: a tag owned by exactly one sample project."""

    project = ForeignKeyField(SampleProject, backref='tags')
    name = CharField(max_length=100)
    is_active = BooleanField(default=True, index=True)
    created_at = DateTimeField(default=datetime.now)

    class Meta:
        database = database
        table_name = 'project_tag'


class ImportBatch(Model):
    """导入批次: an import batch owned by exactly one sample project."""

    project = ForeignKeyField(SampleProject, backref='import_batches')
    batch_no = CharField(max_length=100, unique=True)
    is_active = BooleanField(default=True, index=True)
    created_at = DateTimeField(default=datetime.now)

    class Meta:
        database = database
        table_name = 'import_batch'


class SamplingLocation(Model):
    """取样地点: a sampling location shared by zero or more projects."""

    code = CharField(max_length=64, unique=True)
    name = CharField(max_length=200)
    is_active = BooleanField(default=True, index=True)
    created_at = DateTimeField(default=datetime.now)

    class Meta:
        database = database
        table_name = 'sampling_location'


class ProjectLocationLink(Model):
    """项目-地点引用: the many-to-many sharing reference between a project and
    a sampling location. A second connection inserting one of these rows is the
    cross-connection reference added between preview and submit in the
    acceptance scenario.
    """

    project = ForeignKeyField(SampleProject, backref='location_links')
    location = ForeignKeyField(SamplingLocation, backref='project_links')
    created_at = DateTimeField(default=datetime.now)

    class Meta:
        database = database
        table_name = 'project_location_link'
        indexes = ((('project', 'location'), True),)


# Domain aliases (English short names + Chinese identifiers).
Tag = ProjectTag
Location = SamplingLocation
ProjectLocation = ProjectLocationLink
样本项目 = SampleProject
标签 = ProjectTag
导入批次 = ImportBatch
取样地点 = SamplingLocation
项目地点引用 = ProjectLocationLink

DOMAIN_MODELS = [
    SampleProject,
    ProjectTag,
    ImportBatch,
    SamplingLocation,
    ProjectLocationLink,
]


@dataclass
class DemoData:
    project: SampleProject
    other_project: SampleProject
    tag: ProjectTag
    other_tag: ProjectTag
    batch: ImportBatch
    location_exclusive: SamplingLocation      # LOC-B: only linked to project
    location_pending: SamplingLocation        # LOC-A: linked only to project at seed time
    location_shared: SamplingLocation        # LOC-C: linked to both projects
    link_pending: ProjectLocationLink
    link_shared_other: ProjectLocationLink


def seed_demo(db: Any = None, *, create_tables: bool = True) -> DemoData:
    """Create the canonical acceptance dataset.

    Layout::

        P1 (retiring) -- Tag t1, ImportBatch b1
        P1 -- Link -- LOC-A (pending: the test adds P2->LOC-A in the gap)
        P1 -- Link -- LOC-B (exclusive, will be deactivated)
        P1 -- Link -- LOC-C -- Link -- P2 (already shared, stays active)
        P2 (active) -- Tag t2 (must remain active)
    """
    db = db or database
    if create_tables:
        db.create_tables(DOMAIN_MODELS, safe=True)

    project = SampleProject.create(code='P-001', name='土壤样本项目')
    other_project = SampleProject.create(code='P-002', name='水质共享项目')

    tag = ProjectTag.create(project=project, name='重金属')
    other_tag = ProjectTag.create(project=other_project, name='pH 值')
    batch = ImportBatch.create(project=project, batch_no='B2026-001')

    location_pending = SamplingLocation.create(code='LOC-A', name='河畔采样点')
    location_exclusive = SamplingLocation.create(code='LOC-B', name='山顶采样点')
    location_shared = SamplingLocation.create(code='LOC-C', name='共享井点')

    link_pending = ProjectLocationLink.create(project=project, location=location_pending)
    ProjectLocationLink.create(project=project, location=location_exclusive)
    ProjectLocationLink.create(project=project, location=location_shared)
    link_shared_other = ProjectLocationLink.create(
        project=other_project, location=location_shared
    )
    return DemoData(
        project=project,
        other_project=other_project,
        tag=tag,
        other_tag=other_tag,
        batch=batch,
        location_exclusive=location_exclusive,
        location_pending=location_pending,
        location_shared=location_shared,
        link_pending=link_pending,
        link_shared_other=link_shared_other,
    )


# ---------------------------------------------------------------------------
# Domain-specific entry points
# ---------------------------------------------------------------------------

def preview_project_retirement(
    project_id: Any,
    *,
    db: Any = None,
    allowed_native_edges: Optional[Iterable[Any]] = None,
    guards: Optional[Sequence[Guard]] = None,
    use_shared_guard: bool = True,
    raise_on_cycle: bool = False,
) -> DeactivationPlan:
    """Preview retiring ``SampleProject`` row ``project_id`` (read-only)."""
    return build_plan(
        db or database,
        SampleProject,
        project_id,
        allowed_native_edges=allowed_native_edges,
        guards=guards,
        use_shared_guard=use_shared_guard,
        raise_on_cycle=raise_on_cycle,
    )


def submit_project_retirement(
    plan: DeactivationPlan,
    *,
    db: Any = None,
    reconcile: bool = True,
) -> SubmissionResult:
    """Submit a project-retirement preview plan."""
    return submit_plan(plan, database=db, reconcile=reconcile)


def retire_project(
    project_id: Any,
    *,
    preview: bool = False,
    db: Any = None,
    allowed_native_edges: Optional[Iterable[Any]] = None,
    guards: Optional[Sequence[Guard]] = None,
    use_shared_guard: bool = True,
) -> Any:
    """Convenience entry: ``preview=True`` returns the plan; otherwise plans
    and submits in one call.
    """
    plan = preview_project_retirement(
        project_id,
        db=db,
        allowed_native_edges=allowed_native_edges,
        guards=guards,
        use_shared_guard=use_shared_guard,
    )
    if preview:
        return plan
    return submit_project_retirement(plan, db=db)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog='deactivation_plan',
        description='Relationship-driven deactivation plan for Peewee models.',
    )
    parser.add_argument('--db', default=os.environ.get('DEACTIVATION_PLAN_DB',
                                                     'retirement_plan.sqlite3'),
                        help='SQLite database path (default: %(default)s)')
    sub = parser.add_subparsers(dest='command', required=True)

    sub.add_parser('init-db', help='Create the domain tables.')
    seed_parser = sub.add_parser('seed', help='Create tables and seed demo data.')
    seed_parser.add_argument('--no-create', action='store_true')

    plan_parser = sub.add_parser('plan', help='Preview a project retirement.')
    plan_parser.add_argument('project_id', type=int)
    plan_parser.add_argument('--allow-edge', action='append', default=[],
                             help='Explicitly allow native cascade on an edge '
                                  '(e.g. "ProjectTag.project -> SampleProject").')
    plan_parser.add_argument('--json', action='store_true')

    retire_parser = sub.add_parser('retire', help='Plan and submit a retirement.')
    retire_parser.add_argument('project_id', type=int)
    retire_parser.add_argument('--allow-edge', action='append', default=[])
    retire_parser.add_argument('--json', action='store_true')
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    if hasattr(sys.stdout, 'reconfigure'):
        try:
            sys.stdout.reconfigure(encoding='utf-8')
        except Exception:
            pass
    args = _build_parser().parse_args(argv)
    database.init(args.db, pragmas={'foreign_keys': 1})
    database.connect(reuse_if_open=True)

    if args.command == 'init-db':
        database.create_tables(DOMAIN_MODELS, safe=True)
        print(f'Initialized {args.db} with {len(DOMAIN_MODELS)} tables.')
        return 0

    if args.command == 'seed':
        demo = seed_demo(database, create_tables=not args.no_create)
        print(f'Seeded demo data in {args.db}:')
        print(f'  project P-001 id={demo.project.id} ')
        print(f'  other project P-002 id={demo.other_project.id}')
        print(f'  locations: LOC-A id={demo.location_pending.id}, '
              f'LOC-B id={demo.location_exclusive.id}, '
              f'LOC-C id={demo.location_shared.id}')
        return 0

    allowed = list(args.allow_edge)
    if args.command == 'plan':
        plan = preview_project_retirement(args.project_id, db=database,
                                          allowed_native_edges=allowed)
        if args.json:
            print(plan.to_json())
        else:
            print(plan.render_text())
        return 2 if plan.blocked else 0

    if args.command == 'retire':
        plan = preview_project_retirement(args.project_id, db=database,
                                           allowed_native_edges=allowed)
        print(plan.render_text())
        if plan.blocked:
            print('Refusing to submit a blocked plan.', file=sys.stderr)
            return 2
        result = submit_project_retirement(plan, db=database)
        print(result.render_text())
        if args.json:
            print(json.dumps({
                'committed': result.committed,
                'updated_counts': result.updated_counts,
                'drift': result.drift,
            }, ensure_ascii=False, indent=2))
        return 0

    return 1


if __name__ == '__main__':
    raise SystemExit(main())
