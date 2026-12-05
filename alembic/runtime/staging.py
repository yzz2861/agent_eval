from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable
from collections.abc import Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from dataclasses import field
from typing import Any
from typing import Literal

from sqlalchemy.sql.elements import TextClause
from sqlalchemy.sql import ClauseElement
from sqlalchemy.sql.selectable import TableClause

from .. import util
from ..operations.ops import CreateTableOp
from ..operations.ops import DropTableOp
from ..operations.ops import ExecuteSQLOp
from ..operations.ops import MigrateOperation
from ..operations.ops import RenameTableOp

STAGING_TABLE_INFO_KEY = "alembic_staging_table"

Direction = Literal["upgrade", "downgrade"]
OperationKind = Literal["create", "use", "rename", "remove", "unknown"]


class StagingTableError(util.CommandError):
    """Raised when a migration plan cannot prove staging table cleanup."""


@dataclass(frozen=True)
class TableIdentity:
    name: str
    schema: str | None = None

    def __str__(self) -> str:
        return f"{self.schema}.{self.name}" if self.schema else self.name


@dataclass(frozen=True)
class StagingTableEvent:
    table: TableIdentity
    kind: OperationKind
    revision: str
    direction: Direction
    operation: MigrateOperation


@dataclass(frozen=True)
class StagingTableRange:
    table: TableIdentity
    start_revision: str
    end_revision: str | None
    reason: str

    def __str__(self) -> str:
        if self.end_revision is None:
            scope = f"from {self.start_revision} to end of plan"
        else:
            scope = f"from {self.start_revision} to {self.end_revision}"
        return f"{self.table}: {scope} ({self.reason})"


@dataclass
class _Lifecycle:
    table: TableIdentity
    create_revision: str
    remove_revision: str | None = None
    remove_kind: OperationKind | None = None
    unprovable: bool = False
    events: list[StagingTableEvent] = field(default_factory=list)


@dataclass(frozen=True)
class _LifecycleKey:
    table: TableIdentity
    create_revision: str


def declare_staging_table(
    table_name: str, *, schema: str | None = None
) -> dict[str, Any]:
    """Return an ``info`` mapping marking a table as a staging table."""

    return {
        "info": {
            STAGING_TABLE_INFO_KEY: TableIdentity(table_name, schema=schema)
        }
    }


class StagingTablePlan:
    """Track explicitly declared staging tables through a migration plan."""

    def __init__(self, *, direction: Direction) -> None:
        self.direction = direction
        self.events: list[StagingTableEvent] = []
        self.unprovable: list[StagingTableRange] = []
        self._active: dict[_LifecycleKey, _Lifecycle] = {}
        self._lifecycles: dict[TableIdentity, list[_Lifecycle]] = defaultdict(
            list
        )
        self._revision_order: list[str] = []
        self._current_revision: str | None = None
        self._current_direction: Direction = direction
        self._current_parents: tuple[str, ...] = ()
        self._parents_map: dict[str, tuple[str, ...]] = {}
        self._unknown_sql_revisions: list[str] = []

    @property
    def lifecycles(self) -> Sequence[_Lifecycle]:
        return [
            lifecycle
            for lifecycles in self._lifecycles.values()
            for lifecycle in lifecycles
        ]

    @contextmanager
    def record_revision(
        self,
        revision: str,
        direction: Direction,
        parents: Sequence[str] = (),
    ) -> Iterable[None]:
        self._revision_order.append(revision)
        self._current_revision = revision
        self._current_direction = direction
        self._current_parents = tuple(parents)
        self._parents_map[revision] = tuple(parents)
        try:
            yield
        finally:
            self._current_revision = None
            self._current_parents = ()
            self._current_direction = self.direction

    def record_invoked_operation(self, operation: MigrateOperation) -> None:
        if self._current_revision is None:
            return
        self.record_operation(
            self._current_revision,
            operation,
            self._current_direction,
        )

    def record_operation(
        self,
        revision: str,
        operation: MigrateOperation,
        direction: Direction | None = None,
    ) -> None:
        direction = direction or self.direction
        declared = _declared_identity(operation)

        if isinstance(operation, CreateTableOp) and declared is not None:
            identity = _identity(operation.table_name, operation.schema)
            self._create(identity, revision, direction, operation)
            return
        if isinstance(operation, RenameTableOp):
            old_identity = _identity(operation.table_name, operation.schema)
            new_identity = _identity(
                operation.new_table_name, operation.schema
            )
            active = self._active_lifecycles(old_identity)
            if active:
                self._rename(
                    active[0],
                    new_identity,
                    revision,
                    direction,
                    operation,
                )
                return
            declared = declared or new_identity
        if isinstance(operation, DropTableOp):
            identity = _identity(operation.table_name, operation.schema)
            active = self._active_lifecycles(identity)
            if active:
                self._remove(active[0], revision, direction, operation)
                return
            declared = declared or identity

        referenced = _referenced_identities(operation)
        active_referenced = [
            lifecycle
            for identity in referenced
            for lifecycle in self._active_lifecycles(identity)
        ]
        if active_referenced:
            for lifecycle in active_referenced:
                self._use(lifecycle, revision, direction, operation)
            return

        if isinstance(operation, ExecuteSQLOp) and not _is_known_sql(
            operation.sqltext
        ):
            self._unknown(revision, direction, operation, declared)
            return

        if declared is not None:
            self._unprovable(
                declared,
                revision,
                direction,
                "declared staging table is used by an unrecognized operation",
            )

    def validate(self) -> None:
        self._finalize_unprovable_ranges()
        messages = []
        for lifecycle in self.lifecycles:
            if lifecycle.remove_revision is None:
                messages.append(
                    "Staging table %s created in revision %s was not "
                    "removed before the plan ended"
                    % (lifecycle.table, lifecycle.create_revision)
                )

        for range_ in self.unprovable:
            messages.append("Cannot prove staging table cleanup %s" % range_)

        if messages:
            raise StagingTableError("; ".join(messages))

    def _finalize_unprovable_ranges(self) -> None:
        end_revision = (
            self._revision_order[-1] if self._revision_order else None
        )
        for range_ in self.unprovable:
            object.__setattr__(range_, "end_revision", end_revision)
        unknown_positions = [
            self._revision_order.index(revision)
            for revision in self._unknown_sql_revisions
        ]
        for lifecycle in self.lifecycles:
            create_position = self._revision_order.index(
                lifecycle.create_revision
            )
            end_position = (
                self._revision_order.index(lifecycle.remove_revision)
                if lifecycle.remove_revision is not None
                else len(self._revision_order) - 1
            )
            overlapping = [
                position
                for position in unknown_positions
                if position <= end_position
            ]
            if not overlapping:
                continue
            start_position = max(create_position, min(overlapping))
            start_revision = self._revision_order[start_position]
            if self._has_range(lifecycle.table, start_revision):
                continue
            self.unprovable.append(
                StagingTableRange(
                    lifecycle.table,
                    start_revision,
                    end_revision,
                    "unknown SQL may alter the staging table lifecycle",
                )
            )

    def _has_range(self, identity: TableIdentity, start_revision: str) -> bool:
        return any(
            range_.table == identity
            and range_.start_revision == start_revision
            for range_ in self.unprovable
        )

    def _create(
        self,
        identity: TableIdentity,
        revision: str,
        direction: Direction,
        operation: MigrateOperation,
    ) -> None:
        if self._is_reused_active_name(identity):
            self._unprovable(
                identity,
                revision,
                direction,
                "staging table name was reused before the previous "
                "lifecycle ended",
            )
            self._active[_LifecycleKey(identity, revision)] = _Lifecycle(
                table=identity,
                create_revision=revision,
                unprovable=True,
            )
            lifecycle = self._active[_LifecycleKey(identity, revision)]
            event = StagingTableEvent(
                identity,
                "create",
                revision,
                direction,
                operation,
            )
            lifecycle.events.append(event)
            self.events.append(event)
            self._lifecycles[identity].append(lifecycle)
            return
        lifecycle = _Lifecycle(table=identity, create_revision=revision)
        event = StagingTableEvent(
            identity, "create", revision, direction, operation
        )
        lifecycle.events.append(event)
        self.events.append(event)
        self._active[_LifecycleKey(identity, revision)] = lifecycle
        self._lifecycles[identity].append(lifecycle)

    def _rename(
        self,
        lifecycle: _Lifecycle,
        new_identity: TableIdentity,
        revision: str,
        direction: Direction,
        operation: MigrateOperation,
    ) -> None:
        old_identity = lifecycle.table
        if self._is_reused_active_name(new_identity, exclude=lifecycle):
            self._unprovable(
                new_identity,
                revision,
                direction,
                "staging table name was reused before the previous "
                "lifecycle ended",
            )
            lifecycle.unprovable = True
            return
        self._active.pop(
            _LifecycleKey(old_identity, lifecycle.create_revision)
        )
        lifecycle.table = new_identity
        event = StagingTableEvent(
            old_identity, "rename", revision, direction, operation
        )
        lifecycle.events.append(event)
        self.events.append(event)
        self._active[
            _LifecycleKey(new_identity, lifecycle.create_revision)
        ] = lifecycle

    def _remove(
        self,
        lifecycle: _Lifecycle,
        revision: str,
        direction: Direction,
        operation: MigrateOperation,
    ) -> None:
        identity = lifecycle.table
        self._active.pop(_LifecycleKey(identity, lifecycle.create_revision))
        if not lifecycle.unprovable:
            lifecycle.remove_revision = revision
            lifecycle.remove_kind = "remove"
        event = StagingTableEvent(
            identity, "remove", revision, direction, operation
        )
        lifecycle.events.append(event)
        self.events.append(event)

    def _use(
        self,
        lifecycle: _Lifecycle,
        revision: str,
        direction: Direction,
        operation: MigrateOperation,
    ) -> None:
        event = StagingTableEvent(
            lifecycle.table, "use", revision, direction, operation
        )
        lifecycle.events.append(event)
        self.events.append(event)

    def _active_lifecycles(self, identity: TableIdentity) -> list[_Lifecycle]:
        return [
            lifecycle
            for lifecycle in self._active.values()
            if lifecycle.table == identity
        ]

    def _is_reused_active_name(
        self,
        identity: TableIdentity,
        *,
        exclude: _Lifecycle | None = None,
    ) -> bool:
        active = [
            lifecycle
            for lifecycle in self._active_lifecycles(identity)
            if lifecycle is not exclude
        ]
        if not active:
            return False
        if not self._current_parents:
            return True
        return any(
            self._is_from_current_branch(lifecycle.create_revision)
            for lifecycle in active
        )

    def _is_from_current_branch(self, create_revision: str) -> bool:
        pending = list(self._current_parents)
        seen = set()
        while pending:
            parent = pending.pop()
            if parent == create_revision:
                return True
            if parent in seen:
                continue
            seen.add(parent)
            pending.extend(self._parents_map.get(parent, ()))
        return False

    def _unknown(
        self,
        revision: str,
        direction: Direction,
        operation: ExecuteSQLOp,
        declared: TableIdentity | None,
    ) -> None:
        self._unknown_sql_revisions.append(revision)
        if declared is not None:
            for lifecycle in self._active_lifecycles(declared):
                lifecycle.unprovable = True
            self._unprovable(
                declared,
                revision,
                direction,
                "unknown SQL explicitly refers to a staging table",
            )
            return
        for identity in {
            lifecycle.table for lifecycle in self._active.values()
        }:
            for lifecycle in self._active_lifecycles(identity):
                lifecycle.unprovable = True
            self._unprovable(
                identity,
                revision,
                direction,
                "unknown SQL may create, use, rename, or remove a "
                "staging table",
            )
        self.events.append(
            StagingTableEvent(
                TableIdentity("<unknown SQL>"),
                "unknown",
                revision,
                direction,
                operation,
            )
        )

    def _unprovable(
        self,
        identity: TableIdentity,
        revision: str,
        direction: Direction,
        reason: str,
    ) -> None:
        end_revision = (
            self._revision_order[-1] if self._revision_order else None
        )
        self.unprovable.append(
            StagingTableRange(identity, revision, end_revision, reason)
        )


def _declared_identity(
    operation: MigrateOperation,
) -> TableIdentity | None:
    info = getattr(operation, "info", None)
    if isinstance(info, dict):
        identity = info.get(STAGING_TABLE_INFO_KEY)
        if isinstance(identity, TableIdentity):
            return identity
    kw = getattr(operation, "kw", None)
    if isinstance(kw, dict):
        identity = kw.get(STAGING_TABLE_INFO_KEY)
        if isinstance(identity, TableIdentity):
            return identity
    return None


def _identity(name: str, schema: str | None = None) -> TableIdentity:
    return TableIdentity(str(name), schema=str(schema) if schema else None)


def _referenced_identities(
    operation: MigrateOperation,
) -> tuple[TableIdentity, ...]:
    names: list[TableIdentity] = []
    schema = getattr(operation, "schema", None)
    for attribute in ("table_name", "old_table_name", "new_table_name"):
        value = getattr(operation, attribute, None)
        if value is not None:
            names.append(_identity(value, schema))
    table = getattr(operation, "table", None)
    if table is not None and hasattr(table, "name"):
        names.append(_identity(table.name, getattr(table, "schema", schema)))
    sqltext = getattr(operation, "sqltext", None)
    if isinstance(sqltext, ClauseElement):
        names.extend(_clause_table_identities(sqltext))
    return tuple(names)


def _clause_table_identities(
    clause: ClauseElement,
) -> Iterable[TableIdentity]:
    identities = []
    pending = [clause]
    seen = set()
    while pending:
        element = pending.pop()
        if id(element) in seen:
            continue
        seen.add(id(element))
        if isinstance(element, TableClause):
            identities.append(_identity(element.name, element.schema))
        pending.extend(element.get_children())
    return identities


def _is_known_sql(sqltext: Any) -> bool:
    if isinstance(sqltext, str):
        return False
    if isinstance(sqltext, TextClause):
        return False
    return isinstance(sqltext, ClauseElement)
