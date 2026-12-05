# mypy: allow-untyped-defs, allow-incomplete-defs, allow-untyped-calls
"""Optional impact-scope declaration for Alembic migrations.

This module is an opt-in Alembic operation extension (see the Alembic
"operation plugins" documentation).  It gives a release owner a
machine-checkable way to declare which real business tables a migration is
allowed to touch before the upgrade is run, and an auditor that replays the
migration's upgrade() through a recording Operations stack without opening a
database or emitting DDL.

Traceability rules implemented here:

* op.create_index / op.drop_index are traced to the index owning table.
* op.batch_alter_table is traced to the table named on the batch block; the
  internal rebuild table _alembic_tmp_<table> produced by Alembic batch is
  mapped back to that real business table and is not a new table requiring
  approval.
* op.rename_table is traced to the renamed business table; old and new names
  are joined through a rename lineage so declaring either side covers it.
* Plain op.execute text SQL cannot be attributed safely and is reported as
  unexplained unless the submitter describes it explicitly via sql_notes
  on declare_impact_scope or via execute_declared.

Adoption is explicit: import alembic.ext.impact_scope (it registers
op.declare_impact_scope and op.execute_declared on the alembic.op proxy),
then call op.declare_impact_scope(tables=[...], reason=...) in upgrade().

CLI: python -m alembic.ext.impact_scope migrations/versions/0002_weather.py
Exit 0 when every traced table is declared and every raw SQL is explained;
exit 2 with a Chinese diagnostic listing missing tables otherwise.

"""

from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
from dataclasses import field
import importlib.util
import json
from pathlib import Path
import re
import sys
import traceback
from types import ModuleType
from typing import Any
from typing import Iterator
from typing import Mapping
from typing import Sequence

from sqlalchemy.sql.expression import TextClause

from ..runtime.migration import MigrationContext
from ..operations.base import BatchOperations
from ..operations.base import Operations
from ..operations.ops import ExecuteSQLOp
from ..operations.ops import MigrateOperation

__all__ = [
    "INTERNAL_TMP_PREFIX",
    "DeclareImpactScopeOp",
    "DeclaredExecuteSQLOp",
    "ImpactScopeError",
    "ImpactScopeViolation",
    "ImpactEvent",
    "ScopeDeclaration",
    "SqlExplanation",
    "ImpactReport",
    "VerificationResult",
    "collect_impact",
    "verify_report",
    "verify_migration",
    "load_declaration_file",
    "render_human_report",
    "manifest_for",
    "internal_temp_name",
    "normalize_sql",
    "main",
    "install",
]

INTERNAL_TMP_PREFIX = "_alembic_tmp_"
"""Prefix used by Alembic batch table rebuild for the staging table."""


class ImpactScopeError(Exception):
    """The impact-scope audit could not be performed."""


class ImpactScopeViolation(ImpactScopeError):
    """The migration traced impact is outside its declared scope."""

    def __init__(self, result: "VerificationResult") -> None:
        self.result = result
        super().__init__(render_human_report(result))


def install() -> None:
    """Explicit opt-in hook; registration already happens at import time.

    The operation classes are decorated with
    Operations.register_operation, so importing this module is enough to add
    op.declare_impact_scope and op.execute_declared to the alembic.op proxy.
    """
    return None


def internal_temp_name(table_name: str) -> str:
    """Return the batch-rebuild staging table name for a table.

    Mirrors ApplyBatchImpl._calc_temp_name in alembic.operations.batch,
    including the 50-character truncation.
    """
    return (f"{INTERNAL_TMP_PREFIX}{table_name}")[:50]


def normalize_sql(sql: Any) -> str:
    """Normalize a SQL statement for explanation matching.

    Whitespace runs are collapsed and a trailing semicolon is removed so the
    same statement written with different formatting matches.
    """
    if sql is None:
        return ""
    if isinstance(sql, TextClause):
        text = sql.text
    elif isinstance(sql, str):
        text = sql
    else:
        text = getattr(sql, "text", None) or str(sql)
    text = re.sub(r"\s+", " ", text).strip()
    while text.endswith(";"):
        text = text[:-1].rstrip()
    return text


def _sql_key(sql: Any) -> str:
    return normalize_sql(sql).lower()


def _unquote_identifier(name: Any) -> str:
    """Remove quoting around an identifier or schema-qualified parts."""
    if name is None:
        return ""
    value = str(name).strip()
    quote_chars = ('"', chr(96), "'")
    unquoted: list[str] = []
    for part in value.split("."):
        if len(part) >= 2 and part[0] == part[-1] and part[0] in quote_chars:
            part = part[1:-1]
        elif len(part) >= 2 and part[0] == "[" and part[-1] == "]":
            part = part[1:-1]
        unquoted.append(part)
    return ".".join(unquoted)


def _as_string_tuple(value: Any) -> tuple[str, ...]:
    if value is None:
        return ()
    if isinstance(value, str):
        return (value,)
    if isinstance(value, Sequence):
        return tuple(str(item) for item in value if item is not None)
    return (str(value),)


@dataclass
class SqlExplanation:
    """An explicit explanation of a raw text SQL statement."""

    sql: str
    tables: tuple[str, ...]
    reason: str
    source: str = "declaration"
    location: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "sql": self.sql,
            "tables": list(self.tables),
            "reason": self.reason,
            "source": self.source,
            "location": self.location,
        }


@dataclass
class ImpactEvent:
    """One traced migration operation and the real tables it affects."""

    kind: str
    tables: list[str] = field(default_factory=list)
    raw_tables: list[str] = field(default_factory=list)
    detail: dict[str, Any] = field(default_factory=dict)
    location: str | None = None
    internal_mappings: list[dict[str, str]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "tables": self.tables,
            "raw_tables": self.raw_tables,
            "detail": self.detail,
            "location": self.location,
            "internal_mappings": self.internal_mappings,
        }


@dataclass
class ScopeDeclaration:
    """The impact scope declared inside a migration via the extension."""

    tables: list[str]
    reason: str | None = None
    release: str | None = None
    sql_notes: list[dict[str, Any]] = field(default_factory=list)
    location: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "tables": self.tables,
            "reason": self.reason,
            "release": self.release,
            "sql_notes": self.sql_notes,
            "location": self.location,
        }


@dataclass
class ImpactReport:
    """Result of replaying one migration script with the recording stack."""

    source_path: str | None
    module_name: str | None
    revision: str | None
    events: list[ImpactEvent]
    declarations: list[ScopeDeclaration]
    explicit_sql: list[SqlExplanation]
    rename_aliases: dict[str, str]
    internal_mappings: list[dict[str, str]]

    def canonical_name(self, name: str | None) -> str | None:
        """Resolve a table name through rename lineage to its current name."""
        if name is None:
            return None
        current = _unquote_identifier(name)
        seen: set[str] = set()
        while current in self.rename_aliases and current not in seen:
            seen.add(current)
            current = self.rename_aliases[current]
        return current

    def canonical_tables(self, event: ImpactEvent) -> list[str]:
        result: list[str] = []
        for table in event.tables:
            canonical = self.canonical_name(table)
            if canonical and canonical not in result:
                result.append(canonical)
        return result

    def affected_tables(self) -> list[str]:
        tables: set[str] = set()
        for event in self.events:
            if event.kind == "declare_scope":
                continue
            tables.update(self.canonical_tables(event))
        for explanation in self.explicit_sql:
            for table in explanation.tables:
                canonical = self.canonical_name(table)
                if canonical:
                    tables.add(canonical)
        return sorted(tables)


@Operations.register_operation("declare_impact_scope")
class DeclareImpactScopeOp(MigrateOperation):
    """Declare the business tables approved for this migration/release.

    The operation is metadata only: its database implementation is a no-op,
    so calling it in a real alembic upgrade run changes no schema.
    """

    def __init__(
        self,
        tables: Sequence[str],
        *,
        reason: str | None = None,
        release: str | None = None,
        sql_notes: Sequence[Mapping[str, Any]] | None = None,
    ) -> None:
        self.tables = tuple(str(table) for table in tables)
        self.reason = reason
        self.release = release
        self.sql_notes = [dict(note) for note in (sql_notes or ())]

    @classmethod
    def declare_impact_scope(
        cls,
        operations: Operations,
        tables: Sequence[str],
        *,
        reason: str | None = None,
        release: str | None = None,
        sql_notes: Sequence[Mapping[str, Any]] | None = None,
    ) -> "DeclareImpactScopeOp":
        """Declare the impact scope of the current release.

        :param tables: Real business tables this release is approved to
         modify.  Index creation, batch rebuilds and renames are traced to
         these tables; internal batch staging tables are mapped back
         automatically.
        :param reason: Free-text commitment/approval rationale kept as
         material.
        :param release: Optional release identifier (ticket or version).
        :param sql_notes: Explicit explanations for raw op.execute statements
         that cannot be traced automatically.  Each note is a mapping with
         sql (the statement text), tables (business tables it affects) and
         reason (why the statement is needed).
        """
        if not tables:
            raise ValueError(
                "op.declare_impact_scope requires at least one approved "
                "business table in 'tables'"
            )
        op = cls(
            tables,
            reason=reason,
            release=release,
            sql_notes=sql_notes,
        )
        return operations.invoke(op)


@Operations.implementation_for(DeclareImpactScopeOp)
def _declare_impact_scope_impl(
    operations: Operations, operation: DeclareImpactScopeOp
) -> None:
    # The declaration is audit metadata, not a DDL instruction.
    return None


@Operations.register_operation("execute_declared")
class DeclaredExecuteSQLOp(ExecuteSQLOp):
    """A raw SQL statement carrying an explicit impact explanation."""

    def __init__(
        self,
        sqltext: Any,
        *,
        tables: Sequence[str],
        reason: str,
        execution_options: Mapping[str, Any] | None = None,
    ) -> None:
        super().__init__(sqltext, execution_options=execution_options)
        self.impact_tables = tuple(str(table) for table in tables)
        self.impact_reason = reason

    @classmethod
    def execute_declared(
        cls,
        operations: Operations,
        sqltext: Any,
        *,
        tables: Sequence[str],
        reason: str,
        execution_options: Mapping[str, Any] | None = None,
    ) -> "DeclaredExecuteSQLOp":
        """Execute raw SQL while explicitly declaring its business impact.

        This is the traced alternative to op.execute for SQL whose table
        ownership cannot be inferred safely.  tables and reason are mandatory
        and become part of the acceptance material.  The statement itself is
        executed by the standard ExecuteSQLOp implementation, so real
        upgrades behave exactly like op.execute.
        """
        impact_tables = _as_string_tuple(tables)
        if not impact_tables:
            raise ValueError(
                "op.execute_declared requires 'tables' naming the real "
                "business tables affected by the SQL"
            )
        if reason is None or not str(reason).strip():
            raise ValueError(
                "op.execute_declared requires a non-empty 'reason' "
                "explaining why the raw SQL is needed"
            )
        if isinstance(sqltext, str):
            from sqlalchemy import text as sa_text

            sqltext = sa_text(sqltext)
        op = cls(
            sqltext,
            tables=impact_tables,
            reason=str(reason),
            execution_options=execution_options,
        )
        return operations.invoke(op)


class _BatchImplShim:
    """Minimal impl stand-in exposing the real batch table identity."""

    def __init__(self, table_name: str, schema: str | None) -> None:
        self.table_name = table_name
        self.schema = schema


class _BatchFrame:
    def __init__(
        self, table_name: str, schema: str | None, location: str | None
    ) -> None:
        self.table_name = table_name
        self.schema = schema
        self.temp_name = internal_temp_name(table_name)
        self.location = location


class _ImpactCollector:
    """Collects traced events while a migration script is replayed."""

    def __init__(self, migration_path: str | None) -> None:
        self.migration_path = migration_path
        self.events: list[ImpactEvent] = []
        self.declarations: list[ScopeDeclaration] = []
        self.explicit_sql: list[SqlExplanation] = []
        self.rename_aliases: dict[str, str] = {}
        self.internal_mappings: list[dict[str, str]] = []
        self._batch_stack: list[_BatchFrame] = []

    def callsite(self) -> str | None:
        """Return filename:lineno of the migration frame making the call."""
        stack = traceback.extract_stack()
        target = self.migration_path
        if target:
            for frame in stack:
                try:
                    if str(Path(frame.filename).resolve()) == target:
                        return f"{Path(frame.filename).name}:{frame.lineno}"
                except OSError:
                    continue
        for frame in reversed(stack):
            filename = frame.filename
            if "impact_scope.py" in filename or "/alembic/" in filename:
                continue
            return f"{Path(filename).name}:{frame.lineno}"
        return None

    def push_batch(self, frame: _BatchFrame) -> None:
        self._batch_stack.append(frame)
        mapping = {
            "internal": frame.temp_name,
            "real": frame.table_name,
            "via": "batch_alter_table",
            "location": frame.location or "",
        }
        if mapping not in self.internal_mappings:
            self.internal_mappings.append(mapping)
        self.events.append(
            ImpactEvent(
                kind="batch_rebuild",
                tables=[frame.table_name],
                raw_tables=[frame.table_name, frame.temp_name],
                detail={
                    "schema": frame.schema,
                    "temp_table": frame.temp_name,
                },
                location=frame.location,
                internal_mappings=[dict(mapping)],
            )
        )

    def pop_batch(self, frame: _BatchFrame) -> None:
        if self._batch_stack and self._batch_stack[-1] is frame:
            self._batch_stack.pop()

    def _attribute_table(
        self, raw_name: Any, location: str | None
    ) -> str | None:
        """Map a raw table name to its real business table.

        Alembic batch staging tables (_alembic_tmp_...) are resolved via the
        active batch frame; an unknown internal-style name is unmapped by
        stripping the prefix as a best effort.
        """
        if raw_name is None:
            return None
        raw = _unquote_identifier(raw_name)
        if raw.startswith(INTERNAL_TMP_PREFIX):
            real: str | None = None
            for frame in self._batch_stack:
                if (
                    frame.temp_name == raw
                    or _unquote_identifier(frame.temp_name) == raw
                ):
                    real = frame.table_name
                    break
            if real is None:
                real = raw[len(INTERNAL_TMP_PREFIX) :]
            mapping = {
                "internal": raw,
                "real": real,
                "via": "internal_name_prefix",
                "location": location or "",
            }
            if mapping not in self.internal_mappings:
                self.internal_mappings.append(mapping)
            return real
        return raw

    @staticmethod
    def _op_class_name(operation: MigrateOperation) -> str:
        return type(operation).__name__

    def _is_op(self, operation: MigrateOperation, class_name: str) -> bool:
        # Class-name fallback keeps classification working if the extension
        # module was loaded twice (e.g. python -m plus a migration import).
        module_globals = globals()
        if class_name in module_globals and isinstance(
            operation, module_globals[class_name]
        ):
            return True
        return self._op_class_name(operation) == class_name and type(
            operation
        ).__module__.endswith("impact_scope")

    def record_operation(self, operation: MigrateOperation) -> None:
        location = self.callsite()

        if self._is_op(operation, "DeclareImpactScopeOp"):
            notes = [
                dict(note) for note in getattr(operation, "sql_notes", ())
            ]
            declaration = ScopeDeclaration(
                tables=list(getattr(operation, "tables", ())),
                reason=getattr(operation, "reason", None),
                release=getattr(operation, "release", None),
                sql_notes=notes,
                location=location,
            )
            self.declarations.append(declaration)
            self.events.append(
                ImpactEvent(
                    kind="declare_scope",
                    tables=list(declaration.tables),
                    raw_tables=list(declaration.tables),
                    detail={
                        "reason": declaration.reason,
                        "release": declaration.release,
                        "sql_notes_count": len(notes),
                    },
                    location=location,
                )
            )
            return

        if self._is_op(operation, "DeclaredExecuteSQLOp"):
            sql = normalize_sql(getattr(operation, "sqltext", ""))
            tables = tuple(getattr(operation, "impact_tables", ()))
            reason = str(getattr(operation, "impact_reason", ""))
            explanation = SqlExplanation(
                sql=sql,
                tables=tables,
                reason=reason,
                source="op.execute_declared",
                location=location,
            )
            self.explicit_sql.append(explanation)
            self.events.append(
                ImpactEvent(
                    kind="declared_sql",
                    tables=list(tables),
                    raw_tables=list(tables),
                    detail={
                        "sql": sql,
                        "sql_key": _sql_key(sql),
                        "preview": _preview(sql),
                        "reason": reason,
                    },
                    location=location,
                )
            )
            return

        if isinstance(operation, ExecuteSQLOp):
            sql = normalize_sql(operation.sqltext)
            self.events.append(
                ImpactEvent(
                    kind="execute_sql",
                    tables=[],
                    raw_tables=[],
                    detail={
                        "sql": sql,
                        "sql_key": _sql_key(sql),
                        "preview": _preview(sql),
                    },
                    location=location,
                )
            )
            return

        class_name = self._op_class_name(operation)

        if class_name == "RenameTableOp":
            old_name = _unquote_identifier(
                getattr(operation, "table_name", None)
            )
            new_name = _unquote_identifier(
                getattr(operation, "new_table_name", None)
            )
            if old_name and new_name:
                self.rename_aliases[old_name] = new_name
            old_real = self._attribute_table(old_name, location)
            new_real = self._attribute_table(new_name, location)
            tables = [name for name in (old_real, new_real) if name]
            self.events.append(
                ImpactEvent(
                    kind="rename_table",
                    tables=tables,
                    raw_tables=[name for name in (old_name, new_name) if name],
                    detail={"old_table": old_name, "new_table": new_name},
                    location=location,
                )
            )
            return

        kind = _STRUCTURAL_KINDS.get(class_name, _snake_case(class_name))
        raw_table = getattr(operation, "table_name", None)
        if raw_table is None and class_name == "CreateTableOp":
            raw_table = getattr(operation, "name", None)

        real_table = self._attribute_table(raw_table, location)
        detail: dict[str, Any] = {}
        for attr in (
            "index_name",
            "index",
            "column_name",
            "constraint_name",
            "schema",
            "unique",
            "if_not_exists",
        ):
            if hasattr(operation, attr):
                value = getattr(operation, attr)
                if (
                    attr == "index"
                    and value is not None
                    and hasattr(value, "name")
                ):
                    detail["index_name"] = value.name
                else:
                    detail[attr] = value
        columns = getattr(operation, "columns", None)
        if columns is not None:
            detail["columns"] = [
                getattr(column, "name", str(column)) for column in columns
            ]

        self.events.append(
            ImpactEvent(
                kind=kind,
                tables=[real_table] if real_table else [],
                raw_tables=(
                    [_unquote_identifier(raw_table)] if raw_table else []
                ),
                detail=detail,
                location=location,
            )
        )

    def build_report(
        self,
        *,
        source_path: str | None,
        module_name: str | None,
        revision: Any,
    ) -> ImpactReport:
        return ImpactReport(
            source_path=source_path,
            module_name=module_name,
            revision=str(revision) if revision is not None else None,
            events=list(self.events),
            declarations=list(self.declarations),
            explicit_sql=list(self.explicit_sql),
            rename_aliases=dict(self.rename_aliases),
            internal_mappings=list(self.internal_mappings),
        )


_STRUCTURAL_KINDS = {
    "CreateIndexOp": "create_index",
    "DropIndexOp": "drop_index",
    "CreateTableOp": "create_table",
    "DropTableOp": "drop_table",
    "AddColumnOp": "add_column",
    "DropColumnOp": "drop_column",
    "AlterColumnOp": "alter_column",
    "AddConstraintOp": "add_constraint",
    "AddForeignKeyOp": "add_foreign_key",
    "AddPrimaryKeyOp": "add_primary_key",
    "AddUniqueConstraintOp": "add_unique_constraint",
    "AddCheckConstraintOp": "add_check_constraint",
    "DropConstraintOp": "drop_constraint",
    "CreateTableCommentOp": "create_table_comment",
    "DropTableCommentOp": "drop_table_comment",
    "BulkInsertOp": "bulk_insert",
}


def _snake_case(class_name: str) -> str:
    return re.sub(r"(?<!^)(?=[A-Z])", "_", class_name).lower()


def _preview(sql: str, limit: int = 160) -> str:
    one_line = re.sub(r"\s+", " ", sql).strip()
    return one_line if len(one_line) <= limit else one_line[: limit - 1] + "…"


class _RecordingOperations(Operations):
    """Operations stack that records ops instead of dispatching to a DB."""

    def __init__(
        self,
        migration_context: MigrationContext,
        collector: _ImpactCollector,
    ) -> None:
        super().__init__(migration_context)
        self._impact_collector = collector

    def invoke(self, operation: MigrateOperation) -> Any:
        self._impact_collector.record_operation(operation)
        return None

    @contextmanager
    def batch_alter_table(
        self,
        table_name: str,
        schema: str | None = None,
        **kwargs: Any,
    ) -> Iterator["_RecordingBatchOperations"]:
        location = self._impact_collector.callsite()
        frame = _BatchFrame(table_name, schema, location)
        self._impact_collector.push_batch(frame)
        batch = _RecordingBatchOperations(
            self.migration_context, frame, self._impact_collector
        )
        try:
            yield batch
        finally:
            self._impact_collector.pop_batch(frame)


class _RecordingBatchOperations(BatchOperations):
    """Batch operations that record against the real batch table name."""

    def __init__(
        self,
        migration_context: MigrationContext,
        frame: _BatchFrame,
        collector: _ImpactCollector,
    ) -> None:
        super().__init__(
            migration_context,
            impl=_BatchImplShim(frame.table_name, frame.schema),
        )
        self._impact_collector = collector
        self._frame = frame

    def invoke(self, operation: MigrateOperation) -> Any:
        self._impact_collector.record_operation(operation)
        return None


@contextmanager
def _op_proxy_override(recorder: Operations) -> Iterator[None]:
    import alembic.op as op_module

    had_proxy = "_proxy" in op_module.__dict__
    previous = op_module.__dict__.get("_proxy")
    op_module._proxy = recorder  # type: ignore[attr-defined]
    try:
        yield
    finally:
        if had_proxy:
            op_module._proxy = previous  # type: ignore[attr-defined]
        else:
            delattr(op_module, "_proxy")


def _load_migration_module(
    source: str | Path | ModuleType,
) -> tuple[ModuleType, str | None]:
    if isinstance(source, ModuleType):
        return source, getattr(source, "__file__", None)
    path = Path(source).expanduser().resolve()
    if not path.is_file():
        raise ImpactScopeError(f"迁移脚本不存在：{path}")
    module_name = (
        "impact_scope_audit_"
        + re.sub(r"\W", "_", path.stem)
        + "_"
        + format(abs(hash(str(path))), "x")[:8]
    )
    spec = importlib.util.spec_from_file_location(module_name, path)
    if spec is None or spec.loader is None:
        raise ImpactScopeError(f"无法加载迁移脚本：{path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = module
    try:
        spec.loader.exec_module(module)
    except Exception as exc:
        raise ImpactScopeError(f"执行迁移脚本 {path} 失败：{exc}") from exc
    return module, str(path)


def collect_impact(
    source: str | Path | ModuleType,
    *,
    direction: str = "upgrade",
) -> ImpactReport:
    """Replay a migration upgrade()/downgrade() and collect its impact.

    No database connection is opened and no DDL is executed: every operation
    is captured by the recording Operations stack.
    """
    install()
    module, source_path = _load_migration_module(source)
    if direction not in {"upgrade", "downgrade"}:
        raise ImpactScopeError(
            f"direction must be 'upgrade' or 'downgrade', got {direction!r}"
        )
    entrypoint = getattr(module, direction, None)
    if not callable(entrypoint):
        raise ImpactScopeError(
            f"迁移脚本 {source_path} 没有可调用的 {direction}() 函数"
        )

    context = MigrationContext.configure(dialect_name="sqlite")
    collector = _ImpactCollector(source_path)
    recorder = _RecordingOperations(context, collector)
    with _op_proxy_override(recorder):
        entrypoint()

    return collector.build_report(
        source_path=source_path,
        module_name=getattr(module, "__name__", None),
        revision=getattr(module, "revision", None),
    )


@dataclass
class VerificationResult:
    """Outcome of comparing a traced report with the declared scope."""

    ok: bool
    verdict: str
    declared_tables: list[str]
    declared_canonical: list[str]
    affected_tables: list[str]
    missing_tables: list[str]
    internal_mappings: list[dict[str, str]]
    explained_sql: list[dict[str, Any]]
    unexplained_sql: list[dict[str, Any]]
    violations: list[dict[str, Any]]
    report: ImpactReport

    def render_summary(self) -> str:
        return render_human_report(self)

    def to_manifest(self) -> dict[str, Any]:
        return manifest_for(self)


def _coerce_sql_note(
    note: Mapping[str, Any], *, source: str, location: str | None
) -> tuple[SqlExplanation | None, dict[str, Any] | None]:
    sql = normalize_sql(note.get("sql", ""))
    tables = _as_string_tuple(note.get("tables"))
    reason = str(note.get("reason") or "").strip()
    problems: list[str] = []
    if not sql:
        problems.append("缺少 sql")
    if not tables:
        problems.append("缺少 tables")
    if not reason:
        problems.append("缺少 reason（显式说明）")
    if problems:
        violation = {
            "code": "invalid_sql_explanation",
            "message": "文本 SQL 的显式说明不完整（"
            + "、".join(problems)
            + "）："
            + _preview(sql or str(note), 200),
            "note": {k: note.get(k) for k in ("sql", "tables", "reason")},
            "location": location,
        }
        return None, violation
    return (
        SqlExplanation(
            sql=sql,
            tables=tables,
            reason=reason,
            source=source,
            location=location,
        ),
        None,
    )


def verify_report(
    report: ImpactReport,
    *,
    declared_tables: Sequence[str] | None = None,
    sql_notes: Sequence[Mapping[str, Any]] | None = None,
) -> VerificationResult:
    """Compare report against the declared approved business tables.

    declared_tables / sql_notes allow an external declaration file or
    caller-supplied scope in addition to the declare_impact_scope calls
    found in the migration.
    """
    declared_raw: list[str] = []
    declaration_sources: list[ScopeDeclaration] = []
    for declaration in report.declarations:
        declaration_sources.append(declaration)
        declared_raw.extend(declaration.tables)
    for table in declared_tables or ():
        if table and str(table) not in declared_raw:
            declared_raw.append(str(table))

    explanations: list[SqlExplanation] = list(report.explicit_sql)
    violations: list[dict[str, Any]] = []

    for declaration in declaration_sources:
        for note in declaration.sql_notes:
            explanation, violation = _coerce_sql_note(
                note,
                source="op.declare_impact_scope.sql_notes",
                location=declaration.location,
            )
            if violation:
                violations.append(violation)
            elif explanation:
                explanations.append(explanation)

    for note in sql_notes or ():
        explanation, violation = _coerce_sql_note(
            note, source="declaration-file", location=None
        )
        if violation:
            violations.append(violation)
        elif explanation:
            explanations.append(explanation)

    declared_canonical = sorted(
        {
            canonical
            for table in declared_raw
            if (canonical := report.canonical_name(table))
        }
    )
    affected = report.affected_tables()
    declared_set = set(declared_canonical)
    missing = [table for table in affected if table not in declared_set]

    if not declared_raw:
        violations.append(
            {
                "code": "missing_declaration",
                "message": (
                    "迁移中没有 op.declare_impact_scope(...) 申报，也没有外部"
                    "声明；本次发布未留下影响范围承诺。"
                ),
            }
        )

    if missing:
        evidence: dict[str, list[str]] = {table: [] for table in missing}
        for event in report.events:
            for canonical in report.canonical_tables(event):
                if canonical in evidence and event.location:
                    trace = f"{event.kind}@{event.location}"
                    if trace not in evidence[canonical]:
                        evidence[canonical].append(trace)
        lines = [
            "以下被修改的真实业务表未在影响范围申报中列出："
            + "、".join(missing)
        ]
        for table in missing:
            lines.append(
                f"  - 遗漏表 {table}；证据："
                + "；".join(evidence[table] or ["操作追溯"])
            )
        lines.append(
            "请在迁移的 op.declare_impact_scope(tables=[...]) 中补齐上述表"
            "（批量重建内部表与 rename 旧名已自动归并到真实业务表），"
            "然后重跑验收。"
        )
        violations.append(
            {
                "code": "undeclared_tables",
                "message": "\n".join(lines),
                "tables": missing,
                "evidence": evidence,
            }
        )

    covered_sql_keys = {_sql_key(item.sql) for item in explanations}
    unexplained: list[dict[str, Any]] = []
    for event in report.events:
        if event.kind != "execute_sql":
            continue
        key = event.detail.get("sql_key") or _sql_key(event.detail.get("sql"))
        if key in covered_sql_keys:
            continue
        unexplained.append(
            {
                "location": event.location,
                "sql": event.detail.get("sql", ""),
                "preview": event.detail.get("preview", ""),
            }
        )
    if unexplained:
        previews = "; ".join(
            f"{item['preview']}（{item['location'] or '未知位置'}）"
            for item in unexplained
        )
        violations.append(
            {
                "code": "unexplained_raw_sql",
                "message": (
                    "检测到无法自动追溯业务表的文本 SQL（op.execute），"
                    "提交者必须显式说明影响表与原因：使用 "
                    "op.execute_declared(sql, tables=[...], reason=...)，"
                    "或在 op.declare_impact_scope("
                    "sql_notes=[{'sql': ..., 'tables': [...], 'reason': ...}]"
                    ") 中逐条说明。未说明语句：" + previews
                ),
                "statements": unexplained,
            }
        )

    ok = not violations
    return VerificationResult(
        ok=ok,
        verdict="approved" if ok else "rejected",
        declared_tables=list(dict.fromkeys(declared_raw)),
        declared_canonical=declared_canonical,
        affected_tables=affected,
        missing_tables=missing,
        internal_mappings=list(report.internal_mappings),
        explained_sql=[item.to_dict() for item in explanations],
        unexplained_sql=unexplained,
        violations=violations,
        report=report,
    )


def load_declaration_file(
    path: str | Path,
) -> tuple[list[str], list[dict[str, Any]]]:
    """Load a JSON scope declaration file.

    Shape: {"tables": ["weather_readings"],
            "sql_notes": [{"sql": "...", "tables": [...], "reason": "..."}]}
    """
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, Mapping):
        raise ImpactScopeError(f"声明文件必须是 JSON 对象：{path}")
    tables = _as_string_tuple(data.get("tables"))
    notes = data.get("sql_notes") or []
    if isinstance(notes, (str, bytes)) or not isinstance(notes, Sequence):
        raise ImpactScopeError(f"声明文件 sql_notes 必须是列表：{path}")
    return list(tables), [dict(note) for note in notes]


def verify_migration(
    source: str | Path | ModuleType,
    *,
    declared_tables: Sequence[str] | None = None,
    sql_notes: Sequence[Mapping[str, Any]] | None = None,
    declaration_file: str | Path | None = None,
    direction: str = "upgrade",
) -> VerificationResult:
    """Collect impact from a migration and verify against its declaration.

    This is the main library entry point for acceptance scripts.
    """
    external_tables = list(declared_tables or ())
    external_notes: list[dict[str, Any]] = list(sql_notes or ())
    if declaration_file is not None:
        file_tables, file_notes = load_declaration_file(declaration_file)
        external_tables.extend(file_tables)
        external_notes.extend(file_notes)
    report = collect_impact(source, direction=direction)
    return verify_report(
        report,
        declared_tables=external_tables or None,
        sql_notes=external_notes or None,
    )


def _trace_lines(result: VerificationResult) -> dict[str, list[str]]:
    traces: dict[str, list[str]] = {
        table: [] for table in result.affected_tables
    }
    for event in result.report.events:
        if event.kind == "declare_scope":
            continue
        for table in result.report.canonical_tables(event):
            traces.setdefault(table, [])
            label = _event_label(event)
            location = f" @ {event.location}" if event.location else ""
            line = f"{label}{location}"
            if line not in traces[table]:
                traces[table].append(line)
    return traces


def _event_label(event: ImpactEvent) -> str:
    detail = event.detail
    if event.kind in ("create_index", "drop_index"):
        index_name = detail.get("index_name") or "<unnamed>"
        columns = detail.get("columns")
        column_text = f" ({', '.join(columns)})" if columns else ""
        verb = "新建索引" if event.kind == "create_index" else "删除索引"
        return f"{verb} {index_name}{column_text}"
    if event.kind == "batch_rebuild":
        temp = detail.get("temp_table")
        return f"批量重建表（Alembic 内部表 {temp} 归并到真实表）"
    if event.kind == "rename_table":
        return f"rename {detail.get('old_table')} -> {detail.get('new_table')}"
    if event.kind in ("execute_sql", "declared_sql"):
        return f"文本 SQL：{detail.get('preview', '')}"
    if event.kind == "declare_scope":
        return "影响范围申报"
    return event.kind


def render_human_report(result: VerificationResult) -> str:
    """Render the Chinese, acceptance-ready diagnostic report."""
    report = result.report
    out: list[str] = []
    out.append("=" * 72)
    out.append("Alembic 影响范围申报核验（impact-scope audit）")
    out.append("=" * 72)
    out.append(f"迁移脚本：{report.source_path or '<module>'}")
    if report.revision:
        out.append(f"修订标识：{report.revision}")
    out.append(
        "核验结论：通过（APPROVED）"
        if result.ok
        else "核验结论：不通过（REJECTED）"
    )
    out.append("")

    out.append(f"一、申报范围（{len(result.declared_tables)} 张表）")
    if result.declared_tables:
        out.append("  " + ", ".join(result.declared_tables))
    else:
        out.append("  （无申报）")
    for declaration in report.declarations:
        meta = []
        if declaration.release:
            meta.append(f"release={declaration.release}")
        if declaration.reason:
            meta.append(f"理由：{declaration.reason}")
        if declaration.location:
            meta.append(f"申报位置 @ {declaration.location}")
        if meta:
            out.append("  申报承诺：" + "；".join(meta))
    out.append("")

    traces = _trace_lines(result)
    out.append(f"二、追溯到的真实业务表（{len(result.affected_tables)} 张）")
    for table in result.affected_tables:
        marker = " [未申报]" if table in result.missing_tables else ""
        out.append(f"  - {table}{marker}")
        for line in traces.get(table, []):
            out.append(f"      · {line}")
    if not result.affected_tables:
        out.append("  （未追溯到任何表级操作）")
    out.append("")

    internal_count = len(result.internal_mappings)
    out.append(
        f"三、批量重建内部表归并（{internal_count} 条，" "不单独要求审批）"
    )
    for mapping in result.internal_mappings:
        location = (
            f" @ {mapping['location']}" if mapping.get("location") else ""
        )
        out.append(
            f"  - {mapping['internal']} -> {mapping['real']}"
            f" [{mapping.get('via', 'internal')}]{location}"
        )
    if not result.internal_mappings:
        out.append("  （无）")
    out.append("")

    out.append(
        f"四、文本 SQL 显式说明（已说明 {len(result.explained_sql)} 条，"
        f"未说明 {len(result.unexplained_sql)} 条）"
    )
    for item in result.explained_sql:
        out.append(f"  - [{item['source']}] {item.get('location') or '?'}")
        out.append(f"      SQL：{_preview(item['sql'])}")
        out.append(
            "      影响表："
            f"{', '.join(item['tables'])}；说明：{item['reason']}"
        )
    for item in result.unexplained_sql:
        out.append(f"  - [缺少显式说明] {item.get('location') or '?'}")
        out.append(f"      SQL：{item['preview']}")
    out.append("")

    out.append("五、问题清单")
    if result.violations:
        for violation in result.violations:
            for line in violation["message"].splitlines():
                out.append(f"  ! {line}")
    else:
        out.append(
            "  无：全部被修改的真实业务表均在申报范围内，"
            "文本 SQL 均有显式说明。"
        )
    out.append("")
    out.append(
        "结论："
        + (
            "申报与实际影响一致，可进入升级。"
            if result.ok
            else "申报范围不完整，升级前必须补齐声明并重新验收。"
        )
    )
    return "\n".join(out)


def manifest_for(result: VerificationResult) -> dict[str, Any]:
    """Build the JSON acceptance material (commitment + traced evidence)."""
    report = result.report
    table_traces: dict[str, list[dict[str, Any]]] = {}
    for event in report.events:
        if event.kind == "declare_scope":
            continue
        for table in report.canonical_tables(event):
            table_traces.setdefault(table, []).append(
                {
                    "kind": event.kind,
                    "location": event.location,
                    "detail": event.detail,
                }
            )
    first = report.declarations[0] if report.declarations else None
    return {
        "tool": "alembic.ext.impact_scope",
        "verdict": result.verdict,
        "migration": {
            "path": report.source_path,
            "module": report.module_name,
            "revision": report.revision,
        },
        "declaration": {
            "tables": first.tables if first else [],
            "reason": first.reason if first else None,
            "release": first.release if first else None,
            "location": first.location if first else None,
            "all_declarations": [d.to_dict() for d in report.declarations],
        },
        "declared_tables": result.declared_tables,
        "declared_canonical_tables": result.declared_canonical,
        "traced_tables": [
            {"table": table, "operations": table_traces.get(table, [])}
            for table in result.affected_tables
        ],
        "rename_lineage": report.rename_aliases,
        "internal_table_mappings": result.internal_mappings,
        "raw_sql": {
            "explained": result.explained_sql,
            "unexplained": result.unexplained_sql,
        },
        "missing_tables": result.missing_tables,
        "violations": result.violations,
    }


def main(argv: Sequence[str] | None = None) -> int:
    """Command line entry point for python -m alembic.ext.impact_scope."""
    import argparse

    parser = argparse.ArgumentParser(
        prog="python -m alembic.ext.impact_scope",
        description=(
            "核验 Alembic 迁移的影响范围申报：追溯索引/批量重建/rename "
            "到真实业务表，检查遗漏表与未说明文本 SQL。"
        ),
    )
    parser.add_argument("script", help="待核验的迁移脚本 .py 路径")
    parser.add_argument(
        "--declare-table",
        action="append",
        default=[],
        metavar="TABLE",
        help="额外申报的业务表（可重复；与脚本内声明合并）",
    )
    parser.add_argument(
        "--declaration-file",
        help='JSON 声明文件：{"tables": [...], "sql_notes": [...]}',
    )
    parser.add_argument(
        "--direction",
        choices=("upgrade", "downgrade"),
        default="upgrade",
        help="回放 upgrade() 还是 downgrade()（默认 upgrade）",
    )
    parser.add_argument(
        "--json", action="store_true", help="只输出 JSON 验收清单"
    )
    parser.add_argument("--output", help="把 JSON 验收清单写入指定文件")
    args = parser.parse_args(list(argv) if argv is not None else None)

    try:
        external_tables = list(args.declare_table)
        external_notes: list[dict[str, Any]] = []
        if args.declaration_file:
            file_tables, file_notes = load_declaration_file(
                args.declaration_file
            )
            external_tables.extend(file_tables)
            external_notes.extend(file_notes)
        result = verify_migration(
            args.script,
            declared_tables=external_tables or None,
            sql_notes=external_notes or None,
            direction=args.direction,
        )
    except ImpactScopeError as exc:
        print(f"影响范围核验无法执行：{exc}", file=sys.stderr)
        return 1

    manifest = result.to_manifest()
    if args.output:
        output_path = Path(args.output)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(
            json.dumps(manifest, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
    if args.json:
        print(json.dumps(manifest, ensure_ascii=False, indent=2))
    else:
        print(render_human_report(result))
        if args.output:
            print(f"\nJSON 验收清单已写入：{args.output}")
    return 0 if result.ok else 2


if __name__ == "__main__":  # pragma: no cover
    # When launched with python -m alembic.ext.impact_scope the module is
    # executed as __main__; alias it under its canonical name so migration
    # scripts importing alembic.ext.impact_scope reuse the same classes.
    sys.modules.setdefault("alembic.ext.impact_scope", sys.modules[__name__])
    raise SystemExit(main())
