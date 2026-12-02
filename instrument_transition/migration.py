"""Transition migration entry point.

The migration is driven by the custom field definition:

* UnitDecimalField declares which physical column holds the new exact Decimal
  value (the field itself), which column holds the separate unit, and which
  legacy text column still contains the baked-in dimension;
* every row is classified from those columns as already_converted
  (structured value present) or pending (only legacy text);
* interpretable legacy strings are parsed with Decimal and backfilled as
  exact TEXT, while illegal strings are collected into InvalidReading and
  persisted to the issue table;
* schema convergence (missing columns and the dual-layout expression indexes)
  goes through playhouse.migrate;
* index verification is a separate phase: missing/invalid indexes and
  PRAGMA integrity_check problems become IndexIssue records and raise
  TransitionIndexError by default -- the illegal-value list is always produced
  first, but it never swallows an index failure.

The legacy reading_text column is never updated or dropped, so a
previous-version process keeps reading the original text throughout.
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Sequence

from peewee import CharField, Field, SqliteDatabase, TextField
from playhouse.migrate import SchemaMigrator, migrate

from .fields import UnitDecimalField, install_reading_udfs
from .models import ALL_MODELS, InstrumentReading, TransitionIssue, TransitionRun
from .parsing import (
    CANON_DECIMAL_UDF,
    LEGACY_UNIT_UDF,
    LEGACY_VALUE_UDF,
    exact_decimal_text,
    parse_legacy_reading,
)


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


@dataclass
class InvalidReading:
    """One legacy text cell that could not be interpreted as a reading."""

    rowid: int
    instrument_id: Optional[str]
    raw_text: Optional[str]
    reason: str


@dataclass
class IndexIssue:
    """A detected index/schema-integrity failure."""

    name: str
    kind: str
    detail: str


@dataclass
class IndexStatus:
    """Verified state of one expected index."""

    name: str
    definition: str
    state: str  # created | present | verified | invalid | missing | error
    detail: Optional[str] = None


@dataclass
class MigrationReport:
    """Structured result of one transition run (serializable to JSON)."""

    db_path: Optional[str]
    table: str
    field_name: str
    total_rows: int = 0
    already_converted: int = 0
    converted_from_legacy: int = 0
    still_pending: int = 0
    empty_rows: int = 0
    invalid: List[InvalidReading] = field(default_factory=list)
    index_statuses: List[IndexStatus] = field(default_factory=list)
    index_errors: List[IndexIssue] = field(default_factory=list)
    run_id: Optional[int] = None

    @property
    def invalid_count(self) -> int:
        return len(self.invalid)

    @property
    def index_healthy(self) -> bool:
        return not self.index_errors

    @property
    def ok(self) -> bool:
        """True when the transition completed and all indexes are healthy."""
        return self.index_healthy

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), ensure_ascii=False, indent=indent)

    def format_text(self) -> str:
        newline = chr(10)
        lines = [
            "Instrument reading transition report",
            "=" * 42,
            "database      : %s" % (self.db_path or ":memory:"),
            "table/field   : %s.%s" % (self.table, self.field_name),
            "total rows    : %d" % self.total_rows,
            "already convert: %d" % self.already_converted,
            "backfilled    : %d" % self.converted_from_legacy,
            "still pending : %d" % self.still_pending,
            "empty rows    : %d" % self.empty_rows,
            "invalid values: %d" % self.invalid_count,
            "index errors  : %d" % len(self.index_errors),
            "",
            "Invalid legacy values:",
        ]
        if self.invalid:
            for item in self.invalid:
                raw = "<NULL>" if item.raw_text is None else repr(item.raw_text)
                lines.append("  - row %s (%s): %s | reason: %s"
                             % (item.rowid, item.instrument_id or "?", raw,
                                item.reason))
        else:
            lines.append("  (none)")
        lines.append("")
        lines.append("Indexes:")
        for status in self.index_statuses:
            detail = " [%s]" % status.detail if status.detail else ""
            lines.append("  - %-38s %s%s" % (status.name, status.state, detail))
        if self.index_errors:
            lines.append("")
            lines.append("INDEX FAILURES (not masked by invalid-value list):")
            for issue in self.index_errors:
                lines.append("  ! %s (%s): %s"
                             % (issue.name, issue.kind, issue.detail))
        return newline.join(lines)


class TransitionError(RuntimeError):
    """Base class for transition failures."""


class TransitionIndexError(TransitionError):
    """Raised when index verification finds failures after the data phase."""

    def __init__(self, report: MigrationReport):
        self.report = report
        super().__init__("%d index problem(s); see report run %s"
                         % (len(report.index_errors), report.run_id))


@dataclass(frozen=True)
class IndexSpec:
    name: str
    ddl: str
    tokens: Sequence[str]
    kind: str


def _quote_ident(name: str) -> str:
    return '"%s"' % name.replace('"', '""')


def build_index_specs(table: str,
                      reading_field: UnitDecimalField) -> List[IndexSpec]:
    """Derive the required indexes from the field definition."""
    value_col = reading_field.column_name
    unit_col = reading_field.unit_column_name
    legacy_col = reading_field.legacy_column_name
    qtable = _quote_ident(table)
    legacy_name = "idx_%s_legacy_text" % table
    instrument_name = "idx_%s_instrument" % table
    value_name = "idx_%s_value_canon" % table
    legacy_canon_name = "idx_%s_legacy_canon" % table

    return [
        IndexSpec(
            name=legacy_name,
            ddl="CREATE INDEX IF NOT EXISTS %s ON %s (%s)"
                % (_quote_ident(legacy_name), qtable, _quote_ident(legacy_col)),
            tokens=(legacy_col,),
            kind="legacy-text",
        ),
        IndexSpec(
            name=instrument_name,
            ddl="CREATE INDEX IF NOT EXISTS %s ON %s (%s)"
                % (_quote_ident(instrument_name), qtable,
                   _quote_ident("instrument_id")),
            tokens=("instrument_id",),
            kind="plain",
        ),
        IndexSpec(
            name=value_name,
            ddl="CREATE INDEX IF NOT EXISTS %s ON %s (%s(%s), %s)"
                % (_quote_ident(value_name), qtable,
                   CANON_DECIMAL_UDF, _quote_ident(value_col),
                   _quote_ident(unit_col)),
            tokens=(CANON_DECIMAL_UDF, value_col, unit_col),
            kind="value-expression",
        ),
        IndexSpec(
            name=legacy_canon_name,
            ddl="CREATE INDEX IF NOT EXISTS %s ON %s (%s(%s), %s(%s))"
                % (_quote_ident(legacy_canon_name), qtable,
                   LEGACY_VALUE_UDF, _quote_ident(legacy_col),
                   LEGACY_UNIT_UDF, _quote_ident(legacy_col)),
            tokens=(LEGACY_VALUE_UDF, LEGACY_UNIT_UDF, legacy_col),
            kind="legacy-expression",
        ),
    ]


class TransitionMigrator:
    """Runs the field-definition-driven transition against one database."""

    def __init__(self,
                 db: SqliteDatabase,
                 model: Any = InstrumentReading,
                 field_name: str = "value",
                 create_bookkeeping: bool = True,
                 backfill: bool = True,
                 verify_indexes: bool = True,
                 raise_on_index_error: bool = True):
        install_reading_udfs(db)
        db.bind(ALL_MODELS)
        self.db = db
        self.model = model
        self.field_name = field_name
        self.create_bookkeeping = create_bookkeeping
        self.backfill_enabled = backfill
        self.verify_indexes_enabled = verify_indexes
        self.raise_on_index_error = raise_on_index_error

        self.reading_field: UnitDecimalField = model._meta.fields[field_name]
        if not isinstance(self.reading_field, UnitDecimalField):
            raise TransitionError(
                "Field %s.%s is %s, expected UnitDecimalField"
                % (model.__name__, field_name,
                   type(self.reading_field).__name__))
        self.table = model._meta.table_name
        self.report = MigrationReport(
            db_path=getattr(db, "database", None),
            table=self.table,
            field_name=field_name,
        )
        self.specs = build_index_specs(self.table, self.reading_field)
        self.run_record: Optional[TransitionRun] = None

    # -- public entry ----------------------------------------------------

    def run(self) -> MigrationReport:
        self._ensure_tables()
        self._open_run_record()
        try:
            self._converge_schema()
            if self.backfill_enabled:
                self._classify_and_backfill()
            if self.verify_indexes_enabled:
                self._verify_indexes()
            else:
                self._record_index_presence()
            self._persist_issues()
            self._finish_run_record()
        except TransitionIndexError:
            self._mark_run("index_error")
            raise
        except Exception:
            self._mark_run("failed")
            raise

        if self.report.index_errors and self.raise_on_index_error:
            self._mark_run("index_error")
            raise TransitionIndexError(self.report)
        return self.report

    # -- phases ----------------------------------------------------------

    def _ensure_tables(self) -> None:
        if not self.db.table_exists(self.table):
            self.model.create_table(safe=True)
        if self.create_bookkeeping:
            TransitionRun.create_table(safe=True)
            TransitionIssue.create_table(safe=True)

    def _open_run_record(self) -> None:
        if not self.create_bookkeeping:
            return
        self.run_record = TransitionRun.create(
            started_at=_now_iso(),
            db_path=self.report.db_path,
            table_name=self.table,
            field_name=self.field_name,
            status="running",
        )
        self.report.run_id = self.run_record.id

    def _converge_schema(self) -> None:
        """Add missing columns/indexes via the playhouse migration entry."""
        existing_columns = {column.name
                            for column in self.db.get_columns(self.table)}
        migrator = SchemaMigrator.from_database(self.db)
        operations = []

        value_col = self.reading_field.column_name
        unit_col = self.reading_field.unit_column_name
        legacy_col = self.reading_field.legacy_column_name

        if value_col not in existing_columns:
            operations.append(migrator.add_column(
                self.table, value_col, self.reading_field))
        if unit_col not in existing_columns:
            operations.append(migrator.add_column(
                self.table, unit_col, CharField(max_length=32, null=True)))
        if legacy_col not in existing_columns:
            operations.append(migrator.add_column(
                self.table, legacy_col, TextField(null=True)))

        for spec in self.specs:
            operations.append(migrator.sql(spec.ddl))

        if operations:
            with self.db.atomic():
                migrate(*operations)

        # Final index states are recorded by _verify_indexes (or by
        # _record_index_presence when verification is disabled).

    def _classify_and_backfill(self) -> None:
        pk_field = self.model._meta.primary_key
        pk_column = pk_field.column_name if isinstance(pk_field, Field) else "id"
        instrument_field = self.model._meta.fields.get("instrument_id")
        instrument_column = (instrument_field.column_name
                             if instrument_field is not None else None)

        value_col = self.reading_field.column_name
        unit_col = self.reading_field.unit_column_name
        legacy_col = self.reading_field.legacy_column_name

        select_columns = [_quote_ident(pk_column)]
        index_map: Dict[str, int] = {"pk": 0}
        cursor_index = 1
        if instrument_column is not None:
            select_columns.append(_quote_ident(instrument_column))
            index_map["instrument"] = cursor_index
            cursor_index += 1
        for key, name in (("legacy", legacy_col), ("value", value_col),
                          ("unit", unit_col)):
            select_columns.append(_quote_ident(name))
            index_map[key] = cursor_index
            cursor_index += 1

        sql = "SELECT %s FROM %s ORDER BY %s" % (
            ", ".join(select_columns), _quote_ident(self.table),
            _quote_ident(pk_column))
        rows = self.db.execute_sql(sql).fetchall()
        self.report.total_rows = len(rows)

        updates: List[tuple] = []
        for row in rows:
            rowid = row[index_map["pk"]]
            instrument_id = (row[index_map["instrument"]]
                             if "instrument" in index_map else None)
            legacy = row[index_map["legacy"]]
            value = row[index_map["value"]]
            unit = row[index_map["unit"]]

            value_present = value is not None and str(value).strip() != ""
            if value_present:
                # Already converted according to the field definition: the
                # structured column is populated.  Leave the legacy text and
                # every other column exactly as the old process wrote them.
                self.report.already_converted += 1
                continue

            if legacy is None:
                # No legacy cell and no structured value: nothing to convert
                # or report.  A blank *string* is an illegal value and falls
                # through to the parser so it is listed in the report.
                self.report.empty_rows += 1
                continue

            parsed = parse_legacy_reading(legacy)
            if not parsed.ok:
                self.report.invalid.append(InvalidReading(
                    rowid=rowid,
                    instrument_id=instrument_id,
                    raw_text=legacy if isinstance(legacy, str) else str(legacy),
                    reason=parsed.reason or "unparseable legacy value",
                ))
                self.report.still_pending += 1
                continue

            exact_value = exact_decimal_text(parsed.value)
            if unit is None or (isinstance(unit, str) and not unit.strip()):
                updates.append((
                    "UPDATE %s SET %s = ?, %s = ? WHERE %s = ?"
                    % (_quote_ident(self.table), _quote_ident(value_col),
                       _quote_ident(unit_col), _quote_ident(pk_column)),
                    (exact_value, parsed.unit, rowid),
                ))
            else:
                updates.append((
                    "UPDATE %s SET %s = ? WHERE %s = ?"
                    % (_quote_ident(self.table), _quote_ident(value_col),
                       _quote_ident(pk_column)),
                    (exact_value, rowid),
                ))
            self.report.converted_from_legacy += 1

        if updates:
            with self.db.atomic():
                for update_sql, params in updates:
                    self.db.execute_sql(update_sql, params)

    def _persist_issues(self) -> None:
        if not self.create_bookkeeping or self.run_record is None:
            return
        for item in self.report.invalid:
            TransitionIssue.create(
                run=self.run_record,
                kind="invalid_value",
                rowid=item.rowid,
                instrument_id=item.instrument_id,
                raw_text=item.raw_text,
                reason=item.reason,
                created_at=_now_iso(),
            )
        for issue in self.report.index_errors:
            TransitionIssue.create(
                run=self.run_record,
                kind="index_%s" % issue.kind,
                index_name=issue.name,
                detail=issue.detail,
                created_at=_now_iso(),
            )

    def _record_index_presence(self) -> None:
        master = self._index_master()
        for spec in self.specs:
            if spec.name in master:
                self.report.index_statuses.append(IndexStatus(
                    name=spec.name,
                    definition=master[spec.name] or spec.ddl,
                    state="present",
                ))

    def _verify_indexes(self) -> None:
        master = self._index_master()
        for spec in self.specs:
            existing_sql = master.get(spec.name)
            if existing_sql is None:
                self.report.index_statuses.append(IndexStatus(
                    name=spec.name, definition=spec.ddl, state="missing",
                    detail="expected index absent after schema phase"))
                self.report.index_errors.append(IndexIssue(
                    spec.name, "missing",
                    "expected index %s was not created" % spec.name))
                continue

            normalized = "".join(existing_sql.split()).lower().replace('"', "")
            missing_tokens = [token for token in spec.tokens
                             if token.lower() not in normalized]
            if missing_tokens:
                self.report.index_statuses.append(IndexStatus(
                    name=spec.name, definition=existing_sql,
                    state="invalid",
                    detail="definition lacks %s" % ", ".join(missing_tokens)))
                self.report.index_errors.append(IndexIssue(
                    spec.name, "invalid_definition",
                    "index definition does not match the field definition "
                    "(missing tokens: %s)" % ", ".join(missing_tokens)))
                continue

            try:
                # Rebuilding proves the index expression/columns are physically
                # usable and surfaces corruption that CREATE IF NOT EXISTS
                # would leave untouched.
                self.db.execute_sql("REINDEX %s" % _quote_ident(spec.name))
            except Exception as exc:  # noqa: BLE001 - reported, not swallowed
                detail = "%s: %s" % (type(exc).__name__, exc)
                self.report.index_statuses.append(IndexStatus(
                    name=spec.name, definition=existing_sql,
                    state="error", detail=detail))
                self.report.index_errors.append(IndexIssue(
                    spec.name, "reindex_failed", detail))
                continue

            self.report.index_statuses.append(IndexStatus(
                name=spec.name, definition=existing_sql, state="verified"))

        try:
            integrity_rows = self.db.execute_sql(
                "PRAGMA integrity_check").fetchall()
        except Exception as exc:  # noqa: BLE001
            self.report.index_errors.append(IndexIssue(
                "<database>", "integrity_check_failed",
                "%s: %s" % (type(exc).__name__, exc)))
        else:
            if not (len(integrity_rows) == 1 and integrity_rows[0][0] == "ok"):
                detail = "; ".join(str(row[0]) for row in integrity_rows[:10])
                self.report.index_errors.append(IndexIssue(
                    "<database>", "integrity_check", detail))

    def _index_master(self) -> Dict[str, Optional[str]]:
        rows = self.db.execute_sql(
            "SELECT name, sql FROM sqlite_master "
            "WHERE type = 'index' AND tbl_name = ?",
            (self.table,)).fetchall()
        return {name: sql for name, sql in rows}

    def _finish_run_record(self) -> None:
        if self.run_record is None:
            return
        self._mark_run("completed" if self.report.index_healthy
                       else "index_error")

    def _mark_run(self, status: str) -> None:
        if self.run_record is None:
            return
        TransitionRun.update(
            finished_at=_now_iso(),
            status=status,
            total_rows=self.report.total_rows,
            already_converted=self.report.already_converted,
            converted_from_legacy=self.report.converted_from_legacy,
            still_pending=self.report.still_pending,
            empty_rows=self.report.empty_rows,
            invalid_count=self.report.invalid_count,
            index_error_count=len(self.report.index_errors),
            report_json=self.report.to_json(),
        ).where(TransitionRun.id == self.run_record.id).execute()


def run_transition(db: SqliteDatabase,
                   model: Any = InstrumentReading,
                   field_name: str = "value",
                   **kwargs: Any) -> MigrationReport:
    """Convenience entry point for TransitionMigrator."""
    return TransitionMigrator(db, model=model, field_name=field_name,
                              **kwargs).run()
