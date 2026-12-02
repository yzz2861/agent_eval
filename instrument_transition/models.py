"""Peewee models for the transition window.

Two models map to the same physical table:

* :class:`InstrumentReading` is the new program's model.  Its
  :class:`~instrument_transition.fields.UnitDecimalField` spans the structured
  ``value``/``unit`` columns and the legacy ``reading_text`` column.
* :class:`LegacyInstrumentReading` is the previous-version process's model.
  It only knows the original text column, which the transition never rewrites
  or drops, so the old process keeps reading (and writing) raw strings.

:class:`TransitionRun` / :class:`TransitionIssue` persist each migration run
and the list of illegal values / index problems.
"""

from __future__ import annotations

from peewee import (
    AutoField,
    CharField,
    DatabaseProxy,
    ForeignKeyField,
    IntegerField,
    Model,
    TextField,
)

from .fields import LegacyUnitField, UnitDecimalField

# Module-level proxy so models can be defined before a concrete database exists;
# run_transition()/the CLI bind the models to the opened SqliteDatabase.
database_proxy = DatabaseProxy()


class InstrumentReading(Model):
    """New firmware / new program view of instrument readings."""

    class Meta:
        database = database_proxy
        table_name = "instrument_reading"

    id = AutoField()
    instrument_id = CharField(max_length=64, null=True, index=True)
    # The untouched legacy column; mapped under its original physical name.
    legacy_text = TextField(column_name="reading_text", null=True)
    # The unified exact-decimal field; its own column is the new TEXT column
    # that stores exact Decimal strings.
    value = UnitDecimalField(
        column_name="value",
        null=True,
        legacy_column="reading_text",
        unit_column="unit",
    )
    unit = LegacyUnitField(max_length=32, null=True,
                           legacy_column="reading_text")


class LegacyInstrumentReading(Model):
    """Previous-version process: reads/writes only the concatenated text."""

    class Meta:
        database = database_proxy
        table_name = "instrument_reading"

    id = AutoField()
    instrument_id = CharField(max_length=64, null=True)
    reading_text = TextField(column_name="reading_text", null=True)


class TransitionRun(Model):
    """One execution of the transition migration."""

    class Meta:
        database = database_proxy
        table_name = "instrument_transition_run"

    id = AutoField()
    started_at = CharField(max_length=40)
    finished_at = CharField(max_length=40, null=True)
    db_path = CharField(max_length=1024, null=True)
    table_name = CharField(max_length=128)
    field_name = CharField(max_length=128)
    status = CharField(max_length=32, default="running")
    total_rows = IntegerField(default=0)
    already_converted = IntegerField(default=0)
    converted_from_legacy = IntegerField(default=0)
    still_pending = IntegerField(default=0)
    empty_rows = IntegerField(default=0)
    invalid_count = IntegerField(default=0)
    index_error_count = IntegerField(default=0)
    report_json = TextField(null=True)


class TransitionIssue(Model):
    """A listed illegal legacy value or an index problem found by a run."""

    class Meta:
        database = database_proxy
        table_name = "instrument_transition_issue"

    id = AutoField()
    run = ForeignKeyField(TransitionRun, backref="issues",
                          column_name="run_id", null=True)
    kind = CharField(max_length=32)
    rowid = IntegerField(null=True)
    instrument_id = CharField(max_length=64, null=True)
    raw_text = TextField(null=True)
    reason = TextField(null=True)
    index_name = CharField(max_length=128, null=True)
    detail = TextField(null=True)
    created_at = CharField(max_length=40, null=True)


ALL_MODELS = [
    InstrumentReading,
    LegacyInstrumentReading,
    TransitionRun,
    TransitionIssue,
]
