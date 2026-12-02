"""Transition layer for instrument readings stored as text-with-unit.

The package implements the cut-over described in the task:

* :class:`~instrument_transition.fields.UnitDecimalField` is a Peewee custom
  field that presents one exact ``Decimal`` reading while querying both the
  new structured columns (``value`` + ``unit``) and the legacy concatenated
  text column (``reading_text``).
* :func:`~instrument_transition.migration.run_transition` is the migration
  entry point built on ``playhouse.migrate``.  It classifies rows from the
  field definition (already converted vs pending), backfills exact Decimal
  values, lists illegal legacy strings, and verifies indexes without letting
  data-quality reports hide index failures.
* :func:`~instrument_transition.seed.build_half_upgraded_database` creates the
  half-upgraded SQLite database the transition starts from.
* :mod:`instrument_transition.cli` / ``python -m instrument_transition``
  provide the command line entry point.
"""

from .fields import UnitDecimalField, install_reading_udfs
from .migration import (
    IndexIssue,
    IndexStatus,
    MigrationReport,
    TransitionIndexError,
    TransitionMigrator,
    TransitionError,
    InvalidReading,
    run_transition,
)
from .models import (
    ALL_MODELS,
    InstrumentReading,
    LegacyInstrumentReading,
    TransitionIssue,
    TransitionRun,
    database_proxy,
)
from .parsing import (
    LEGACY_UNIT_UDF,
    LEGACY_VALUE_UDF,
    CANON_DECIMAL_UDF,
    LegacyParse,
    canonical_decimal_key,
    exact_decimal_text,
    normalize_unit,
    parse_legacy_reading,
)
from .database import create_sqlite_database
from .seed import SEED_ROWS, build_half_upgraded_database
from .cli import main

__all__ = [
    "UnitDecimalField",
    "install_reading_udfs",
    "run_transition",
    "TransitionMigrator",
    "MigrationReport",
    "InvalidReading",
    "IndexIssue",
    "IndexStatus",
    "TransitionError",
    "TransitionIndexError",
    "InstrumentReading",
    "LegacyInstrumentReading",
    "TransitionRun",
    "TransitionIssue",
    "ALL_MODELS",
    "database_proxy",
    "parse_legacy_reading",
    "LegacyParse",
    "canonical_decimal_key",
    "exact_decimal_text",
    "normalize_unit",
    "CANON_DECIMAL_UDF",
    "LEGACY_VALUE_UDF",
    "LEGACY_UNIT_UDF",
    "create_sqlite_database",
    "build_half_upgraded_database",
    "SEED_ROWS",
    "main",
]

__version__ = "1.0.0"
