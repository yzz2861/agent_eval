"""Build the representative half-upgraded SQLite database.

The fixture mirrors the real cut-over state:

* the old schema has ``instrument_reading(id, instrument_id, reading_text)``
  with an index on the legacy text column (used by the previous process);
* an early schema step already added the new ``value`` (exact Decimal text)
  and ``unit`` columns -- the database is therefore *half* upgraded;
* some rows come from new firmware (structured ``value`` + ``unit``),
  some are old-only text rows with interpretable values of varying precision
  and formatting, one row is dual-represented, and several legacy cells are
  illegal and must be listed rather than silently dropped;
* the new transition expression indexes do not exist yet -- the migration
  entry point creates and verifies them.
"""

from __future__ import annotations

import os
from typing import List, Optional, Tuple

from .database import create_sqlite_database

# Each tuple is (instrument_id, legacy reading_text, new value text, unit).
# ``value`` is stored as an exact Decimal string (TEXT affinity).
SEED_ROWS: List[Tuple[Optional[str], Optional[str], Optional[str], Optional[str]]] = [
    # --- old-only legacy text rows: interpretable, exact precision -------
    ("INST-001", "23.45 V", None, None),
    ("INST-001", "0.12345678901234567890123456789 V", None, None),
    ("INST-002", "1.2e-3 A", None, None),
    ("INST-002", "  100.00 ℃ ", None, None),
    ("INST-003", "5.000 Hz", None, None),
    ("INST-003", "-17.25 Ω", None, None),
    ("INST-004", "1.5e-6 m", None, None),
    # Same numeric value as the first row but a different dimension: the
    # unit-aware query must exclude this when unit='V' is requested.
    ("INST-009", "23.45 A", None, None),
    # --- new firmware rows: Decimal value + separate unit ----------------
    ("INST-001", None, "23.45", "V"),
    ("INST-001", None, "0.12345678901234567890123456789", "V"),
    ("INST-002", None, "0.0012", "A"),
    ("INST-002", None, "100", "℃"),
    ("INST-003", None, "5.000", "Hz"),
    ("INST-003", None, "-17.25", "Ω"),
    ("INST-005", None, "3.141592653589793238462643383279", "kPa"),
    # --- dual-represented row (already converted, original kept) ----------
    ("INST-006", "42.0 m/s", "42.0", "m/s"),
    # --- illegal legacy cells: must be reported, never crash the run ----
    ("INST-007", "CALIBRATION_FAILED", None, None),
    ("INST-007", "--", None, None),
    ("INST-008", "12.34.56 V", None, None),
    ("INST-008", "   ", None, None),
    ("INST-008", "NaN V", None, None),
]

SEED_TABLE = "instrument_reading"


def build_half_upgraded_database(path: str,
                                rows: Optional[List[Tuple[Optional[str], Optional[str],
                                                          Optional[str], Optional[str]]]] = None,
                                force: bool = True):
    """Create (or recreate) the half-upgraded fixture database at ``path``.

    Returns the path.  ``path=':memory:'`` returns an open in-memory db that
    the caller owns (use :func:`create_sqlite_database` directly if you need
    the handle); file paths are closed before returning.
    """
    seed_rows = list(SEED_ROWS if rows is None else rows)

    if path != ":memory:" and force and os.path.exists(path):
        os.remove(path)
    if path != ":memory:":
        parent = os.path.dirname(os.path.abspath(path))
        os.makedirs(parent, exist_ok=True)

    db = create_sqlite_database(path)
    try:
        # Original old-version schema: the unit is baked into reading_text.
        db.execute_sql(
            "CREATE TABLE %s ("
            "id INTEGER PRIMARY KEY, "
            "instrument_id TEXT, "
            "reading_text TEXT)" % SEED_TABLE)
        # Index the previous process relies on for exact text lookups.
        db.execute_sql(
            'CREATE INDEX idx_instrument_reading_text ON %s ("reading_text")'
            % SEED_TABLE)
        db.execute_sql(
            'CREATE INDEX idx_instrument_reading_instrument ON %s '
            '("instrument_id")' % SEED_TABLE)
        # The first half of the upgrade: structured columns exist but are
        # only populated by new firmware so far.
        db.execute_sql(
            'ALTER TABLE %s ADD COLUMN "value" TEXT' % SEED_TABLE)
        db.execute_sql(
            'ALTER TABLE %s ADD COLUMN "unit" TEXT' % SEED_TABLE)

        for instrument_id, reading_text, value, unit in seed_rows:
            db.execute_sql(
                'INSERT INTO %s (instrument_id, reading_text, value, unit) '
                'VALUES (?, ?, ?, ?)' % SEED_TABLE,
                (instrument_id, reading_text, value, unit))
        if path == ":memory:":
            # Keep the connection reachable for the caller via the returned
            # database object: attach it to the function result through the
            # module? Simpler: return db for memory, path for files.
            return db
    finally:
        if path != ":memory:":
            db.close()
    return path
