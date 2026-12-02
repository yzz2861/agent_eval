"""Command line entry point for the instrument reading transition.

Subcommands: seed (create the half-upgraded fixture), migrate (run the
transition), issues (list persisted illegal/index issues), demo (end-to-end
acceptance flow). Run with: python -m instrument_transition demo
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
from decimal import Decimal
from typing import List, Optional

from .database import create_sqlite_database
from .migration import TransitionIndexError, run_transition
from .models import (
    InstrumentReading,
    LegacyInstrumentReading,
    TransitionIssue,
    TransitionRun,
)
from .seed import SEED_ROWS, build_half_upgraded_database

DEFAULT_DB = os.path.join("data", "instrument_readings_halfup.db")


def _default_db() -> str:
    return os.environ.get("INSTRUMENT_TRANSITION_DB", DEFAULT_DB)


def _open_db(path: str):
    return create_sqlite_database(path)


def _print_hits(title: str, rows: List[InstrumentReading]) -> None:
    print("  %s -> %d row(s)" % (title, len(rows)))
    for row in rows:
        value = None if row.value is None else str(row.value)
        print("      id=%-3s instrument=%-9s legacy=%r value=%s unit=%r"
              % (row.id, row.instrument_id, row.legacy_text, value, row.unit))


def cmd_seed(args: argparse.Namespace) -> int:
    path = build_half_upgraded_database(args.db, force=not args.keep)
    print("Half-upgraded database ready: %s" % path)
    print("Seed rows: %d (old text / new Decimal+unit / illegal mix)"
          % len(SEED_ROWS))
    print("Next: python -m instrument_transition migrate --db %s" % path)
    return 0


def cmd_migrate(args: argparse.Namespace) -> int:
    db = _open_db(args.db)
    try:
        try:
            report = run_transition(
                db, raise_on_index_error=not args.allow_index_errors)
        except TransitionIndexError as exc:
            report = exc.report
            print(report.format_text())
            if args.json:
                print(json.dumps(report.to_dict(), ensure_ascii=False, indent=2))
            return 3
        print(report.format_text())
        if args.json:
            print(json.dumps(report.to_dict(), ensure_ascii=False, indent=2))
        return 0 if (report.ok or args.allow_index_errors) else 3
    finally:
        db.close()


def cmd_issues(args: argparse.Namespace) -> int:
    db = _open_db(args.db)
    try:
        db.bind([TransitionRun, TransitionIssue])
        query = (TransitionIssue
                 .select(TransitionIssue, TransitionRun)
                 .join(TransitionRun,
                       on=(TransitionIssue.run == TransitionRun.id))
                 .order_by(TransitionIssue.id.desc())
                 .limit(args.limit))
        rows = list(query)
        if not rows:
            print("No transition issues recorded in %s yet." % args.db)
            return 0
        for issue in rows:
            run = issue.run
            if issue.kind == "invalid_value":
                print("[run %s] invalid row %s (%s): %r -> %s"
                      % (run.id, issue.rowid, issue.instrument_id,
                         issue.raw_text, issue.reason))
            else:
                print("[run %s] %s index=%s: %s"
                      % (run.id, issue.kind, issue.index_name, issue.detail))
        return 0
    finally:
        db.close()


def _demo_index_failure_contract() -> bool:
    """Prove illegal-value listing and index-failure surfacing coexist."""
    tmp_dir = tempfile.mkdtemp(prefix="instrument-transition-idx-")
    bad_path = os.path.join(tmp_dir, "broken_index.db")
    build_half_upgraded_database(bad_path)
    bad_db = _open_db(bad_path)
    try:
        # A stale index using the expected name but the wrong definition:
        # verification must flag it instead of being hidden by bad rows.
        bad_db.execute_sql(
            "CREATE INDEX idx_instrument_reading_value_canon "
            "ON instrument_reading(value)")
        try:
            run_transition(bad_db, raise_on_index_error=True)
        except TransitionIndexError as exc:
            report = exc.report
            assert len(report.invalid) == 5, report.invalid
            bad_indexes = [issue.name for issue in report.index_errors]
            assert "idx_instrument_reading_value_canon" in bad_indexes, \
                report.index_errors
            persisted = (TransitionIssue
                         .select()
                         .where(TransitionIssue.kind == "invalid_value")
                         .count())
            assert persisted == 5, persisted
            print("  index-failure contract OK: %d illegal values listed; "
                  "index failure surfaced for %s; %d issue rows persisted"
                  % (len(report.invalid), ", ".join(bad_indexes),
                     persisted + len(report.index_errors)))
            return True
        print("  ERROR: expected TransitionIndexError for stale index")
        return False
    finally:
        bad_db.close()


def cmd_demo(args: argparse.Namespace) -> int:
    db_path = args.db or _default_db()
    print("1) Building a fresh half-upgraded database at %s" % db_path)
    build_half_upgraded_database(db_path, force=True)

    db = _open_db(db_path)
    try:
        db.bind([InstrumentReading, LegacyInstrumentReading])

        print("2) Old process reads the original text BEFORE migration:")
        before = {row.id: row.reading_text
                  for row in LegacyInstrumentReading.select().order_by(
                      LegacyInstrumentReading.id)}
        for row_id in sorted(before):
            print("     old-read id=%-3s %r" % (row_id, before[row_id]))

        print("3) Running the Peewee/playhouse migration transition:")
        try:
            report = run_transition(db)
        except TransitionIndexError as exc:
            print(exc.report.format_text())
            return 3
        print(report.format_text())
        if not report.ok:
            return 3
        assert report.total_rows == len(SEED_ROWS)
        assert report.invalid_count == 5, report.invalid

        print("4) New program equality queries hit BOTH representations:")
        value_field = InstrumentReading.value
        hits_2345 = list(InstrumentReading.select().where(
            value_field == Decimal("23.45")))
        _print_hits("value == Decimal('23.45') (any unit)", hits_2345)
        hit_ids = {row.id for row in hits_2345}
        assert {1, 8, 9}.issubset(hit_ids), hit_ids

        hits_v = list(InstrumentReading.select().where(
            value_field.match(Decimal("23.45"), unit="V")))
        _print_hits("match(Decimal('23.45'), unit='V')", hits_v)
        assert {row.id for row in hits_v} == {1, 9}

        hp = "0.12345678901234567890123456789"
        hits_hp = list(InstrumentReading.select().where(
            value_field == Decimal(hp)))
        _print_hits("high-precision Decimal equality", hits_hp)
        assert {row.id for row in hits_hp} == {2, 10}
        for row in hits_hp:
            assert row.value == Decimal(hp), row.value
            raw_type = db.execute_sql(
                "SELECT typeof(value) FROM instrument_reading WHERE id = ?",
                (row.id,)).fetchone()[0]
            assert raw_type == "text", raw_type

        hits_c = list(InstrumentReading.select().where(
            value_field.match(Decimal("100"), unit="℃")))
        _print_hits("match(Decimal('100'), unit='℃')", hits_c)
        assert {row.id for row in hits_c} == {4, 12}

        print("5) Old process still reads the exact original text AFTER "
              "migration:")
        after = {row.id: row.reading_text
                 for row in LegacyInstrumentReading.select().order_by(
                     LegacyInstrumentReading.id)}
        assert before == after, "legacy text column was modified!"
        old_exact = LegacyInstrumentReading.get(
            LegacyInstrumentReading.reading_text == "  100.00 ℃ ")
        print("     exact legacy lookup of '  100.00 ℃ ' -> id=%s "
              "(unchanged)" % old_exact.id)

        print("6) A lingering old process writes a new old-format row after "
              "migration; the new query must still see it live:")
        old_only = LegacyInstrumentReading.create(
            instrument_id="INST-OLD-PROC", reading_text="7.77 V")
        live_hits = list(InstrumentReading.select().where(
            value_field.match(Decimal("7.77"), unit="V")))
        _print_hits("match(Decimal('7.77'), unit='V') after old write",
                    live_hits)
        assert any(row.id == old_only.id and row.value == Decimal("7.77")
                   and row.unit == "V" for row in live_hits)

        print("7) Query plan uses the transition expression indexes:")
        query = InstrumentReading.select().where(
            value_field == Decimal("23.45"))
        sql, params = query.sql()
        plan = db.execute_sql("EXPLAIN QUERY PLAN " + sql, params).fetchall()
        for line in plan:
            print("     ", tuple(line))
        plan_text = " ".join(str(part) for line in plan for part in line)
        assert "idx_instrument_reading_value_canon" in plan_text
        assert "idx_instrument_reading_legacy_canon" in plan_text

        print("8) Index-failure contract (illegal list must not mask it):")
        assert _demo_index_failure_contract()

        print("DEMO PASSED: dual-format equality, exact precision, legacy "
              "read/write compatibility, issue listing and index "
              "verification all work.")
        return 0
    finally:
        db.close()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m instrument_transition",
        description="Peewee transition for text-with-unit instrument columns "
                    "to Decimal value plus separate unit.")
    sub = parser.add_subparsers(dest="command", required=True)

    p_seed = sub.add_parser("seed", help="create the half-upgraded fixture DB")
    p_seed.add_argument("--db", default=_default_db())
    p_seed.add_argument("--keep", action="store_true",
                        help="do not delete an existing database file")
    p_seed.set_defaults(func=cmd_seed)

    p_migrate = sub.add_parser("migrate", help="run the transition migration")
    p_migrate.add_argument("--db", default=_default_db())
    p_migrate.add_argument("--json", action="store_true",
                           help="also print the JSON report")
    p_migrate.add_argument("--allow-index-errors", action="store_true",
                           help="do not exit 3 when index verification fails")
    p_migrate.set_defaults(func=cmd_migrate)

    p_issues = sub.add_parser("issues", help="list persisted transition issues")
    p_issues.add_argument("--db", default=_default_db())
    p_issues.add_argument("--limit", type=int, default=50)
    p_issues.set_defaults(func=cmd_issues)

    p_demo = sub.add_parser("demo", help="run the end-to-end acceptance demo")
    p_demo.add_argument("--db", default=None,
                        help="database path (default: %s)" % DEFAULT_DB)
    p_demo.set_defaults(func=cmd_demo)
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
