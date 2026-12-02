"""Unittest suite for the instrument reading transition.

Runs with the repository virtualenv interpreter::

    .venv/bin/python -m unittest instrument_transition.tests -v

All databases live under the system temporary directory (the worker TMPDIR in
this evaluation), so the suite never writes binary fixtures into the repo.
"""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import unittest
from decimal import Decimal
from pathlib import Path

from instrument_transition import (
    InstrumentReading,
    LegacyInstrumentReading,
    TransitionIssue,
    TransitionRun,
    TransitionIndexError,
    build_half_upgraded_database,
    canonical_decimal_key,
    create_sqlite_database,
    main as cli_main,
    parse_legacy_reading,
    run_transition,
)
from instrument_transition.seed import SEED_ROWS

REPO_ROOT = Path(__file__).resolve().parent.parent


class ParserTests(unittest.TestCase):
    def test_interpretable_strings_keep_exact_decimal(self):
        cases = [
            ("23.45 V", Decimal("23.45"), "V"),
            ("23.45V", Decimal("23.45"), "V"),
            ("  100.00 ℃ ", Decimal("100.00"), "℃"),
            ("1.2e-3 A", Decimal("1.2e-3"), "A"),
            ("-17.25 Ω", Decimal("-17.25"), "Ω"),
            ("5.000 Hz", Decimal("5.000"), "Hz"),
            ("0.12345678901234567890123456789 V",
             Decimal("0.12345678901234567890123456789"), "V"),
        ]
        for raw, expected_value, expected_unit in cases:
            parsed = parse_legacy_reading(raw)
            self.assertTrue(parsed.ok, raw)
            self.assertEqual(parsed.value, expected_value, raw)
            self.assertEqual(parsed.unit, expected_unit, raw)
            # No float rounding: the full digit string survives.
            self.assertEqual(str(parsed.value), str(expected_value), raw)

    def test_canonical_key_is_scale_insensitive_but_exact(self):
        self.assertEqual(canonical_decimal_key(Decimal("1.20")),
                         canonical_decimal_key(Decimal("1.2")))
        self.assertEqual(canonical_decimal_key(Decimal("1.20")), "1.2")
        hp = "0.12345678901234567890123456789"
        self.assertEqual(canonical_decimal_key(Decimal(hp)), hp)

    def test_illegal_values_are_reported_with_reasons(self):
        for raw in (None, 123, "", "   ", "CALIBRATION_FAILED", "--",
                    "12.34.56 V", "NaN V", "Infinity A"):
            parsed = parse_legacy_reading(raw)
            self.assertFalse(parsed.ok, raw)
            self.assertTrue(parsed.reason, raw)


class TempDatabaseTestCase(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory(prefix="it-transition-")
        self.dir = Path(self.temp_dir.name)
        self.db_path = str(self.dir / "test.db")
        self.db = None

    def tearDown(self):
        if self.db is not None:
            try:
                self.db.close()
            except Exception:
                pass
        self.temp_dir.cleanup()

    def open_db(self, path=None):
        self.db = create_sqlite_database(path or self.db_path)
        return self.db

    def seed_half_upgraded(self, path=None):
        return build_half_upgraded_database(path or self.db_path, force=True)


class EndToEndTransitionTests(TempDatabaseTestCase):
    def test_report_classifies_converted_pending_and_invalid(self):
        self.seed_half_upgraded()
        db = self.open_db()
        report = run_transition(db)

        self.assertEqual(report.total_rows, len(SEED_ROWS))
        self.assertEqual(report.total_rows, 21)
        self.assertEqual(report.already_converted, 8)
        self.assertEqual(report.converted_from_legacy, 8)
        self.assertEqual(report.still_pending, 5)
        self.assertEqual(report.empty_rows, 0)
        self.assertEqual(report.invalid_count, 5)
        self.assertEqual(report.index_errors, [])
        self.assertTrue(report.ok)
        self.assertEqual({status.state for status in report.index_statuses},
                         {"verified"})

        listed = {item.raw_text: item.reason for item in report.invalid}
        self.assertIn("CALIBRATION_FAILED", listed)
        self.assertIn("--", listed)
        self.assertIn("12.34.56 V", listed)
        self.assertIn("   ", listed)
        self.assertIn("NaN V", listed)
        self.assertTrue(any("number prefix" in reason
                            for reason in listed.values()))

        self.assertEqual(
            TransitionIssue.select()
            .where(TransitionIssue.kind == "invalid_value").count(), 5)
        run_record = TransitionRun.get_by_id(report.run_id)
        self.assertEqual(run_record.status, "completed")
        self.assertEqual(run_record.invalid_count, 5)
        self.assertEqual(run_record.index_error_count, 0)

    def test_legacy_text_column_is_never_modified(self):
        self.seed_half_upgraded()
        db = self.open_db()
        before = dict(db.execute_sql(
            "SELECT id, reading_text FROM instrument_reading").fetchall())
        run_transition(db)
        after = dict(db.execute_sql(
            "SELECT id, reading_text FROM instrument_reading").fetchall())
        self.assertEqual(before, after)

    def test_high_precision_is_stored_as_exact_text(self):
        self.seed_half_upgraded()
        db = self.open_db()
        run_transition(db)
        hp = "0.12345678901234567890123456789"
        stored = db.execute_sql(
            "SELECT value, typeof(value) FROM instrument_reading "
            "WHERE reading_text = ?", (hp + " V",)).fetchone()
        self.assertEqual(stored[0], hp)
        self.assertEqual(stored[1], "text")

        hits = list(InstrumentReading.select().where(
            InstrumentReading.value == Decimal(hp)))
        self.assertEqual({row.id for row in hits}, {2, 10})
        for row in hits:
            self.assertEqual(row.value, Decimal(hp))

    def test_equality_query_matches_both_layouts(self):
        self.seed_half_upgraded()
        self.open_db()
        run_transition(self.db)
        ids = lambda query: {row.id for row in query}  # noqa: E731

        # Value-only equality: old "23.45 V" (id 1), old "23.45 A" (id 8),
        # new Decimal+unit row (id 9).
        self.assertEqual(
            ids(InstrumentReading.select().where(
                InstrumentReading.value == Decimal("23.45"))),
            {1, 8, 9})

        # Unit-aware equality constrains the dimension on both layouts.
        self.assertEqual(
            ids(InstrumentReading.select().where(
                InstrumentReading.value.match(Decimal("23.45"), unit="V"))),
            {1, 9})
        self.assertEqual(
            ids(InstrumentReading.select().where(
                InstrumentReading.value.match(Decimal("100"), unit="℃"))),
            {4, 12})
        self.assertEqual(
            ids(InstrumentReading.select().where(
                InstrumentReading.value.match(Decimal("0.0012"), unit="A"))),
            {3, 11})
        self.assertEqual(
            ids(InstrumentReading.select().where(
                InstrumentReading.value.match(Decimal("-17.25"), unit="Ω"))),
            {6, 14})

        # No valid row matches a value that does not exist; illegal rows are
        # never returned by value equality.
        self.assertEqual(
            ids(InstrumentReading.select().where(
                InstrumentReading.value == Decimal("999999"))), set())

    def test_old_process_still_reads_original_strings(self):
        self.seed_half_upgraded()
        self.open_db()
        run_transition(self.db)
        rows = list(LegacyInstrumentReading.select().order_by(
            LegacyInstrumentReading.id))
        self.assertEqual(len(rows), len(SEED_ROWS))
        expected = {index + 1: row[1] for index, row in enumerate(SEED_ROWS)}
        self.assertEqual({row.id: row.reading_text for row in rows}, expected)

        exact = LegacyInstrumentReading.get(
            LegacyInstrumentReading.reading_text == "  100.00 ℃ ")
        self.assertEqual(exact.id, 4)

    def test_rerun_is_idempotent_and_backfills_late_old_write(self):
        self.seed_half_upgraded()
        self.open_db()
        first = run_transition(self.db)
        self.assertEqual((first.already_converted,
                          first.converted_from_legacy), (8, 8))

        second = run_transition(self.db)
        self.assertEqual((second.already_converted,
                          second.converted_from_legacy), (16, 0))
        self.assertEqual(second.invalid_count, 5)

        # The previous-version process is still alive and writes an
        # old-format row after the migration has run.
        late = LegacyInstrumentReading.create(
            instrument_id="INST-LATE", reading_text="7.77 V")
        hits = list(InstrumentReading.select().where(
            InstrumentReading.value.match(Decimal("7.77"), unit="V")))
        self.assertEqual({row.id for row in hits}, {late.id})
        unified = hits[0]
        self.assertEqual(unified.value, Decimal("7.77"))
        self.assertEqual(unified.unit, "V")

        third = run_transition(self.db)
        self.assertEqual(third.converted_from_legacy, 1)
        backfilled = InstrumentReading.get_by_id(late.id)
        self.assertEqual(backfilled.value, Decimal("7.77"))
        self.assertEqual(backfilled.unit, "V")

    def test_dropped_expression_index_is_recreated(self):
        self.seed_half_upgraded()
        db = self.open_db()
        run_transition(db)
        db.execute_sql("DROP INDEX idx_instrument_reading_legacy_canon")
        report = run_transition(db)
        self.assertTrue(report.ok)
        states = {status.name: status.state for status in report.index_statuses}
        self.assertEqual(states["idx_instrument_reading_legacy_canon"],
                         "verified")


class IndexFailureContractTests(TempDatabaseTestCase):
    def test_stale_index_failure_is_surfaced_not_masked(self):
        self.seed_half_upgraded()
        db = self.open_db()
        # Same name the field definition expects, but a plain index without
        # the parsing expression -> verification must flag it.
        db.execute_sql(
            "CREATE INDEX idx_instrument_reading_value_canon "
            "ON instrument_reading(value)")

        with self.assertRaises(TransitionIndexError) as context:
            run_transition(db)
        report = context.exception.report

        # The illegal-value list is still fully produced...
        self.assertEqual(report.invalid_count, 5)
        # ...and the index failure is reported distinctly and loudly.
        error_names = [issue.name for issue in report.index_errors]
        self.assertIn("idx_instrument_reading_value_canon", error_names)
        kinds = [issue.kind for issue in report.index_errors]
        self.assertIn("invalid_definition", kinds)

        run_record = TransitionRun.get_by_id(report.run_id)
        self.assertEqual(run_record.status, "index_error")
        index_issues = TransitionIssue.select().where(
            TransitionIssue.kind.startswith("index_")).count()
        self.assertGreaterEqual(index_issues, 1)

        # In non-raising mode the same run returns an unhealthy report.
        relaxed = run_transition(db, raise_on_index_error=False)
        self.assertFalse(relaxed.ok)
        self.assertEqual(relaxed.invalid_count, 5)
        self.assertTrue(relaxed.index_errors)


class SchemaEvolutionTests(TempDatabaseTestCase):
    def test_migrator_adds_new_columns_to_old_table(self):
        # The oldest on-disk shape: only the baked-in text column plus the
        # instrument id.  The half-upgraded fixture already has value/unit;
        # this proves the playhouse migration entry adds them when absent.
        db = create_sqlite_database(self.db_path)
        db.execute_sql(
            "CREATE TABLE instrument_reading ("
            "id INTEGER PRIMARY KEY, instrument_id TEXT, reading_text TEXT)")
        db.execute_sql(
            "CREATE INDEX idx_old_reading_text ON instrument_reading(reading_text)")
        db.execute_sql(
            "INSERT INTO instrument_reading (instrument_id, reading_text) "
            "VALUES ('INST-OLD', '42.5 V')")
        db.close()

        db = self.open_db()
        report = run_transition(db)
        self.assertEqual(report.converted_from_legacy, 1)
        columns = {column.name for column in db.get_columns("instrument_reading")}
        self.assertIn("value", columns)
        self.assertIn("unit", columns)

        hits = list(InstrumentReading.select().where(
            InstrumentReading.value == Decimal("42.5")))
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0].value, Decimal("42.5"))
        self.assertEqual(hits[0].unit, "V")

    def test_run_on_empty_database_creates_schema_and_bookkeeping(self):
        db = self.open_db()
        report = run_transition(db)
        self.assertEqual(report.total_rows, 0)
        self.assertTrue(report.ok)
        self.assertTrue(db.table_exists("instrument_reading"))
        self.assertTrue(db.table_exists("instrument_transition_run"))
        self.assertTrue(db.table_exists("instrument_transition_issue"))


class CliTests(unittest.TestCase):
    def test_module_entry_help(self):
        proc = subprocess.run(
            [sys.executable, "-m", "instrument_transition", "--help"],
            cwd=str(REPO_ROOT), capture_output=True, text=True, timeout=60)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("demo", proc.stdout)

    def test_seed_migrate_issues_and_demo_commands(self):
        with tempfile.TemporaryDirectory(prefix="it-cli-") as tmp:
            db_path = os.path.join(tmp, "cli.db")
            self.assertEqual(cli_main(["seed", "--db", db_path]), 0)
            self.assertTrue(os.path.exists(db_path))

            rc = cli_main(["migrate", "--db", db_path, "--json"])
            self.assertEqual(rc, 0)

            issues_rc = cli_main(["issues", "--db", db_path])
            self.assertEqual(issues_rc, 0)

            demo_db = os.path.join(tmp, "demo.db")
            self.assertEqual(cli_main(["demo", "--db", demo_db]), 0)


if __name__ == "__main__":  # pragma: no cover
    unittest.main(verbosity=2)
