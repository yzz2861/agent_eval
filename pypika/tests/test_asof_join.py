import sqlite3
import unittest

from pypika import DialectNotSupported, PostgreSQLQuery, SQLLiteQuery, Table
from pypika.functions import Count, Sum


class AsOfJoinSqlTests(unittest.TestCase):
    bills = Table("bills")
    tax_zones = Table("tax_zones")

    def test_open_cutoff_and_tie_breaker_are_rendered(self):
        query = (
            SQLLiteQuery.from_(self.bills)
            .asof_join(self.tax_zones)
            .on(self.bills.tax_key == self.tax_zones.tax_key)
            .as_of(
                self.bills.issued_at,
                self.tax_zones.valid_from,
                self.tax_zones.valid_to,
                self.tax_zones.revision,
            )
            .select(self.bills.id, self.tax_zones.zone)
        )
        sql = str(query)

        self.assertIn("LIMIT 1", sql)
        self.assertIn('("bills"."issued_at" < "tax_zones"."valid_to")', sql)
        self.assertIn('ORDER BY "tax_zones"."valid_from" DESC', sql)
        self.assertIn('"tax_zones"."revision" DESC', sql)

    def test_no_cutoff_has_no_upper_bound(self):
        query = (
            SQLLiteQuery.from_(self.bills)
            .asof_join(self.tax_zones)
            .on(self.bills.tax_key == self.tax_zones.tax_key)
            .as_of(self.bills.issued_at, self.tax_zones.valid_from)
            .select(self.bills.id, self.tax_zones.zone)
        )
        sql = str(query)

        self.assertNotIn('"valid_to"', sql)
        self.assertIn("LIMIT 1", sql)

    def test_unsupported_dialect_is_rejected(self):
        query = (
            PostgreSQLQuery.from_(self.bills)
            .asof_join(self.tax_zones)
            .on(self.bills.tax_key == self.tax_zones.tax_key)
            .as_of(self.bills.issued_at, self.tax_zones.valid_from)
            .select(self.bills.id, self.tax_zones.zone)
        )

        with self.assertRaises(DialectNotSupported):
            str(query)


class AsOfJoinExecutionTests(unittest.TestCase):
    def setUp(self):
        self.conn = sqlite3.connect(":memory:")
        self.conn.executescript("""
            CREATE TABLE bills (id INTEGER PRIMARY KEY, tax_key TEXT, issued_at TEXT, amount REAL);
            CREATE TABLE tax_zones (
                tax_key TEXT,
                valid_from TEXT,
                valid_to TEXT,
                revision INTEGER,
                zone TEXT,
                rate REAL
            );
            """)

    def tearDown(self):
        self.conn.close()

    def test_same_day_bills_get_distinct_zones_from_correction_ranges(self):
        self.conn.executescript("""
            INSERT INTO bills VALUES
                (1, 'K', '2026-01-01 09:00:00', 10),
                (2, 'K', '2026-01-01 15:00:00', 20);
            INSERT INTO tax_zones VALUES
                ('K', '2026-01-01 00:00:00', '2026-01-01 12:00:00', 1, 'morning', 0.10),
                ('K', '2026-01-01 12:00:00', NULL, 1, 'afternoon', 0.20),
                ('K', '2026-01-01 09:00:00', '2026-01-01 12:00:00', 2, 'morning-corrected', 0.15);
            """)
        bills = Table("bills")
        tax_zones = Table("tax_zones")
        query = (
            SQLLiteQuery.from_(bills)
            .asof_join(tax_zones)
            .on(bills.tax_key == tax_zones.tax_key)
            .as_of(bills.issued_at, tax_zones.valid_from, tax_zones.valid_to, tax_zones.revision)
            .select(bills.id, tax_zones.zone, tax_zones.rate)
            .orderby(bills.id)
        )

        rows = self.conn.execute(str(query)).fetchall()
        self.assertEqual(
            [(1, "morning-corrected", 0.15), (2, "afternoon", 0.20)],
            rows,
        )
        self.assertEqual(2, len(rows))

    def test_tie_is_resolved_by_explicit_tie_breaker(self):
        self.conn.executescript("""
            INSERT INTO bills VALUES (1, 'K', '2026-01-01 10:00:00', 10);
            INSERT INTO tax_zones VALUES
                ('K', '2026-01-01 00:00:00', NULL, 1, 'old', 0.10),
                ('K', '2026-01-01 00:00:00', NULL, 2, 'newer-revision', 0.15);
            """)
        bills = Table("bills")
        tax_zones = Table("tax_zones")
        query = (
            SQLLiteQuery.from_(bills)
            .asof_join(tax_zones)
            .on(bills.tax_key == tax_zones.tax_key)
            .as_of(bills.issued_at, tax_zones.valid_from, tie_breaker=tax_zones.revision)
            .select(bills.id, tax_zones.zone)
        )

        self.assertEqual([(1, "newer-revision")], self.conn.execute(str(query)).fetchall())

    def test_aggregation_after_asof_join(self):
        self.conn.executescript("""
            INSERT INTO bills VALUES
                (1, 'K', '2026-01-01 09:00:00', 10),
                (2, 'K', '2026-01-01 09:00:00', 30),
                (3, 'K', '2026-01-01 15:00:00', 20);
            INSERT INTO tax_zones VALUES
                ('K', '2026-01-01 00:00:00', '2026-01-01 12:00:00', 1, 'morning', 0.10),
                ('K', '2026-01-01 12:00:00', NULL, 1, 'afternoon', 0.20);
            """)
        bills = Table("bills")
        tax_zones = Table("tax_zones")
        query = (
            SQLLiteQuery.from_(bills)
            .asof_join(tax_zones)
            .on(bills.tax_key == tax_zones.tax_key)
            .as_of(bills.issued_at, tax_zones.valid_from, tax_zones.valid_to, tax_zones.revision)
            .select(tax_zones.zone, Sum(bills.amount).as_("total"), Count(bills.id).as_("count"))
            .groupby(tax_zones.zone)
            .orderby(tax_zones.zone)
        )

        self.assertEqual(
            [("afternoon", 20, 1), ("morning", 40, 2)],
            self.conn.execute(str(query)).fetchall(),
        )


if __name__ == "__main__":
    unittest.main()
