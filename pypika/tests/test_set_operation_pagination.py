import sqlite3
import unittest

from pypika import Dialects, Order, Query, Table
from pypika.dialects import PostgreSQLQuery, SQLLiteQuery


class SetOperationBranchPaginationSqlTests(unittest.TestCase):
    table = Table("samples")

    def branch(self, query_cls, site, limit=3):
        return (
            query_cls.from_(self.table)
            .select(self.table.id, self.table.site, self.table.created_at)
            .where(self.table.site == site)
            .orderby(self.table.created_at, order=Order.desc)
            .limit(limit)
        )

    def outer_list(self, query_cls, page_size=4, offset=None):
        first = self.branch(query_cls, "A")
        second = self.branch(query_cls, "B")
        union = first.union_all(second)
        union = union.orderby(self.table.created_at, order=Order.desc).limit(page_size)
        if offset is not None:
            union = union.offset(offset)
        return union

    def test_default_dialect_keeps_parenthesized_branch_structure(self):
        first = Query.from_(self.table).select(self.table.id).orderby(self.table.created_at).limit(3)
        second = Query.from_(self.table).select(self.table.id).orderby(self.table.created_at).limit(3)

        self.assertEqual(
            '(SELECT "id" FROM "samples" ORDER BY "created_at" LIMIT 3) UNION ALL '
            '(SELECT "id" FROM "samples" ORDER BY "created_at" LIMIT 3)',
            str(first.union_all(second)),
        )

    def test_postgresql_generates_legal_parenthesized_branches(self):
        sql = str(self.outer_list(PostgreSQLQuery))

        self.assertEqual(
            '(SELECT "id","site","created_at" FROM "samples" WHERE "site"=\'A\' '
            'ORDER BY "created_at" DESC LIMIT 3) UNION ALL '
            '(SELECT "id","site","created_at" FROM "samples" WHERE "site"=\'B\' '
            'ORDER BY "created_at" DESC LIMIT 3) '
            'ORDER BY "created_at" DESC LIMIT 4',
            sql,
        )

    def test_postgresql_outer_offset_is_rendered_separately(self):
        sql = str(self.outer_list(PostgreSQLQuery, offset=4))

        self.assertTrue(sql.startswith('(SELECT "id","site","created_at"'))
        self.assertIn('LIMIT 3) UNION ALL (SELECT', sql)
        self.assertTrue(sql.endswith('ORDER BY "created_at" DESC LIMIT 4 OFFSET 4'), sql)

    def test_sqlite_renders_paginated_branches_as_derived_tables(self):
        sql = str(self.outer_list(SQLLiteQuery))

        self.assertEqual(
            'SELECT * FROM (SELECT "id","site","created_at" FROM "samples" '
            'WHERE "site"=\'A\' ORDER BY "created_at" DESC LIMIT 3) '
            'UNION ALL '
            'SELECT * FROM (SELECT "id","site","created_at" FROM "samples" '
            'WHERE "site"=\'B\' ORDER BY "created_at" DESC LIMIT 3) '
            'ORDER BY "created_at" DESC LIMIT 4',
            sql,
        )

    def test_sqlite_dialect_can_be_forced_via_get_sql(self):
        union = self.outer_list(Query)

        sql = union.get_sql(dialect=Dialects.SQLLITE)

        self.assertTrue(sql.startswith('SELECT * FROM (SELECT "id","site","created_at"'), sql)
        self.assertNotIn(") UNION ALL (", sql)

    def test_plain_sqlite_union_uses_bare_arms(self):
        first = SQLLiteQuery.from_(self.table).select(self.table.id).where(self.table.site == "A")
        second = SQLLiteQuery.from_(self.table).select(self.table.id).where(self.table.site == "B")

        self.assertEqual(
            'SELECT "id" FROM "samples" WHERE "site"=\'A\' UNION ALL ' 'SELECT "id" FROM "samples" WHERE "site"=\'B\'',
            str(first.union_all(second)),
        )


class SqliteBranchAndOuterPaginationExecutionTests(unittest.TestCase):
    """
    End-to-end check of the research-desk scenario:

    three sites each contribute their newest three samples (branch selection with
    its own ORDER BY/LIMIT); the union is then ordered and paginated as one list
    (outer rules).  Every generated statement is executed against SQLite.
    """

    SITES = ("A", "B", "C")
    BRANCH_LIMIT = 3
    PAGE_SIZE = 4

    @classmethod
    def setUpClass(cls):
        cls.connection = sqlite3.connect(":memory:")
        cls.connection.execute(
            "CREATE TABLE samples (" "id INTEGER PRIMARY KEY, site TEXT, score INTEGER, created_at TEXT)"
        )
        schedules = {
            "A": [f"2026-11-{day:02d} 09:00:00" for day in range(1, 9)],
            "B": [f"2026-12-{day:02d} 10:00:00" for day in range(1, 9)],
            "C": [f"2026-10-{day:02d} 08:00:00" for day in range(1, 9)],
        }
        rows = []
        sample_id = 1
        for site in cls.SITES:
            for day in range(1, 9):
                rows.append((sample_id, site, 1000 - sample_id, schedules[site][day - 1]))
                sample_id += 1
        cls.connection.executemany("INSERT INTO samples (id, site, score, created_at) VALUES (?, ?, ?, ?)", rows)
        cls.connection.commit()

    @classmethod
    def tearDownClass(cls):
        cls.connection.close()

    def branch_query(self, site):
        samples = Table("samples")
        return (
            SQLLiteQuery.from_(samples)
            .select(samples.id, samples.site, samples.score, samples.created_at)
            .where(samples.site == site)
            .orderby(samples.created_at, order=Order.desc)
            .limit(self.BRANCH_LIMIT)
        )

    def outer_page_query(self, offset):
        samples = Table("samples")
        union = self.branch_query(self.SITES[0])
        for site in self.SITES[1:]:
            union = union.union_all(self.branch_query(site))
        return union.orderby(samples.created_at, order=Order.desc).limit(self.PAGE_SIZE).offset(offset)

    def test_each_site_branch_returns_exactly_its_newest_three(self):
        expected_ids = {"A": [8, 7, 6], "B": [16, 15, 14], "C": [24, 23, 22]}
        for site in self.SITES:
            with self.subTest(site=site):
                rows = self.connection.execute(str(self.branch_query(site))).fetchall()
                self.assertEqual([row[0] for row in rows], expected_ids[site])
                self.assertEqual({row[1] for row in rows}, {site})

    def test_outer_pages_match_merged_branch_results_at_each_position(self):
        branch_rows = []
        for site in self.SITES:
            branch_rows.extend(self.connection.execute(str(self.branch_query(site))).fetchall())
        expected_order = [row[0] for row in sorted(branch_rows, key=lambda row: row[3], reverse=True)]

        page_positions = []
        for page in range(3):
            offset = page * self.PAGE_SIZE
            sql = str(self.outer_page_query(offset))
            self.assertIn("SELECT * FROM (", sql)
            rows = self.connection.execute(sql).fetchall()
            page_positions.extend(row[0] for row in rows)

        self.assertEqual(page_positions, expected_order)
        self.assertEqual(page_positions, [16, 15, 14, 8, 7, 6, 24, 23, 22])

    def test_outer_page_one_changes_positions_across_sites(self):
        first_page = self.connection.execute(str(self.outer_page_query(0))).fetchall()
        second_page = self.connection.execute(str(self.outer_page_query(4))).fetchall()

        self.assertEqual([row[0] for row in first_page], [16, 15, 14, 8])
        self.assertEqual([row[0] for row in second_page], [7, 6, 24, 23])

        # The page boundary cuts through site A's branch: its newest row is at
        # position 4 while its next two rows move to positions 5 and 6.
        self.assertEqual([row[0] for row in first_page if row[1] == "A"], [8])
        self.assertEqual([row[0] for row in second_page if row[1] == "A"], [7, 6])
        # Site C's oldest-ish branch rows only enter the list at positions 7-9.
        self.assertEqual([row[0] for row in second_page if row[1] == "C"], [24, 23])


if __name__ == "__main__":
    unittest.main()
