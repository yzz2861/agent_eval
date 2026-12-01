import sqlite3
import unittest

from pypika import Order, Parameter, Query, Table
from pypika import functions as fn
from pypika.cursor import (
    CursorDirection,
    CursorPage,
    CursorPaginationError,
    CursorPaginator,
    NullsPosition,
    SortRule,
    cursor_paginate,
)
from pypika.dialects import PostgreSQLQuery, SQLLiteQuery

T_HIGH = "2026-12-01 10:00:00"
T_MID = "2026-12-01 09:00:00"
T_LOW = "2026-11-30 09:00:00"

DELIVERY_RULES = [
    SortRule("last_sign_time", Order.desc, NullsPosition.last),
    SortRule("site_id", Order.asc, unique=True),
]


def build_delivery_query():
    sites = Table("sites")
    deliveries = Table("deliveries")
    return (
        SQLLiteQuery.from_(sites)
        .left_join(deliveries)
        .on(sites.site_id == deliveries.site_id)
        .select(
            sites.site_id.as_("site_id"),
            fn.Max(deliveries.sign_time).as_("last_sign_time"),
        )
        .groupby(sites.site_id)
    )


def build_database():
    connection = sqlite3.connect(":memory:")
    connection.row_factory = sqlite3.Row
    connection.executescript("""
        CREATE TABLE sites (
            site_id INTEGER PRIMARY KEY,
            site_name TEXT NOT NULL,
            active INTEGER NOT NULL DEFAULT 1
        );
        CREATE TABLE deliveries (
            id INTEGER PRIMARY KEY,
            site_id INTEGER NOT NULL,
            sign_time TEXT
        );
        INSERT INTO sites (site_id, site_name, active) VALUES
            (1, 'Alpha', 1), (2, 'Bravo', 1), (3, 'Charlie', 1), (4, 'Delta', 1),
            (5, 'Echo', 1), (6, 'Foxtrot', 1), (7, 'Golf', 1), (8, 'Hotel', 1);
        INSERT INTO deliveries (site_id, sign_time) VALUES
            (1, '2026-12-01 10:00:00'),
            (1, '2026-11-28 08:00:00'),
            (2, '2026-12-01 10:00:00'),
            (2, '2026-11-29 08:00:00'),
            (3, '2026-12-01 10:00:00'),
            (8, '2026-12-01 09:00:00'),
            (4, '2026-11-30 09:00:00'),
            (5, NULL),
            (6, NULL),
            (7, NULL);
        """)
    return connection


def expected_delivery_order(connection):
    rows = connection.execute("""
        SELECT s.site_id AS site_id, MAX(d.sign_time) AS last_sign_time
        FROM sites AS s
        LEFT JOIN deliveries AS d ON s.site_id = d.site_id
        GROUP BY s.site_id
        ORDER BY last_sign_time DESC NULLS LAST, site_id ASC
        """).fetchall()
    return [(row["site_id"], row["last_sign_time"]) for row in rows]


class CursorSqlGenerationTests(unittest.TestCase):
    def test_first_page_uses_canonical_order_without_cursor_predicate(self):
        page = cursor_paginate(build_delivery_query(), DELIVERY_RULES, page_size=3)

        self.assertIsInstance(page, CursorPage)
        self.assertEqual([], page.parameters)
        self.assertIsNone(page.cursor_values)
        self.assertEqual(CursorDirection.NEXT, page.direction)
        self.assertTrue(
            page.sql.endswith('ORDER BY "last_sign_time" DESC NULLS LAST,"site_id" ASC LIMIT 3'),
            page.sql,
        )
        # The source query (JOIN / MAX alias / GROUP BY) is preserved verbatim
        # inside the derived table.
        self.assertIn(
            'SELECT "sites"."site_id" "site_id",' 'MAX("deliveries"."sign_time") "last_sign_time"',
            page.sql,
        )
        self.assertIn(
            'LEFT JOIN "deliveries" ON "sites"."site_id"="deliveries"."site_id"',
            page.sql,
        )
        self.assertIn('GROUP BY "sites"."site_id"', page.sql)
        self.assertNotIn("WHERE", page.sql)

    def test_next_page_builds_keyset_predicate_and_ordered_parameters(self):
        cursor = {"last_sign_time": T_HIGH, "site_id": 2}
        page = cursor_paginate(build_delivery_query(), DELIVERY_RULES, cursor, page_size=3)

        self.assertEqual([T_HIGH, T_HIGH, T_HIGH, 2], page.parameters)
        self.assertEqual(page.sql.count("?"), len(page.parameters))
        self.assertIn(
            'WHERE "last_sign_time"<? OR "last_sign_time" IS NULL OR '
            '(("last_sign_time"=? OR ("last_sign_time" IS NULL AND ? IS NULL)) '
            'AND "site_id">?)',
            page.sql,
        )
        self.assertTrue(page.sql.endswith('ORDER BY "last_sign_time" DESC NULLS LAST,"site_id" ASC LIMIT 3'))

    def test_null_cursor_values_are_bound_as_none_in_placeholder_order(self):
        page = cursor_paginate(
            build_delivery_query(),
            DELIVERY_RULES,
            {"last_sign_time": None, "site_id": 5},
            page_size=3,
        )
        self.assertEqual([None, None, 5], page.parameters)
        self.assertEqual(page.sql.count("?"), 3)
        self.assertIn('("last_sign_time"=? OR ("last_sign_time" IS NULL AND ? IS NULL))', page.sql)
        self.assertIn('"site_id">?', page.sql)

    def test_previous_page_returns_canonical_order_at_top_level(self):
        cursor = {"last_sign_time": T_HIGH, "site_id": 2}
        page = cursor_paginate(
            build_delivery_query(),
            DELIVERY_RULES,
            cursor,
            page_size=3,
            direction=CursorDirection.PREVIOUS,
        )

        # The outermost query is the normal display ordering, so the SQL itself
        # returns rows in display order without any client-side reversal.
        self.assertTrue(
            page.sql.rstrip().endswith('ORDER BY "last_sign_time" DESC NULLS LAST,"site_id" ASC'),
            page.sql,
        )
        # The inner window scans the reversed order to pick the nearest rows.
        # SQLite defaults ASC to NULLS FIRST, so reversing the site key yields
        # DESC with NULLS LAST.
        self.assertIn('ORDER BY "last_sign_time" ASC NULLS FIRST,"site_id" DESC NULLS LAST LIMIT 3', page.sql)
        self.assertIn('"_pypika_cursor_window"', page.sql)
        self.assertEqual([T_HIGH, T_HIGH, T_HIGH, 2], page.parameters)
        self.assertEqual(page.sql.count("?"), len(page.parameters))

    def test_tuple_unpack_and_params_alias(self):
        page = cursor_paginate(
            build_delivery_query(),
            DELIVERY_RULES,
            {"last_sign_time": T_HIGH, "site_id": 2},
            page_size=2,
        )
        sql, params = page
        self.assertEqual(page.sql, sql)
        self.assertEqual(page.parameters, params)
        self.assertEqual(page.params, params)
        self.assertEqual(page[0], sql)
        self.assertEqual(page[1], params)

    def test_custom_placeholder_style(self):
        page = cursor_paginate(
            build_delivery_query(),
            DELIVERY_RULES,
            {"last_sign_time": T_HIGH, "site_id": 2},
            page_size=3,
            placeholder="%s",
        )
        self.assertEqual(4, page.sql.count("%s"))
        self.assertNotIn("?", page.sql)
        self.assertEqual([T_HIGH, T_HIGH, T_HIGH, 2], page.parameters)

    def test_source_parameters_are_prepended_in_final_placeholder_order(self):
        events = Table("sign_events")
        source = (
            SQLLiteQuery.from_(events)
            .select(events.site_id.as_("site_id"), fn.Max(events.sign_time).as_("last_sign_time"))
            .where(events.tenant_id == Parameter("?"))
            .groupby(events.site_id)
        )
        page = cursor_paginate(
            source,
            DELIVERY_RULES,
            {"last_sign_time": T_HIGH, "site_id": 2},
            page_size=3,
            source_parameters=["tenant-42"],
        )
        self.assertEqual(
            ["tenant-42", T_HIGH, T_HIGH, T_HIGH, 2],
            page.parameters,
        )
        self.assertEqual(page.sql.count("?"), len(page.parameters))
        source_placeholder = page.sql.index('"tenant_id"=?')
        cursor_placeholder = page.sql.index('WHERE "last_sign_time"<?')
        self.assertLess(source_placeholder, cursor_placeholder)

    def test_tuple_rules_and_string_direction_are_accepted(self):
        rules = [
            ("last_sign_time", "desc", "last"),
            ("site_id", Order.asc, None, True),
        ]
        page = cursor_paginate(
            build_delivery_query(),
            rules,
            (T_HIGH, 2),
            page_size=3,
            direction="previous",
        )
        self.assertEqual(CursorDirection.PREVIOUS, page.direction)
        self.assertTrue(page.sql.endswith('ORDER BY "last_sign_time" DESC NULLS LAST,"site_id" ASC'))
        self.assertEqual([T_HIGH, T_HIGH, T_HIGH, 2], page.parameters)


class PostgreSqlDialectTests(unittest.TestCase):
    def test_postgresql_dialect_generation_next(self):
        source = (
            PostgreSQLQuery.from_("deliveries")
            .select("site_id", fn.Max("sign_time").as_("last_sign_time"))
            .groupby("site_id")
        )
        page = cursor_paginate(
            source,
            DELIVERY_RULES,
            {"last_sign_time": T_HIGH, "site_id": 2},
            page_size=5,
            direction=CursorDirection.NEXT,
            placeholder="%s",
        )

        self.assertIn(
            'SELECT "site_id",MAX(\'sign_time\') "last_sign_time" FROM "deliveries" GROUP BY "site_id"',
            page.sql,
        )
        self.assertIn('ORDER BY "last_sign_time" DESC NULLS LAST,"site_id" ASC LIMIT 5', page.sql)
        self.assertIn('"_pypika_cursor_source"', page.sql)
        self.assertEqual(4, page.sql.count("%s"))
        self.assertNotIn("?", page.sql)
        self.assertEqual([T_HIGH, T_HIGH, T_HIGH, 2], page.parameters)
        # PostgreSQL-style NULL default for ASC is NULLS LAST, so the strict
        # site comparator also admits NULL site ids after the cursor value.
        self.assertIn('("site_id">%s OR "site_id" IS NULL)', page.sql)

    def test_postgresql_dialect_generation_previous(self):
        source = (
            PostgreSQLQuery.from_("deliveries")
            .select("site_id", fn.Max("sign_time").as_("last_sign_time"))
            .groupby("site_id")
        )
        page = cursor_paginate(
            source,
            DELIVERY_RULES,
            {"last_sign_time": T_HIGH, "site_id": 2},
            page_size=5,
            direction=CursorDirection.PREVIOUS,
            placeholder="%s",
        )

        self.assertTrue(
            page.sql.rstrip().endswith('ORDER BY "last_sign_time" DESC NULLS LAST,"site_id" ASC'),
        )
        self.assertIn('ORDER BY "last_sign_time" ASC NULLS FIRST,"site_id" DESC NULLS FIRST LIMIT 5', page.sql)
        self.assertIn('"_pypika_cursor_window"', page.sql)
        self.assertEqual(page.sql.count("%s"), len(page.parameters))

    def test_postgresql_explicit_nulls_first_on_descending_key(self):
        rules = [
            SortRule("last_sign_time", Order.desc, NullsPosition.first),
            SortRule("site_id", Order.asc, unique=True),
        ]
        source = (
            PostgreSQLQuery.from_("deliveries")
            .select("site_id", fn.Max("sign_time").as_("last_sign_time"))
            .groupby("site_id")
        )
        page = cursor_paginate(source, rules, page_size=10)
        self.assertIn(
            'ORDER BY "last_sign_time" DESC NULLS FIRST,"site_id" ASC',
            page.sql,
        )


class CursorValidationTests(unittest.TestCase):
    def test_wildcard_projection_is_rejected(self):
        source = Query.from_("sites").select("*")
        with self.assertRaises(CursorPaginationError):
            cursor_paginate(source, [SortRule("site_id", Order.asc, unique=True)])

    def test_table_star_projection_is_rejected(self):
        sites = Table("sites")
        source = Query.from_(sites).select(sites.star)
        with self.assertRaises(CursorPaginationError):
            cursor_paginate(source, [SortRule("site_id", Order.asc, unique=True)])

    def test_ambiguous_output_column_is_rejected(self):
        accounts = Table("accounts")
        sites = Table("sites")
        source = (
            Query.from_(accounts)
            .join(sites)
            .on(accounts.site_id == sites.site_id)
            .select(accounts.site_id, sites.site_id)
        )
        with self.assertRaisesRegex(CursorPaginationError, "ambiguous"):
            cursor_paginate(source, [SortRule("site_id", Order.asc, unique=True)])

    def test_unknown_sort_column_is_rejected(self):
        source = Query.from_("sites").select("site_id")
        with self.assertRaisesRegex(CursorPaginationError, "not a final output column"):
            cursor_paginate(source, [SortRule("missing_column", Order.asc, unique=True)])

    def test_terminal_rule_must_be_declared_unique(self):
        rules = [
            SortRule("last_sign_time", Order.desc, NullsPosition.last),
            SortRule("site_id", Order.asc),
        ]
        with self.assertRaisesRegex(CursorPaginationError, "unique terminal key"):
            cursor_paginate(build_delivery_query(), rules)

    def test_duplicate_rule_columns_are_rejected(self):
        rules = [
            SortRule("site_id", Order.asc),
            SortRule("site_id", Order.desc, unique=True),
        ]
        with self.assertRaises(CursorPaginationError):
            cursor_paginate(Query.from_("sites").select("site_id"), rules)

    def test_source_limit_is_rejected(self):
        source = Query.from_("sites").select("site_id").limit(10)
        with self.assertRaisesRegex(CursorPaginationError, "LIMIT/OFFSET"):
            cursor_paginate(source, [SortRule("site_id", Order.asc, unique=True)])

    def test_source_offset_is_rejected(self):
        source = Query.from_("sites").select("site_id").offset(5)
        with self.assertRaisesRegex(CursorPaginationError, "LIMIT/OFFSET"):
            cursor_paginate(source, [SortRule("site_id", Order.asc, unique=True)])

    def test_invalid_page_size_is_rejected(self):
        source = Query.from_("sites").select("site_id")
        rules = [SortRule("site_id", Order.asc, unique=True)]
        for page_size in (0, -1, "3", 1.5):
            with self.subTest(page_size=page_size):
                with self.assertRaises(CursorPaginationError):
                    cursor_paginate(source, rules, page_size=page_size)

    def test_cursor_shape_errors(self):
        source = Query.from_("sites").select("site_id")
        rules = [SortRule("site_id", Order.asc, unique=True)]

        with self.assertRaisesRegex(CursorPaginationError, "missing"):
            cursor_paginate(source, rules, {})
        with self.assertRaisesRegex(CursorPaginationError, "unknown sort column"):
            cursor_paginate(source, rules, {"site_id": 1, "extra": 2})
        with self.assertRaisesRegex(CursorPaginationError, r"value\(s\)"):
            cursor_paginate(source, rules, (1, 2))
        with self.assertRaises(CursorPaginationError):
            cursor_paginate(source, rules, 123)

    def test_rules_must_be_non_empty_sequence(self):
        source = Query.from_("sites").select("site_id")
        with self.assertRaises(CursorPaginationError):
            cursor_paginate(source, [])
        with self.assertRaises(CursorPaginationError):
            cursor_paginate(source, SortRule("site_id", unique=True))

    def test_source_builder_remains_reusable_and_unchanged(self):
        source = build_delivery_query()
        before_sql = source.get_sql()

        page = cursor_paginate(
            source,
            DELIVERY_RULES,
            {"last_sign_time": T_HIGH, "site_id": 2},
            page_size=3,
        )

        self.assertEqual(before_sql, source.get_sql())
        self.assertNotIn("_pypika_cursor_source", source.get_sql())
        self.assertIsNone(source._limit)
        self.assertIsNone(source._offset)
        self.assertIsNot(page.query, source)
        # The original builder still renders and can be executed on its own.
        connection = build_database()
        try:
            rows = connection.execute(source.get_sql()).fetchall()
            self.assertEqual(8, len(rows))
        finally:
            connection.close()
        # The page builder is itself a normal reusable PyPika builder.
        self.assertIn("ORDER BY", page.query.get_sql())

    def test_fluent_builder_method_delegates(self):
        source = Query.from_("sites").select("site_id")
        page = source.cursor_paginate(
            [SortRule("site_id", Order.asc, unique=True)],
            page_size=5,
        )
        self.assertIsInstance(page, CursorPage)
        self.assertTrue(page.sql.endswith('ORDER BY "site_id" ASC LIMIT 5'))
        # The fluent call did not mutate the source.
        self.assertEqual('SELECT "site_id" FROM "sites"', source.get_sql())


class SqliteCursorWalkTests(unittest.TestCase):
    PAGE_SIZE = 3

    def setUp(self):
        self.connection = build_database()
        self.expected = expected_delivery_order(self.connection)
        self.paginator = CursorPaginator(build_delivery_query(), DELIVERY_RULES, page_size=self.PAGE_SIZE)

    def tearDown(self):
        self.connection.close()

    def _execute(self, page):
        return [tuple(row) for row in self.connection.execute(page.sql, page.parameters).fetchall()]

    def _walk_forward(self):
        pages = []
        cursor = None
        while True:
            page = self.paginator.first_page() if cursor is None else self.paginator.next_page(cursor)
            rows = self._execute(page)
            pages.append(rows)
            if len(rows) < self.PAGE_SIZE:
                break
            last_row = rows[-1]
            cursor = {"last_sign_time": last_row[1], "site_id": last_row[0]}
        return pages

    def test_fixture_has_equal_and_null_timestamps(self):
        times = [row[1] for row in self.expected]
        self.assertEqual(3, times.count(T_HIGH))
        self.assertEqual(3, times.count(None))
        self.assertEqual(
            [(1, T_HIGH), (2, T_HIGH), (3, T_HIGH), (8, T_MID), (4, T_LOW), (5, None), (6, None), (7, None)],
            self.expected,
        )

    def test_forward_walk_matches_slices_of_one_full_sort(self):
        pages = self._walk_forward()
        expected_slices = [
            self.expected[index : index + self.PAGE_SIZE] for index in range(0, len(self.expected), self.PAGE_SIZE)
        ]
        self.assertEqual(expected_slices, pages)
        self.assertEqual(self.expected, [row for page in pages for row in page])

    def test_null_time_cursor_binds_none_values_in_order(self):
        # Page 1 ends on site 5 whose latest sign time is NULL; the next page
        # cursor is (NULL, 5) and must skip the NULL key group correctly.
        page = cursor_paginate(
            build_delivery_query(),
            DELIVERY_RULES,
            {"last_sign_time": None, "site_id": 5},
            page_size=self.PAGE_SIZE,
        )
        rows = self._execute(page)
        self.assertEqual([(6, None), (7, None)], rows)
        self.assertEqual([None, None, 5], page.parameters)

    def test_walk_to_end_then_back_returns_previous_slices_in_order(self):
        forward_pages = self._walk_forward()
        self.assertEqual(3, len(forward_pages))

        back_sequence = []
        for index in range(len(forward_pages) - 1, 0, -1):
            current_first = forward_pages[index][0]
            cursor = {"last_sign_time": current_first[1], "site_id": current_first[0]}
            page = self.paginator.previous_page(cursor)
            # The previous-page SQL returns canonical display order directly.
            self.assertTrue(page.sql.rstrip().endswith('ORDER BY "last_sign_time" DESC NULLS LAST,"site_id" ASC'))
            rows = self._execute(page)
            back_sequence.append(rows)
            self.assertEqual(forward_pages[index - 1], rows)

        # One more previous page before the very first row is empty.
        first_of_first = forward_pages[0][0]
        empty_page = self.paginator.previous_page({"last_sign_time": first_of_first[1], "site_id": first_of_first[0]})
        self.assertEqual([], self._execute(empty_page))

        # Walking forward again from the first page reproduces the same slices.
        again = self._walk_forward()
        self.assertEqual(forward_pages, again)
        self.assertEqual(
            [forward_pages[1], forward_pages[0]],
            back_sequence,
        )

    def test_alternating_next_previous_is_stable(self):
        first = self.paginator.first_page()
        first_rows = self._execute(first)
        self.assertEqual(self.expected[0:3], first_rows)

        cursor = {"last_sign_time": first_rows[-1][1], "site_id": first_rows[-1][0]}
        second = self.paginator.next_page(cursor)
        second_rows = self._execute(second)
        self.assertEqual(self.expected[3:6], second_rows)

        back = self.paginator.previous_page({"last_sign_time": second_rows[0][1], "site_id": second_rows[0][0]})
        back_rows = self._execute(back)
        self.assertEqual(first_rows, back_rows)


class SqliteDistinctAndHavingTests(unittest.TestCase):
    def test_distinct_source_walk_matches_full_sort(self):
        connection = sqlite3.connect(":memory:")
        connection.row_factory = sqlite3.Row
        connection.executescript("""
            CREATE TABLE sign_records (id INTEGER PRIMARY KEY, site_id INTEGER, sign_time TEXT);
            INSERT INTO sign_records (id, site_id, sign_time) VALUES
                (1, 10, '2026-12-02 08:00:00'),
                (2, 11, '2026-12-02 08:00:00'),
                (3, 10, '2026-12-02 08:00:00'),
                (4, 12, '2026-12-01 08:00:00'),
                (5, 13, NULL),
                (6, 14, NULL);
            """)
        try:
            records = Table("sign_records")
            source = (
                SQLLiteQuery.from_(records)
                .select(
                    records.id.as_("id"),
                    records.site_id.as_("site_id"),
                    records.sign_time.as_("sign_time"),
                )
                .distinct()
            )
            rules = [
                SortRule("sign_time", Order.desc, NullsPosition.last),
                SortRule("id", Order.asc, unique=True),
            ]
            expected = [
                (row["id"], row["site_id"], row["sign_time"])
                for row in connection.execute(
                    "SELECT DISTINCT id, site_id, sign_time FROM sign_records "
                    "ORDER BY sign_time DESC NULLS LAST, id ASC"
                ).fetchall()
            ]

            paginator = CursorPaginator(source, rules, page_size=2)
            pages = []
            cursor = None
            while True:
                page = paginator.first_page() if cursor is None else paginator.next_page(cursor)
                rows = [tuple(row) for row in connection.execute(page.sql, page.parameters).fetchall()]
                pages.append(rows)
                if len(rows) < 2:
                    break
                cursor = {"sign_time": rows[-1][2], "id": rows[-1][0]}

            self.assertEqual(expected, [row for page in pages for row in page])
            self.assertIn("SELECT DISTINCT", paginator.first_page().sql)
        finally:
            connection.close()

    def test_where_groupby_having_semantics_are_preserved(self):
        connection = build_database()
        try:
            sites = Table("sites")
            deliveries = Table("deliveries")
            source = (
                SQLLiteQuery.from_(sites)
                .left_join(deliveries)
                .on(sites.site_id == deliveries.site_id)
                .select(
                    sites.site_id.as_("site_id"),
                    fn.Max(deliveries.sign_time).as_("last_sign_time"),
                    fn.Count(deliveries.id).as_("event_count"),
                )
                .where(sites.site_id <= 6)
                .groupby(sites.site_id)
                .having(fn.Count(deliveries.id) >= 1)
            )
            page = cursor_paginate(source, DELIVERY_RULES, page_size=10)
            sql = page.sql
            self.assertIn('WHERE "sites"."site_id"<=6', sql)
            self.assertIn('HAVING COUNT("deliveries"."id")>=1', sql)

            rows = [tuple(row) for row in connection.execute(sql, page.parameters).fetchall()]
            self.assertEqual(
                [(1, T_HIGH), (2, T_HIGH), (3, T_HIGH), (4, T_LOW), (5, None), (6, None)],
                [(row[0], row[1]) for row in rows],
            )
        finally:
            connection.close()


class CursorPaginatorFacadeTests(unittest.TestCase):
    def test_cursor_from_row_mapping_and_sequence(self):
        rules = DELIVERY_RULES
        mapping_row = {"site_id": 7, "last_sign_time": None, "extra": "ignored"}
        self.assertEqual(
            {"last_sign_time": None, "site_id": 7},
            CursorPaginator.cursor_from_row(mapping_row, rules),
        )
        sequence_row = (T_HIGH, 2)
        self.assertEqual(
            {"last_sign_time": T_HIGH, "site_id": 2},
            CursorPaginator.cursor_from_row(sequence_row, rules),
        )

    def test_paginator_reuses_source_parameters_and_placeholder(self):
        events = Table("events")
        source = (
            SQLLiteQuery.from_(events)
            .select(events.site_id.as_("site_id"), fn.Max(events.sign_time).as_("last_sign_time"))
            .where(events.tenant_id == Parameter("?"))
            .groupby(events.site_id)
        )
        paginator = CursorPaginator(
            source,
            DELIVERY_RULES,
            page_size=4,
            source_parameters=["tenant-9"],
        )
        page = paginator.next_page({"last_sign_time": T_HIGH, "site_id": 1})
        self.assertEqual("tenant-9", page.parameters[0])
        self.assertEqual(page.sql.count("?"), len(page.parameters))
        self.assertIsInstance(paginator.first_page(), CursorPage)


if __name__ == "__main__":
    unittest.main()
