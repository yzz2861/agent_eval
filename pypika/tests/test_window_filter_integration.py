import os
import sqlite3
import tempfile
import unittest

from pypika import Order, Table
from pypika import analytics as an
from pypika.dialects import SQLLiteQuery


class SQLLiteWindowFilterIntegrationTests(unittest.TestCase):
    """
    Executes the generated fallback SQL against SQLite to prove that the outer-query rewrite keeps the post-window
    semantics which a plain WHERE clause cannot express.
    """

    def setUp(self) -> None:
        fd, self.db_path = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        self.connection = sqlite3.connect(self.db_path)
        self.cursor = self.connection.cursor()

        # ``rn`` is intentionally both a base-table column and the ranking temporary column (same-name projection).
        self.cursor.execute(
            "CREATE TABLE voice_samples (id INTEGER PRIMARY KEY, locale TEXT, tag TEXT, duration INTEGER, rn TEXT)"
        )
        self.rows = [
            (1, "en-US", "billing", 30, "base-1"),
            (2, "en-US", "billing", 50, "base-2"),
            (3, "en-US", "billing", 40, "base-3"),
            (4, "en-US", "billing", 60, "base-4"),
            (5, "en-US", "refund", 20, "base-5"),
            (6, "zh-CN", "billing", 70, "base-6"),
            (7, "zh-CN", "billing", 80, "base-7"),
            (8, "zh-CN", "billing", 55, "base-8"),
        ]
        self.cursor.executemany(
            "INSERT INTO voice_samples (id, locale, tag, duration, rn) VALUES (?, ?, ?, ?, ?)", self.rows
        )
        self.connection.commit()
        self.table = Table("voice_samples")

    def tearDown(self) -> None:
        self.connection.close()
        os.remove(self.db_path)

    def _top_three_per_locale(self, expose: bool):
        row_number = an.RowNumber().over(self.table.locale).orderby(self.table.duration, order=Order.desc)
        query = (
            SQLLiteQuery.from_(self.table)
            .select(self.table.id, self.table.locale, self.table.tag, self.table.duration)
            .where(self.table.tag == "billing")
            .window_filter(row_number, row_number <= 3, alias="rn", expose=expose)
            .orderby(self.table.locale, self.table.id)
        )
        return self.cursor.execute(str(query))

    def test_outer_query_returns_three_longest_samples_per_locale(self):
        result = self._top_three_per_locale(expose=False)

        self.assertEqual(["id", "locale", "tag", "duration"], [column[0] for column in result.description])
        self.assertEqual(
            [
                (2, "en-US", "billing", 50),
                (3, "en-US", "billing", 40),
                (4, "en-US", "billing", 60),
                (6, "zh-CN", "billing", 70),
                (7, "zh-CN", "billing", 80),
                (8, "zh-CN", "billing", 55),
            ],
            result.fetchall(),
        )

    def test_exposed_temporary_column_is_returned_alongside_same_named_base_column(self):
        result = self._top_three_per_locale(expose=True)

        self.assertEqual(["id", "locale", "tag", "duration", "rn"], [column[0] for column in result.description])
        self.assertEqual(
            [
                (2, "en-US", "billing", 50, 2),
                (3, "en-US", "billing", 40, 3),
                (4, "en-US", "billing", 60, 1),
                (6, "zh-CN", "billing", 70, 2),
                (7, "zh-CN", "billing", 80, 1),
                (8, "zh-CN", "billing", 55, 3),
            ],
            result.fetchall(),
        )

    def test_explicit_same_named_projection_keeps_base_column_and_ranking_filter(self):
        # The base table already exposes a text column named ``rn``. The ranking must materialize under a distinct
        # internal name so the outer WHERE still filters on the ranking rather than silently hitting the base column.
        row_number = an.RowNumber().over(self.table.locale).orderby(self.table.duration, order=Order.desc)
        query = (
            SQLLiteQuery.from_(self.table)
            .select(self.table.id, self.table.rn)
            .where(self.table.tag == "billing")
            .window_filter(row_number, row_number <= 2, alias="rn")
            .orderby(self.table.id)
        )

        result = self.cursor.execute(str(query))
        self.assertEqual(["id", "rn"], [column[0] for column in result.description])
        self.assertEqual(
            [(2, "base-2"), (4, "base-4"), (6, "base-6"), (7, "base-7")],
            result.fetchall(),
        )

    def test_plain_where_on_alias_resolves_to_base_column_and_changes_row_set(self):
        # The text base column ``rn`` never satisfies ``rn <= 3`` because SQLite resolves the WHERE clause to the
        # base-table column instead of the window alias, so the row set differs from the window-filtered result.
        naive_query = (
            "SELECT id, locale, tag, duration "
            "FROM voice_samples WHERE tag = 'billing' AND rn <= 3 "
            "ORDER BY locale, id"
        )

        window_result = self._top_three_per_locale(expose=False).fetchall()
        naive_result = self.cursor.execute(naive_query).fetchall()

        self.assertEqual(6, len(window_result))
        self.assertEqual([], naive_result)
        self.assertNotEqual(window_result, naive_result)

    def test_plain_where_filters_before_ranking_and_changes_row_set(self):
        # A regular WHERE restricts the input rows before the ranking, whereas the window filter ranks first and keeps
        # the three longest samples per locale afterwards.
        row_number = an.RowNumber().over(self.table.locale).orderby(self.table.duration, order=Order.desc)
        filtered_first = (
            SQLLiteQuery.from_(self.table)
            .select(self.table.id, self.table.locale, self.table.duration)
            .where((self.table.tag == "billing") & (self.table.duration >= 55))
            .orderby(self.table.locale, self.table.id)
        )
        ranked_first = (
            SQLLiteQuery.from_(self.table)
            .select(self.table.id, self.table.locale, self.table.duration)
            .where(self.table.tag == "billing")
            .window_filter(row_number, row_number <= 3, alias="rn")
            .orderby(self.table.locale, self.table.id)
        )

        filtered_rows = self.cursor.execute(str(filtered_first)).fetchall()
        ranked_rows = self.cursor.execute(str(ranked_first)).fetchall()

        self.assertEqual(
            [(4, "en-US", 60), (6, "zh-CN", 70), (7, "zh-CN", 80), (8, "zh-CN", 55)],
            filtered_rows,
        )
        self.assertEqual(6, len(ranked_rows))
        self.assertNotEqual(filtered_rows, ranked_rows)

    def test_unified_limit_truncates_final_ranked_list(self):
        row_number = an.RowNumber().over(self.table.locale).orderby(self.table.duration, order=Order.desc)
        query = (
            SQLLiteQuery.from_(self.table)
            .select(self.table.id)
            .where(self.table.tag == "billing")
            .window_filter(row_number, row_number <= 3, alias="rn")
            .orderby(self.table.locale, self.table.id)
            .limit(2)
        )

        self.assertEqual([(2,), (3,)], self.cursor.execute(str(query)).fetchall())


if __name__ == "__main__":
    unittest.main()
