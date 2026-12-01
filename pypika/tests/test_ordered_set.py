import math
import sqlite3
import unittest

from pypika import Query, SQLLiteQuery, Table
from pypika import functions as fn
from pypika.analytics import Rank
from pypika.dialects import OracleQuery, PostgreSQLQuery, SnowflakeQuery
from pypika.enums import Dialects
from pypika.ordered_set import Median, PercentileCont, sqlite_ordered_set_query
from pypika.utils import FunctionException, QueryException


class OrderedSetSQLTests(unittest.TestCase):
    t = Table("qc")

    def test_percentile_cont_default_dialect(self):
        q = Query.from_(self.t).select(self.t.site, PercentileCont(0.9, self.t.temp_delta)).groupby(self.t.site)
        self.assertEqual(
            'SELECT "site",PERCENTILE_CONT(0.9) WITHIN GROUP (ORDER BY "temp_delta") FROM "qc" GROUP BY "site"',
            str(q),
        )

    def test_median_is_percentile_cont_half(self):
        q = Query.from_(self.t).select(Median(self.t.temp_delta))
        self.assertEqual('SELECT PERCENTILE_CONT(0.5) WITHIN GROUP (ORDER BY "temp_delta") FROM "qc"', str(q))

    def test_postgresql_dialect(self):
        q = PostgreSQLQuery.from_(self.t).select(self.t.site, Median(self.t.temp_delta).as_("med")).groupby(self.t.site)
        self.assertEqual(
            'SELECT "site",PERCENTILE_CONT(0.5) WITHIN GROUP (ORDER BY "temp_delta") "med" FROM "qc" GROUP BY "site"',
            str(q),
        )

    def test_oracle_dialect(self):
        q = OracleQuery.from_(self.t).select(PercentileCont(0.9, self.t.temp_delta))
        self.assertEqual("SELECT PERCENTILE_CONT(0.9) WITHIN GROUP (ORDER BY temp_delta) FROM qc", str(q))

    def test_snowflake_dialect(self):
        q = SnowflakeQuery.from_(self.t).select(PercentileCont(1, self.t.temp_delta))
        self.assertEqual("SELECT PERCENTILE_CONT(1.0) WITHIN GROUP (ORDER BY temp_delta) FROM qc", str(q))

    def test_filter(self):
        q = Query.from_(self.t).select(PercentileCont(0.5, self.t.temp_delta).filter(self.t.valid == 1))
        self.assertEqual(
            'SELECT PERCENTILE_CONT(0.5) WITHIN GROUP (ORDER BY "temp_delta") FILTER(WHERE "valid"=1) FROM "qc"',
            str(q),
        )

    def test_fraction_domain(self):
        for fraction in (-0.1, 1.5, "0.5", None, True, float("nan"), float("inf")):
            with self.subTest(fraction=fraction):
                with self.assertRaises(FunctionException):
                    PercentileCont(fraction, self.t.temp_delta)

    def test_fraction_domain_boundaries_allowed(self):
        self.assertEqual(0.0, PercentileCont(0, self.t.temp_delta).fraction)
        self.assertEqual(1.0, PercentileCont(1, self.t.temp_delta).fraction)

    def test_window_function_argument_raises(self):
        with self.assertRaises(FunctionException):
            PercentileCont(0.5, Rank().over(self.t.site).orderby(self.t.temp_delta))

    def test_nested_window_function_argument_raises(self):
        with self.assertRaises(FunctionException):
            PercentileCont(0.5, fn.Sqrt(Rank().over(self.t.site).orderby(self.t.temp_delta)))

    def test_aggregate_function_argument_raises(self):
        with self.assertRaises(FunctionException):
            PercentileCont(0.5, fn.Sum(self.t.temp_delta))

    def test_unsupported_dialect_raises(self):
        for dialect in (Dialects.MYSQL, Dialects.MSSQL, Dialects.VERTICA, Dialects.REDSHIFT, Dialects.CLICKHOUSE):
            with self.subTest(dialect=dialect):
                with self.assertRaises(FunctionException):
                    PercentileCont(0.9, self.t.temp_delta).get_sql(dialect=dialect)

    def test_sqlite_dialect_raises_with_fallback_hint(self):
        with self.assertRaisesRegex(FunctionException, "sqlite_ordered_set_query"):
            PercentileCont(0.9, self.t.temp_delta).get_sql(dialect=Dialects.SQLLITE)


class SQLiteFallbackShapeTests(unittest.TestCase):
    t = Table("qc")

    def base_query(self):
        return SQLLiteQuery.from_(self.t).select(self.t.site, Median(self.t.temp_delta)).groupby(self.t.site)

    def test_join_raises(self):
        other = Table("other")
        q = self.base_query().join(other).on(other.site == self.t.site)
        with self.assertRaises(QueryException):
            sqlite_ordered_set_query(q)

    def test_distinct_raises(self):
        with self.assertRaises(QueryException):
            sqlite_ordered_set_query(self.base_query().distinct())

    def test_having_raises(self):
        with self.assertRaises(QueryException):
            sqlite_ordered_set_query(self.base_query().having(self.t.site == "A"))

    def test_orderby_raises(self):
        with self.assertRaises(QueryException):
            sqlite_ordered_set_query(self.base_query().orderby(self.t.site))

    def test_limit_raises(self):
        with self.assertRaises(QueryException):
            sqlite_ordered_set_query(self.base_query().limit(10))

    def test_select_non_group_field_raises(self):
        q = SQLLiteQuery.from_(self.t).select(self.t.site, self.t.batch, Median(self.t.temp_delta)).groupby(self.t.site)
        with self.assertRaises(QueryException):
            sqlite_ordered_set_query(q)

    def test_non_field_sort_term_raises(self):
        q = SQLLiteQuery.from_(self.t).select(PercentileCont(0.5, self.t.temp_delta + 1))
        with self.assertRaises(QueryException):
            sqlite_ordered_set_query(q)

    def test_no_ordered_set_function_raises(self):
        q = SQLLiteQuery.from_(self.t).select(self.t.site).groupby(self.t.site)
        with self.assertRaises(QueryException):
            sqlite_ordered_set_query(q)

    def test_subquery_from_raises(self):
        subquery = Query.from_(self.t).select(self.t.site, self.t.temp_delta)
        q = SQLLiteQuery.from_(subquery).select(Median(subquery.temp_delta))
        with self.assertRaises(QueryException):
            sqlite_ordered_set_query(q)

    def test_window_function_in_where_raises(self):
        q = self.base_query().where(self.t.valid == Rank().over(self.t.site))
        with self.assertRaises(FunctionException):
            sqlite_ordered_set_query(q)

    def test_generated_sql(self):
        q = (
            SQLLiteQuery.from_(self.t)
            .select(self.t.site, Median(self.t.temp_delta).as_("median"))
            .where(self.t.valid == 1)
            .groupby(self.t.site)
        )
        self.assertEqual(
            'SELECT "sq1"."site",'
            'MIN(CASE WHEN "sq1"."os_pos_0"="sq1"."os_lo_0"+1 THEN "sq1"."os_value_0" END)'
            '+(MIN(CASE WHEN "sq1"."os_pos_0"="sq1"."os_hi_0"+1 THEN "sq1"."os_value_0" END)'
            '-MIN(CASE WHEN "sq1"."os_pos_0"="sq1"."os_lo_0"+1 THEN "sq1"."os_value_0" END))'
            '*MIN("sq1"."os_frac_0") "median" '
            'FROM ('
            'SELECT "sq0"."site","sq0"."os_value_0",'
            '"sq0"."os_rn_0"-("sq0"."os_na_0"-"sq0"."os_nn_0") "os_pos_0",'
            'CAST(("sq0"."os_nn_0"-1)*0.5 AS INTEGER) "os_lo_0",'
            'CAST(("sq0"."os_nn_0"-1)*0.5 AS INTEGER)'
            '+CASE WHEN ("sq0"."os_nn_0"-1)*0.5>CAST(("sq0"."os_nn_0"-1)*0.5 AS INTEGER) THEN 1 ELSE 0 END "os_hi_0",'
            '("sq0"."os_nn_0"-1)*0.5-CAST(("sq0"."os_nn_0"-1)*0.5 AS INTEGER) "os_frac_0" '
            'FROM ('
            'SELECT "site","temp_delta" "os_value_0",'
            'ROW_NUMBER() OVER(PARTITION BY "site" ORDER BY "temp_delta") "os_rn_0",'
            'COUNT("temp_delta") OVER(PARTITION BY "site") "os_nn_0",'
            'COUNT(*) OVER(PARTITION BY "site") "os_na_0" '
            'FROM "qc" WHERE "valid"=1'
            ') "sq0"'
            ') "sq1" '
            'GROUP BY "sq1"."site"',
            str(sqlite_ordered_set_query(q)),
        )


def percentile_cont_reference(values, fraction):
    ordered = sorted(value for value in values if value is not None)
    if not ordered:
        return None
    position = fraction * (len(ordered) - 1)
    lower = math.floor(position)
    upper = math.ceil(position)
    if lower == upper:
        return float(ordered[lower])
    return ordered[lower] + (ordered[upper] - ordered[lower]) * (position - lower)


class SQLiteExecutionTests(unittest.TestCase):
    rows = [
        # site A: odd number of non-null values plus a NULL
        ("A", "b1", 1.0, 1),
        ("A", "b2", 2.0, 1),
        ("A", "b3", 3.0, 1),
        ("A", "b4", 4.0, 1),
        ("A", "b5", 10.0, 1),
        ("A", "b6", None, 1),
        # site B: even number of values with ties
        ("B", "b1", 2.0, 1),
        ("B", "b2", 2.0, 1),
        ("B", "b3", 4.0, 1),
        ("B", "b4", 8.0, 1),
        # site C: empty group (NULL values only)
        ("C", "b1", None, 1),
        ("C", "b2", None, 1),
        # site D: single value
        ("D", "b1", 7.0, 1),
        # rows filtered out by the WHERE clause; site E disappears entirely
        ("A", "b7", 100.0, 0),
        ("B", "b5", 100.0, 0),
        ("E", "b1", 5.0, 0),
    ]

    def setUp(self):
        self.conn = sqlite3.connect(":memory:")
        self.conn.execute("CREATE TABLE qc(site TEXT, batch TEXT, temp_delta REAL, valid INTEGER)")
        self.conn.executemany("INSERT INTO qc VALUES (?,?,?,?)", self.rows)
        self.t = Table("qc")

    def tearDown(self):
        self.conn.close()

    def assertValueEqual(self, expected, actual):
        if expected is None:
            self.assertIsNone(actual)
        else:
            self.assertAlmostEqual(expected, actual)

    def valid_values_by_site(self):
        groups = {}
        for site, _, temp_delta, valid in self.rows:
            if valid == 1:
                groups.setdefault(site, []).append(temp_delta)
        return groups

    def test_grouped_median_and_p90_match_python_reference(self):
        q = (
            SQLLiteQuery.from_(self.t)
            .select(
                self.t.site,
                Median(self.t.temp_delta).as_("median"),
                PercentileCont(0.9, self.t.temp_delta).as_("p90"),
            )
            .where(self.t.valid == 1)
            .groupby(self.t.site)
        )
        result = {site: (median, p90) for site, median, p90 in self.conn.execute(str(sqlite_ordered_set_query(q)))}

        expected = {
            site: (percentile_cont_reference(values, 0.5), percentile_cont_reference(values, 0.9))
            for site, values in self.valid_values_by_site().items()
        }
        self.assertEqual(sorted(expected), sorted(result))
        for site in expected:
            self.assertValueEqual(expected[site][0], result[site][0])
            self.assertValueEqual(expected[site][1], result[site][1])

    def test_ungrouped_median_and_p90_match_python_reference(self):
        q = (
            SQLLiteQuery.from_(self.t)
            .select(
                Median(self.t.temp_delta).as_("median"),
                PercentileCont(0.9, self.t.temp_delta).as_("p90"),
            )
            .where(self.t.valid == 1)
        )
        (median, p90), *rest = self.conn.execute(str(sqlite_ordered_set_query(q))).fetchall()

        values = [temp_delta for _, _, temp_delta, valid in self.rows if valid == 1]
        self.assertEqual([], rest)
        self.assertValueEqual(percentile_cont_reference(values, 0.5), median)
        self.assertValueEqual(percentile_cont_reference(values, 0.9), p90)

    def test_empty_table_yields_no_groups(self):
        self.conn.execute("DELETE FROM qc")
        q = SQLLiteQuery.from_(self.t).select(self.t.site, Median(self.t.temp_delta)).groupby(self.t.site)
        self.assertEqual([], self.conn.execute(str(sqlite_ordered_set_query(q))).fetchall())
