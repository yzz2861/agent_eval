import sqlite3
import unittest

from pypika import (
    CompiledQuery,
    Field,
    LogicalParameter,
    Parameter,
    QmarkParameter,
    Query,
    Table,
    compile_query,
)
from pypika.compiler import ParameterRecord
from pypika.dialects import MySQLQuery, OracleQuery, PostgreSQLQuery, SQLLiteQuery

RATE = 0.13
AMOUNTS = (100.0, 250.5, 79.99)


def build_tax_query(rate_parameter):
    """Tax rate referenced at three sites: twice in the CTE, once in outer formula."""
    orders = Table("orders")
    taxed_cte = SQLLiteQuery.from_(orders).select(
        orders.id,
        orders.amount,
        (orders.amount * rate_parameter).as_("tax_amount"),
        (orders.amount + orders.amount * rate_parameter).as_("gross_cte"),
    )
    return (
        SQLLiteQuery.with_(taxed_cte, "taxed")
        .from_("taxed")
        .select(
            Field("id"),
            Field("amount"),
            Field("tax_amount"),
            (Field("gross_cte") + Field("gross_cte") * rate_parameter).as_("final_amount"),
        )
        .orderby(Field("id"))
    )


def direct_tax_rows(connection, rate=RATE):
    return connection.execute("""
        WITH taxed AS (
            SELECT "id", "amount",
                   "amount" * {rate} AS "tax_amount",
                   "amount" + "amount" * {rate} AS "gross_cte"
            FROM "orders"
        )
        SELECT "id", "amount", "tax_amount",
               "gross_cte" + "gross_cte" * {rate} AS "final_amount"
        FROM "taxed"
        ORDER BY "id"
        """.format(rate=rate)).fetchall()


def make_sqlite_connection():
    connection = sqlite3.connect(":memory:")
    connection.execute("CREATE TABLE orders (id INTEGER PRIMARY KEY, amount REAL NOT NULL)")
    connection.executemany("INSERT INTO orders (amount) VALUES (?)", [(amount,) for amount in AMOUNTS])
    return connection


class CompileEntryTests(unittest.TestCase):
    def test_compile_returns_compiled_query_with_sql_and_parameters(self):
        table = Table("abc")
        query = SQLLiteQuery.from_(table).select(table.id, table.name).where(table.id == 1)

        compiled = query.compile()

        self.assertIsInstance(compiled, CompiledQuery)
        self.assertIn("?", compiled.sql)
        self.assertEqual(compiled.parameters, [1])
        self.assertEqual(compiled.params, [1])
        sql, parameters = compiled
        self.assertEqual(sql, compiled.sql)
        self.assertEqual(parameters, [1])
        self.assertEqual(compiled["sql"], compiled.sql)
        self.assertEqual(compiled["parameters"], [1])

    def test_module_level_compile_query_and_pypika_compile_alias(self):
        table = Table("abc")
        query = Query.from_(table).select(table.id).where(table.id == 7)

        compiled = compile_query(query)
        self.assertEqual(compiled.parameters, [7])
        self.assertIn("?", compiled.sql)

        import pypika

        self.assertIs(pypika.compile, compile_query)
        self.assertEqual(pypika.compile(query).parameters, [7])

    def test_dialect_specific_parameter_records(self):
        table = Table("abc")

        mysql = MySQLQuery.from_(table).select(table.id).where(table.id == 1)
        mysql_compiled = mysql.compile()
        self.assertIn("%s", mysql_compiled.sql)
        self.assertEqual(mysql_compiled.parameters, [1])

        postgres = PostgreSQLQuery.from_(table).select(table.id).where(table.id == 1)
        postgres_compiled = postgres.compile()
        self.assertIn("%s", postgres_compiled.sql)
        self.assertEqual(postgres_compiled.parameters, [1])

        oracle = OracleQuery.from_(table).select(table.id).where(table.id == 1)
        oracle_compiled = oracle.compile()
        self.assertIn(":1", oracle_compiled.sql)
        self.assertEqual(oracle_compiled.parameters, [1])

        sqlite = SQLLiteQuery.from_(table).select(table.id).where(table.id == 1)
        sqlite_compiled = sqlite.compile()
        self.assertEqual(sqlite_compiled.style, "qmark")
        self.assertIn("?", sqlite_compiled.sql)

    def test_explicit_style_override(self):
        table = Table("abc")
        query = SQLLiteQuery.from_(table).select(table.id).where(table.id == 1)

        named = query.compile(style="named")
        self.assertIn(":param1", named.sql)
        self.assertEqual(named.parameters, {"param1": 1})

        pyformat = query.compile(style="pyformat")
        self.assertIn("%(param1)s", pyformat.sql)
        self.assertEqual(pyformat.parameters, {"param1": 1})

    def test_legacy_parameter_accumulator_still_supported(self):
        table = Table("abc")
        query = SQLLiteQuery.from_(table).select(table.id).where(table.id == 1)
        parameter = QmarkParameter()

        compiled = query.compile(parameter=parameter)

        self.assertEqual(compiled.sql, query.get_sql(parameter=QmarkParameter()))
        self.assertEqual(compiled.parameters, [1])
        self.assertEqual(parameter.get_parameters(), [1])


class LogicalParameterRelationshipTests(unittest.TestCase):
    def test_same_logical_parameter_bound_at_three_positions_sqlite_matches_direct(self):
        connection = make_sqlite_connection()
        rate = LogicalParameter("tax_rate")
        query = build_tax_query(rate)

        compiled = query.compile({"tax_rate": RATE})

        # Three occurrences all reference one logical parameter; positional
        # records repeat the value in SQL order so binding cannot drift.
        self.assertEqual(compiled.style, "qmark")
        self.assertEqual(compiled.sql.count("?"), 3)
        self.assertEqual(compiled.parameters, [RATE, RATE, RATE])
        self.assertEqual(
            [(record.index, record.logical_key, record.value) for record in compiled.records],
            [(0, "tax_rate", RATE), (1, "tax_rate", RATE), (2, "tax_rate", RATE)],
        )
        binding = compiled.logical["tax_rate"]
        self.assertEqual(binding.value, RATE)
        self.assertEqual(binding.occurrences, (0, 1, 2))
        self.assertEqual(len(compiled.logical_parameters), 1)
        self.assertTrue(all(isinstance(record, ParameterRecord) for record in compiled.records))

        compiled_rows = connection.execute(compiled.sql, compiled.parameters).fetchall()
        expected_rows = direct_tax_rows(connection)
        self.assertEqual(compiled_rows, expected_rows)

    def test_inline_value_and_named_style_reuse_one_binding(self):
        connection = make_sqlite_connection()
        rate = LogicalParameter("tax_rate", RATE)
        query = build_tax_query(rate)

        positional = query.compile()
        self.assertEqual(positional.parameters, [RATE, RATE, RATE])
        self.assertEqual(
            connection.execute(positional.sql, positional.parameters).fetchall(),
            direct_tax_rows(connection),
        )

        named = query.compile(style="named")
        self.assertEqual(named.sql.count(":tax_rate"), 3)
        self.assertEqual(named.parameters, {"tax_rate": RATE})
        self.assertEqual(
            connection.execute(named.sql, named.parameters).fetchall(),
            direct_tax_rows(connection),
        )

    def test_bindings_mapping_accepts_colon_prefixed_key(self):
        rate = LogicalParameter("tax_rate")
        query = build_tax_query(rate)
        compiled = query.compile({":tax_rate": RATE})
        self.assertEqual(compiled.parameters, [RATE, RATE, RATE])

    def test_same_name_different_values_positional_records_stay_distinct(self):
        connection = make_sqlite_connection()
        table = Table("orders")
        first_rate = LogicalParameter("rate", 0.13)
        second_rate = LogicalParameter("rate", 0.20)
        query = (
            SQLLiteQuery.from_(table)
            .select(table.id, table.amount * first_rate, table.amount * second_rate)
            .orderby(table.id)
        )

        compiled = query.compile()
        self.assertEqual(compiled.parameters, [0.13, 0.20])
        self.assertEqual([record.logical_key for record in compiled.records], ["rate", "rate#2"])
        rows = connection.execute(compiled.sql, compiled.parameters).fetchall()
        expected = connection.execute("SELECT id, amount * 0.13, amount * 0.20 FROM orders ORDER BY id").fetchall()
        self.assertEqual(rows, expected)

    def test_same_name_different_values_named_style_disambiguates_placeholders(self):
        connection = make_sqlite_connection()
        table = Table("orders")
        first_rate = LogicalParameter("rate", 0.13)
        second_rate = LogicalParameter("rate", 0.20)
        query = (
            SQLLiteQuery.from_(table)
            .select(table.id, table.amount * first_rate, table.amount * second_rate)
            .orderby(table.id)
        )

        compiled = query.compile(style="named")
        self.assertIn(":rate", compiled.sql)
        self.assertIn(":rate_2", compiled.sql)
        self.assertEqual(compiled.parameters, {"rate": 0.13, "rate_2": 0.20})
        rows = connection.execute(compiled.sql, compiled.parameters).fetchall()
        expected = connection.execute("SELECT id, amount * 0.13, amount * 0.20 FROM orders ORDER BY id").fetchall()
        self.assertEqual(rows, expected)

    def test_existing_raw_parameter_terms_are_integrated(self):
        connection = make_sqlite_connection()
        table = Table("orders")
        raw_rate = Parameter(":tax_rate")
        query = (
            SQLLiteQuery.from_(table)
            .select(table.id, table.amount * raw_rate)
            .where(table.amount >= 50)
            .orderby(table.id)
        )

        compiled = query.compile({"tax_rate": RATE})
        self.assertEqual(compiled.sql.count("?"), 2)
        self.assertEqual(compiled.parameters, [RATE, 50])
        rows = connection.execute(compiled.sql, compiled.parameters).fetchall()
        expected = connection.execute("SELECT id, amount * 0.13 FROM orders WHERE amount >= 50 ORDER BY id").fetchall()
        self.assertEqual(rows, expected)

    def test_positional_sequence_bindings_align_to_embedded_markers(self):
        connection = make_sqlite_connection()
        table = Table("orders")
        query = (
            SQLLiteQuery.from_(table)
            .select(table.id)
            .where((table.amount == Parameter("?")) | (table.id == Parameter("?")))
        )

        compiled = query.compile([250.5, 1])
        self.assertEqual(compiled.sql, 'SELECT "id" FROM "orders" WHERE "amount"=? OR "id"=?')
        self.assertEqual(compiled.parameters, [250.5, 1])
        rows = connection.execute(compiled.sql, compiled.parameters).fetchall()
        self.assertEqual(rows, [(1,), (2,)])

    def test_missing_binding_raises_clear_error(self):
        table = Table("orders")
        query = SQLLiteQuery.from_(table).select(table.id, table.amount * LogicalParameter("rate"))
        with self.assertRaises(Exception):
            query.compile()


class CompatibilityAliasTests(unittest.TestCase):
    def test_positional_parameter_accumulator_routes_to_legacy_flow(self):
        table = Table("abc")
        query = SQLLiteQuery.from_(table).select(table.id).where(table.id == 3)
        parameter = QmarkParameter()

        compiled = query.compile(parameter)

        self.assertEqual(compiled.parameters, [3])
        self.assertEqual(parameter.get_parameters(), [3])

    def test_sql_with_params_alias_unpacks_as_sql_and_parameters(self):
        table = Table("abc")
        query = SQLLiteQuery.from_(table).select(table.id).where(table.id == 5)

        sql, parameters = query.sql_with_params()

        self.assertIn("?", sql)
        self.assertEqual(parameters, [5])

    def test_pypika_compile_sql_alias(self):
        import pypika

        self.assertIs(pypika.compile_sql, compile_query)
        table = Table("abc")
        query = Query.from_(table).select(table.id).where(table.id == 9)
        self.assertEqual(pypika.compile_sql(query).parameters, [9])


if __name__ == "__main__":
    unittest.main()
