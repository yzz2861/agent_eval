import sqlite3
import unittest

from pypika import (
    DEFAULT,
    InsertBatchPlan,
    MySQLQuery,
    PostgreSQLQuery,
    Query,
    RowShape,
    SQLLiteQuery,
    Table,
    plan_insert_batch,
)


class InsertBatchPlanTests(unittest.TestCase):
    table = Table("abc")

    def test_postgres_uses_default_keyword_for_different_shapes(self):
        rows = [
            {"id": 1, "site": "north", "temperature": 21.5},
            {"id": 2, "temperature": None},
            {"id": 3},
        ]

        plan = PostgreSQLQuery.into(self.table).insert_batch(rows)

        self.assertEqual(
            'INSERT INTO "abc" ("id","site","temperature") '
            "VALUES (1,'north',21.5),(2,DEFAULT,null),(3,DEFAULT,DEFAULT)",
            plan.statements[0],
        )
        self.assertEqual(1, len(plan))

    def test_sqlite_splits_by_shape_with_stable_column_order(self):
        rows = [
            {"b": 1, "a": 2},
            {"a": 3, "b": 4},
            {"c": 5, "a": 6},
        ]

        plan = SQLLiteQuery.into(self.table).insert_batch(rows)

        self.assertEqual(
            [
                'INSERT INTO "abc" ("b","a") VALUES (1,2),(4,3)',
                'INSERT INTO "abc" ("a","c") VALUES (6,5)',
            ],
            plan.statements,
        )

    def test_empty_shape_uses_default_values(self):
        plan = SQLLiteQuery.into(self.table).insert_batch([{}, {}])

        self.assertEqual(
            ['INSERT INTO "abc" DEFAULT VALUES', 'INSERT INTO "abc" DEFAULT VALUES'],
            plan.statements,
        )

    def test_mysql_empty_shape_syntax(self):
        plan = MySQLQuery.into(self.table).insert_batch([{}])

        self.assertEqual(["INSERT INTO `abc` () VALUES ()"], plan.statements)

    def test_max_parameters_splits_rows(self):
        rows = [{"a": index, "b": index, "c": index} for index in range(5)]

        plan = SQLLiteQuery.into(self.table).insert_batch(rows, max_parameters=7)

        self.assertEqual(3, len(plan))
        self.assertIn("VALUES (0,0,0),(1,1,1)", plan.statements[0])
        self.assertIn("VALUES (2,2,2),(3,3,3)", plan.statements[1])
        self.assertIn("VALUES (4,4,4)", plan.statements[2])

    def test_sequence_rows_use_explicit_columns(self):
        plan = SQLLiteQuery.into(self.table).insert_batch(
            [(1, None), (2,)],
            columns=["id", "value"],
        )

        self.assertEqual(
            [
                'INSERT INTO "abc" ("id","value") VALUES (1,null)',
                'INSERT INTO "abc" ("id") VALUES (2)',
            ],
            plan.statements,
        )

    def test_public_helpers_and_constants(self):
        plan = plan_insert_batch([RowShape({"id": 1})], self.table, dialect="sqllite")
        query_plan = Query.into(self.table).insert_rows([{"id": 2}])
        table_plan = self.table.batch_insert([{"id": 3}])

        self.assertIsInstance(plan, InsertBatchPlan)
        self.assertEqual('INSERT INTO "abc" ("id") VALUES (1)', plan.statements[0])
        self.assertEqual('INSERT INTO "abc" ("id") VALUES (2)', query_plan.statements[0])
        self.assertEqual('INSERT INTO "abc" ("id") VALUES (3)', table_plan.statements[0])
        self.assertEqual("DEFAULT", DEFAULT.get_sql())


class InsertBatchSQLiteIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.connection = sqlite3.connect(":memory:")
        self.connection.execute("""
            CREATE TABLE readings (
                id INTEGER PRIMARY KEY,
                site TEXT DEFAULT 'unknown',
                temperature REAL DEFAULT 0,
                humidity REAL DEFAULT 55,
                status TEXT DEFAULT 'new',
                calibration TEXT DEFAULT 'factory'
            )
            """)

    def tearDown(self):
        self.connection.close()

    def test_four_interleaved_rows_round_trip_every_column(self):
        rows = [
            {"id": 1, "site": "north", "temperature": 21.5},
            {"id": 2, "temperature": None, "humidity": None},
            {"id": 3, "site": "south", "status": None, "calibration": "lab"},
            {"id": 4},
        ]

        plan = SQLLiteQuery.into(Table("readings")).insert_batch(rows, primary_key="id")
        plan.execute(self.connection)

        result = list(
            self.connection.execute(
                "SELECT id, site, temperature, humidity, status, calibration " "FROM readings ORDER BY id"
            )
        )
        self.assertEqual(
            [
                (1, "north", 21.5, 55.0, "new", "factory"),
                (2, "unknown", None, None, "new", "factory"),
                (3, "south", 0.0, 55.0, None, "lab"),
                (4, "unknown", 0.0, 55.0, "new", "factory"),
            ],
            result,
        )

    def test_later_row_does_not_overtake_earlier_same_primary_key(self):
        self.connection.execute("CREATE TABLE ordered (id INTEGER, a TEXT DEFAULT 'A', b TEXT DEFAULT 'B')")
        rows = [
            {"id": 1, "a": "first"},
            {"id": 1, "b": "second"},
            {"id": 1, "a": "third"},
        ]

        plan = SQLLiteQuery.into(Table("ordered")).insert_batch(rows, primary_key="id")
        plan.execute(self.connection)

        self.assertEqual(3, len(plan))
        self.assertEqual(
            [(1, "first", "B"), (1, "A", "second"), (1, "third", "B")],
            list(self.connection.execute("SELECT id, a, b FROM ordered ORDER BY rowid")),
        )

    def test_default_values_statement_round_trip(self):
        self.connection.execute(
            "CREATE TABLE defaults (id INTEGER PRIMARY KEY, a TEXT DEFAULT 'a', b INTEGER DEFAULT 7)"
        )

        plan = SQLLiteQuery.into(Table("defaults")).insert_batch([{}, {}])
        plan.execute(self.connection)

        self.assertEqual(
            [(1, "a", 7), (2, "a", 7)],
            list(self.connection.execute("SELECT id, a, b FROM defaults ORDER BY id")),
        )

    def test_same_primary_key_order_with_insert_or_replace(self):
        self.connection.execute(
            "CREATE TABLE ordered_pk (id INTEGER PRIMARY KEY, a TEXT DEFAULT 'A', b TEXT DEFAULT 'B')"
        )
        rows = [
            {"id": 1, "a": "first"},
            {"id": 1, "b": "second"},
            {"id": 1, "a": "third"},
        ]

        plan = SQLLiteQuery.into(Table("ordered_pk")).insert_or_replace().insert_batch(rows, primary_key="id")
        plan.execute(self.connection)

        self.assertEqual(3, len(plan))
        self.assertEqual(
            [(1, "third", "B")],
            list(self.connection.execute("SELECT id, a, b FROM ordered_pk")),
        )


if __name__ == "__main__":
    unittest.main()
