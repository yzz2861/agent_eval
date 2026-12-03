import sqlite3
import unittest

from pypika import DialectNotSupported, MySQLQuery, PostgreSQLQuery, Query, QueryException, Table
from pypika.dialects import SQLLiteQuery


class SelectTests(unittest.TestCase):
    table_abc = Table("abc")

    def test_bool_true_as_one(self):
        q = SQLLiteQuery.from_("abc").select(True)

        self.assertEqual('SELECT 1 FROM "abc"', str(q))

    def test_bool_false_as_zero(self):
        q = SQLLiteQuery.from_("abc").select(False)

        self.assertEqual('SELECT 0 FROM "abc"', str(q))


class ReplaceTests(unittest.TestCase):
    def test_normal_replace(self):
        query = SQLLiteQuery.into("abc").replace("v1", "v2", "v3")
        expected_output = "REPLACE INTO \"abc\" VALUES ('v1','v2','v3')"
        self.assertEqual(expected_output, str(query))

    def test_replace_subquery(self):
        query = SQLLiteQuery.into("abc").replace(SQLLiteQuery.from_("def").select("f1", "f2"))
        expected_output = 'REPLACE INTO "abc" VALUES ((SELECT "f1","f2" FROM "def"))'
        self.assertEqual(expected_output, str(query))

    def test_insert_or_replace(self):
        query = SQLLiteQuery.into("abc").insert_or_replace("v1", "v2", "v3")
        expected_output = "INSERT OR REPLACE INTO \"abc\" VALUES ('v1','v2','v3')"
        self.assertEqual(expected_output, str(query))


class UpdateReturningTests(unittest.TestCase):
    target = Table("billing_accounts")
    source = Table("billing_changes")

    def setUp(self) -> None:
        self.connection = sqlite3.connect(":memory:")
        self.connection.executescript(
            "CREATE TABLE billing_accounts (account_id INTEGER PRIMARY KEY, billing_label TEXT);"
            "CREATE TABLE billing_changes (account_id INTEGER, billing_label TEXT);"
            "INSERT INTO billing_accounts VALUES (1, 'standard'), (2, 'standard');"
        )

    def tearDown(self) -> None:
        self.connection.close()

    def update_from_source(self, account_id: int):
        return (
            SQLLiteQuery.update(self.target)
            .from_(self.source)
            .set(self.target.billing_label, self.source.billing_label)
            .where((self.target.account_id == self.source.account_id) & (self.target.account_id == account_id))
            .returning(self.target.account_id)
        )

    def test_update_returning_sql(self):
        query = (
            SQLLiteQuery.update(self.target)
            .where(self.target.account_id == 0)
            .set(self.target.billing_label, "premium")
            .returning(self.target.account_id)
        )

        self.assertEqual(
            'UPDATE "billing_accounts" SET "billing_label"=\'premium\' '
            'WHERE "account_id"=0 RETURNING "billing_accounts"."account_id"',
            str(query),
        )

    def test_update_returning_no_match_returns_no_keys(self):
        query = self.update_from_source(99)
        rows = self.connection.execute(str(query)).fetchall()

        self.assertEqual([], rows)

    def test_update_returning_multiple_sources_returns_key_once(self):
        self.connection.executescript("INSERT INTO billing_changes VALUES (1, 'premium'), (1, 'enterprise');")
        rows = self.connection.execute(str(self.update_from_source(1))).fetchall()

        self.assertEqual([(1,)], rows)

    def test_returning_source_field_is_rejected_before_sql_generation(self):
        with self.assertRaisesRegex(QueryException, "target table"):
            (
                SQLLiteQuery.update(self.target)
                .from_(self.source)
                .set(self.target.billing_label, self.source.billing_label)
                .where(self.target.account_id == self.source.account_id)
                .returning(self.source.billing_label)
            )

    def test_update_join_is_rejected_before_sql_generation(self):
        with self.assertRaisesRegex(DialectNotSupported, "UPDATE ... JOIN"):
            SQLLiteQuery.update(self.target).join(self.source).on(self.source.account_id == self.target.account_id).set(
                self.target.billing_label, self.source.billing_label
            )

    def test_returning_is_rejected_for_unsupported_dialects(self):
        for query_cls in (Query, MySQLQuery):
            with self.subTest(query_cls=query_cls.__name__):
                with self.assertRaises(DialectNotSupported):
                    query_cls.update(self.target).set(self.target.billing_label, "premium").returning(
                        self.target.account_id
                    )

    def test_postgresql_still_supports_returning(self):
        query = (
            PostgreSQLQuery.update(self.target)
            .set(self.target.billing_label, "premium")
            .returning(self.target.account_id)
        )

        self.assertEqual(
            'UPDATE "billing_accounts" SET "billing_label"=\'premium\' ' 'RETURNING "billing_accounts"."account_id"',
            str(query),
        )
