import os
import shutil
import sqlite3
import tempfile
import unittest

from pypika import (
    Dialects,
    Field,
    MySQLQuery,
    PostgreSQLQuery,
    Query,
    QueryException,
    SQLLiteQuery,
    Table,
    VersionCapabilityError,
    VersionGuard,
    VersionPrecondition,
    VersioningError,
    versioned_delete,
    versioned_merge,
    versioned_update,
)
from pypika.versioning import (
    apply_version_precondition,
    supports_conflict_guard,
    supports_returning,
)

BT = chr(96)
PROCEDURES = Table("maintenance_procedures")


class VersionPreconditionSqlTests(unittest.TestCase):
    def test_update_renders_match_increment_and_returning(self):
        query = versioned_update(
            PROCEDURES,
            {"title": "Revised", "content": "New content"},
            expected_version=3,
            where=PROCEDURES.id == 7,
        )
        self.assertEqual(
            '''UPDATE "maintenance_procedures" SET "title"='Revised',"content"='New content',"version"="version"+1 WHERE "id"=7 AND "version"=3 RETURNING "title","content","version"''',
            str(query),
        )

    def test_precondition_pieces_render_old_match_and_increment(self):
        guard = VersionPrecondition("version", expected=3)
        self.assertEqual('"version"=3', guard.match_sql())
        self.assertEqual('"version"="version"+1', guard.increment_assignment_sql())
        target, value = guard.increment_assignment()
        self.assertIs(target, guard.field)
        self.assertEqual("version", target.name)

    def test_same_quoted_field_is_escaped_in_reference_and_assignment(self):
        weird = 'ver"sion'
        query = versioned_update("tbl", {"a": 1}, expected_version=2, version_column=weird)
        self.assertEqual(
            '''UPDATE "tbl" SET "a"=1,"ver""sion"="ver""sion"+1 WHERE "ver""sion"=2 RETURNING "a","ver""sion"''',
            str(query),
        )

    def test_mysql_uses_backticks_and_escapes_identifiers_without_returning(self):
        weird = "ver" + BT + "sion"
        doubled = weird.replace(BT, BT * 2)
        update = versioned_update(
            "tbl",
            {"a": 1},
            expected_version=2,
            version_column=weird,
            dialect=Dialects.MYSQL,
            returning=False,
        )
        expected_update = (
            "UPDATE "
            + BT
            + "tbl"
            + BT
            + " SET "
            + BT
            + "a"
            + BT
            + "=1,"
            + BT
            + doubled
            + BT
            + "="
            + BT
            + doubled
            + BT
            + "+1 WHERE "
            + BT
            + doubled
            + BT
            + "=2"
        )
        self.assertEqual(expected_update, str(update))

        delete = versioned_delete("tbl", expected_version=2, dialect="mysql", returning=False)
        self.assertEqual(
            "DELETE FROM " + BT + "tbl" + BT + " WHERE " + BT + "version" + BT + "=2",
            str(delete),
        )

    def test_mysql_returning_is_an_explicit_capability_failure(self):
        with self.assertRaises(VersionCapabilityError) as ctx:
            versioned_update(PROCEDURES, {"title": "x"}, expected_version=3, dialect=MySQLQuery)
        self.assertIsInstance(ctx.exception, QueryException)
        self.assertIn("mysql", str(ctx.exception).lower())

        with self.assertRaises(VersionCapabilityError):
            versioned_delete(PROCEDURES, expected_version=3, dialect=Dialects.MYSQL)

    def test_postgresql_renders_explicit_versioned_update_syntax(self):
        query = versioned_update(
            PROCEDURES,
            {"title": "x"},
            expected_version=3,
            dialect=PostgreSQLQuery,
            where=PROCEDURES.id == 7,
        )
        self.assertEqual(
            '''UPDATE "maintenance_procedures" SET "title"='x',"version"="version"+1 WHERE "id"=7 AND "version"=3 RETURNING "title","version"''',
            str(query),
        )

    def test_postgresql_conflict_branch_carries_version_guard_and_increment(self):
        query = versioned_merge(
            PROCEDURES,
            expected_version=1,
            insert_values=(1, "t", 1, "c"),
            columns=["id", "title", "version", "content"],
            conflict_columns=["id"],
            update_changes={"title": "t2"},
            dialect=PostgreSQLQuery,
        )
        self.assertEqual(
            '''INSERT INTO "maintenance_procedures" ("id","title","version","content") VALUES (1,'t',1,'c') ON CONFLICT ("id") DO UPDATE SET "title"='t2',"version"="version"+1 WHERE "version"=1 RETURNING "title","version"''',
            str(query),
        )

    def test_sqlite_merge_conflict_branch_uses_version_guard(self):
        query = versioned_merge(
            PROCEDURES,
            expected_version=4,
            insert_values={"id": 1, "title": "t", "version": 4, "content": "c"},
            conflict_columns=["id"],
            update_changes={"title": "t2", "content": "c2"},
        )
        self.assertIn(
            '''ON CONFLICT ("id") DO UPDATE SET "title"='t2',"content"='c2',"version"="version"+1 WHERE "version"=4 RETURNING "title","content","version"''',
            str(query),
        )

    def test_delete_renders_version_match_and_returning(self):
        query = versioned_delete(PROCEDURES, expected_version=2, where=PROCEDURES.id == 9)
        self.assertEqual(
            '''DELETE FROM "maintenance_procedures" WHERE "id"=9 AND "version"=2 RETURNING "version"''',
            str(query),
        )

    def test_builder_method_and_pipe_entry_points(self):
        guard = VersionPrecondition(PROCEDURES.version, expected=3, returning=["title", "version"])
        via_method = (
            SQLLiteQuery.update(PROCEDURES)
            .set(PROCEDURES.title, "x")
            .where(PROCEDURES.id == 7)
            .version_precondition(guard)
        )
        self.assertEqual(
            '''UPDATE "maintenance_procedures" SET "title"='x',"version"="version"+1 WHERE "id"=7 AND "version"=3 RETURNING "title","version"''',
            str(via_method),
        )

        via_pipe = (
            SQLLiteQuery.update(PROCEDURES)
            .set(PROCEDURES.title, "x")
            .pipe(apply_version_precondition, VersionPrecondition("version", 3, returning=["title"]))
        )
        self.assertIn('WHERE "version"=3', str(via_pipe))
        self.assertIn('RETURNING "title"', str(via_pipe))

    def test_guard_alias_is_same_structure(self):
        self.assertIs(VersionGuard, VersionPrecondition)
        self.assertIsInstance(VersionGuard("version", 1), VersionPrecondition)

    def test_apply_does_not_mutate_source_builder(self):
        base = SQLLiteQuery.update(PROCEDURES).set(PROCEDURES.title, "base")
        applied = VersionPrecondition("version", 1).apply(base)
        self.assertNotIn('"version"', str(base))
        self.assertIn('"version"=1', str(applied))
        self.assertNotEqual(str(base), str(applied))

    def test_apply_rejects_non_dml_and_unconfigured_insert_conflict(self):
        select_query = Query.from_(PROCEDURES).select("id")
        with self.assertRaises(VersioningError):
            VersionPrecondition("version", 1).apply(select_query)

        plain_insert = SQLLiteQuery.into(PROCEDURES).insert(1)
        with self.assertRaises(VersioningError):
            VersionPrecondition("version", 1).apply(plain_insert)

        with self.assertRaises(VersioningError):
            versioned_merge(PROCEDURES, expected_version=1, insert_values=(1,), columns=["id"])

    def test_capability_helpers(self):
        self.assertTrue(supports_returning(Dialects.SQLLITE))
        self.assertTrue(supports_returning("postgresql"))
        self.assertFalse(supports_returning(Dialects.MYSQL))
        self.assertTrue(supports_conflict_guard(Dialects.SQLLITE))
        self.assertFalse(supports_conflict_guard(Dialects.MYSQL))

    def test_plain_builders_remain_available(self):
        select_sql = str(Query.from_("abc").select("*").where(Field("foo") == "bar"))
        self.assertIn('SELECT * FROM "abc"', select_sql)
        self.assertIn("'bar'", select_sql)
        update_sql = str(Query.update("abc").set("foo", "bar").where(Field("id") == 1))
        self.assertIn('UPDATE "abc" SET "foo"=', update_sql)
        self.assertIn("'bar'", update_sql)
        self.assertIn('WHERE "id"=1', update_sql)


class SqliteVersionedExecutionTests(unittest.TestCase):
    def setUp(self):
        self.conn = sqlite3.connect(":memory:")
        self.conn.execute(
            "CREATE TABLE maintenance_procedures ("
            "id INTEGER PRIMARY KEY, title TEXT, content TEXT, version INTEGER NOT NULL)"
        )
        self.conn.execute(
            "INSERT INTO maintenance_procedures (id, title, content, version) " "VALUES (7, 'old', 'old', 3)"
        )

    def tearDown(self):
        self.conn.close()

    def _update_with_expected_version(self, title, content, expected_version=3, returning=True):
        query = versioned_update(
            PROCEDURES,
            {"title": title, "content": content},
            expected_version=expected_version,
            where=PROCEDURES.id == 7,
            returning=None if returning else False,
        )
        cursor = self.conn.execute(str(query))
        row = cursor.fetchone() if returning else None
        self.conn.commit()
        return cursor.rowcount, row

    def test_two_calls_with_same_version_only_first_is_accepted(self):
        first_rowcount, first_row = self._update_with_expected_version("first procedure", "content-1")
        second_rowcount, second_row = self._update_with_expected_version("second procedure", "content-2")

        self.assertEqual(1, first_rowcount)
        self.assertIsNotNone(first_row)
        self.assertEqual(("first procedure", "content-1", 4), first_row)

        self.assertEqual(0, second_rowcount)
        self.assertIsNone(second_row)

        stored = self.conn.execute("SELECT title, content, version FROM maintenance_procedures WHERE id = 7").fetchone()
        self.assertEqual(("first procedure", "content-1", 4), stored)

    def test_rowcount_distinguishes_when_returning_disabled(self):
        first_rowcount, _ = self._update_with_expected_version("a", "b", returning=False)
        second_rowcount, _ = self._update_with_expected_version("c", "d", returning=False)
        self.assertEqual(1, first_rowcount)
        self.assertEqual(0, second_rowcount)
        stored = self.conn.execute("SELECT title, version FROM maintenance_procedures WHERE id=7").fetchone()
        self.assertEqual(("a", 4), stored)

    def test_versioned_delete_is_guarded_by_expected_version(self):
        delete_first = versioned_delete(PROCEDURES, expected_version=3, where=PROCEDURES.id == 7)
        cursor = self.conn.execute(str(delete_first))
        self.assertEqual((3,), cursor.fetchone())
        self.conn.commit()

        delete_second = versioned_delete(PROCEDURES, expected_version=3, where=PROCEDURES.id == 7)
        cursor = self.conn.execute(str(delete_second))
        self.assertIsNone(cursor.fetchone())
        self.assertEqual(0, cursor.rowcount)
        self.conn.commit()
        count = self.conn.execute("SELECT COUNT(*) FROM maintenance_procedures").fetchone()[0]
        self.assertEqual(0, count)

    def test_versioned_merge_conflict_branch_accepts_only_first_same_version(self):
        merge_initial = versioned_merge(
            PROCEDURES,
            expected_version=1,
            insert_values={"id": 1, "title": "init", "content": "c0", "version": 1},
            conflict_columns=["id"],
            update_changes={"title": "ignored-on-insert"},
        )
        cursor = self.conn.execute(str(merge_initial))
        self.assertEqual(("init", 1), cursor.fetchone())
        self.conn.commit()

        outcomes = []
        for title in ("merge-one", "merge-two"):
            query = versioned_merge(
                PROCEDURES,
                expected_version=1,
                insert_values={"id": 1, "title": title, "content": "c", "version": 1},
                conflict_columns=["id"],
                update_changes={"title": title, "content": "updated"},
            )
            cursor = self.conn.execute(str(query))
            returned_row = cursor.fetchone()
            outcomes.append((cursor.rowcount, returned_row))
            self.conn.commit()

        self.assertEqual(1, outcomes[0][0])
        self.assertEqual(("merge-one", "updated", 2), outcomes[0][1])
        self.assertEqual(0, outcomes[1][0])
        self.assertIsNone(outcomes[1][1])
        stored = self.conn.execute("SELECT title, content, version FROM maintenance_procedures WHERE id=1").fetchone()
        self.assertEqual(("merge-one", "updated", 2), stored)


class SqliteTwoConnectionSampleTests(unittest.TestCase):
    """Mirror the sample: two callers share one version and one database file."""

    def test_two_connections_same_version_first_write_wins(self):
        directory = tempfile.mkdtemp(prefix="pypika-versioning-")
        db_path = os.path.join(directory, "procedures.db")
        self.addCleanup(shutil.rmtree, directory, ignore_errors=True)

        admin = sqlite3.connect(db_path)
        admin.execute(
            "CREATE TABLE maintenance_procedures ("
            "id INTEGER PRIMARY KEY, title TEXT, content TEXT, version INTEGER NOT NULL)"
        )
        admin.execute("INSERT INTO maintenance_procedures (id, title, content, version) " "VALUES (1, 'seed', 's', 1)")
        admin.commit()
        admin.close()

        first_conn = sqlite3.connect(db_path)
        second_conn = sqlite3.connect(db_path)
        self.addCleanup(first_conn.close)
        self.addCleanup(second_conn.close)

        table = Table("maintenance_procedures")
        first_query = versioned_update(
            table, {"title": "caller-A", "content": "a"}, expected_version=1, where=table.id == 1
        )
        second_query = versioned_update(
            table, {"title": "caller-B", "content": "b"}, expected_version=1, where=table.id == 1
        )

        first_cursor = first_conn.execute(str(first_query))
        first_row = first_cursor.fetchone()
        first_conn.commit()

        second_cursor = second_conn.execute(str(second_query))
        second_row = second_cursor.fetchone()
        second_conn.commit()

        self.assertEqual(1, first_cursor.rowcount)
        self.assertEqual(("caller-A", "a", 2), first_row)
        self.assertEqual(0, second_cursor.rowcount)
        self.assertIsNone(second_row)

        reader = sqlite3.connect(db_path)
        self.addCleanup(reader.close)
        stored = reader.execute("SELECT title, content, version FROM maintenance_procedures WHERE id=1").fetchone()
        self.assertEqual(("caller-A", "a", 2), stored)


if __name__ == "__main__":
    unittest.main()
