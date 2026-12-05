# Copyright Amethyst Reese
# Licensed under the MIT license

"""
Tests for versioned collation registration, index verification/rebuild and
the place-name rule migration scenarios described by the feature.
"""

import asyncio
import sqlite3
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import IsolatedAsyncioTestCase

import aiosqlite
from aiosqlite import (
    CollationInstallError,
    CollationRegistry,
    CollationVersionConflict,
    IndexSpec,
    diff_versions,
)
from aiosqlite.collation import CollationVersion


COLLATION = "place_sort"
INDEX_NAME = "idx_places_name"

# Place names with polyphonic / variant characters used by the service.
PLACES = [
    "北京",
    "长沙",
    "成都",
    "重庆",
    "兰州",
    "六安",
    "上海",
    "蔚县",
    "郑州",
    "已县",
    "巳县",
]

# Startup rule table (v1): several place characters carry the old readings and
# the variant pair 已/巳 is collapsed to one sort key.
V1_TABLE = {
    "北": "bei",
    "京": "jing",
    "长": "chang",
    "沙": "sha",
    "成": "cheng",
    "都": "du",
    "重": "zhong",  # wrong reading for 重庆 (chongqing)
    "庆": "qing",
    "兰": "lan",
    "州": "zhou",
    "六": "liu",  # wrong reading for 六安 (luan)
    "安": "an",
    "上": "shang",
    "海": "hai",
    "蔚": "wei",  # wrong reading for 蔚县 (yuxian)
    "县": "xian",
    "郑": "zheng",
    "已": "yi",
    "巳": "yi",  # bug: collapsed into 已
}

# Corrected rule table (v2): fixed readings and the split variant pair.
V2_TABLE = dict(V1_TABLE)
V2_TABLE.update({"重": "chong", "六": "lu", "蔚": "yu", "巳": "si"})

V1_ORDER = [
    "北京",
    "长沙",
    "成都",
    "兰州",
    "六安",
    "上海",
    "蔚县",
    "已县",
    "巳县",
    "郑州",
    "重庆",
]

V2_ORDER = [
    "北京",
    "长沙",
    "成都",
    "重庆",
    "兰州",
    "六安",
    "上海",
    "巳县",
    "已县",
    "蔚县",
    "郑州",
]


def make_table_compare(table):
    def compare(left, right):
        left_key = tuple(table.get(char, char) for char in left)
        right_key = tuple(table.get(char, char) for char in right)
        if left_key == right_key:
            return 0
        return -1 if left_key < right_key else 1

    return compare


compare_v1 = make_table_compare(V1_TABLE)
compare_v2 = make_table_compare(V2_TABLE)


async def fetch_names(db, collation=COLLATION, *, indexed=False):
    sql = "SELECT name FROM places"
    if not indexed:
        sql += " NOT INDEXED"
    sql += f" ORDER BY name COLLATE {collation}"
    async with db.execute(sql) as cursor:
        rows = await cursor.fetchall()
    return [row[0] for row in rows]


class CollationRegistryUnitTest(IsolatedAsyncioTestCase):
    def test_registry_register_get_versions_and_idempotency(self):
        registry = CollationRegistry()

        def compare_a(left, right):
            return (left > right) - (left < right)

        first = registry.register("place", "v1", compare_a, description="first")
        second = registry.register("place", "v1", compare_a)
        self.assertIs(first, second)
        self.assertIsInstance(first, CollationVersion)
        self.assertEqual(first.key, ("place", "v1"))
        self.assertEqual(first("b", "a"), 1)
        self.assertEqual(first("a", "a"), 0)

        with self.assertRaises(CollationVersionConflict):
            registry.register("place", "v1", lambda left, right: 0)

        registry.register("place", "v2", compare_a)
        self.assertEqual(registry.versions("place"), ("v1", "v2"))
        self.assertEqual(registry.names(), ("place",))
        self.assertIs(registry.get("place"), registry.get("place", "v2"))
        self.assertIs(registry.get("place", "v1"), first)

        with self.assertRaises(aiosqlite.CollationError):
            registry.get("missing")
        with self.assertRaises(aiosqlite.CollationError):
            registry.get("place", "v9")

    def test_diff_explains_equivalence_split(self):
        old = CollationVersion("place", "v1", compare_v1)
        new = CollationVersion("place", "v2", compare_v2)
        diff = diff_versions(old, new, samples=PLACES, pairs=[("已", "巳")])

        split = [
            change
            for change in diff.changes
            if {change.left, change.right} == {"已", "巳"}
        ]
        self.assertEqual(len(split), 1)
        self.assertEqual(split[0].kind, "equivalence_split")
        self.assertTrue(split[0].is_equivalence_change)
        self.assertEqual(split[0].old_relation, 0)
        self.assertNotEqual(split[0].new_relation, 0)
        self.assertIn("equivalence_split", diff.explain())
        self.assertIn("巳", diff.explain())
        self.assertTrue(diff.has_changes)
        self.assertIn(("已", "巳"), diff.changed_pairs)

        identical = diff_versions(old, old, samples=["已县", "巳县"])
        self.assertFalse(identical.has_changes)
        self.assertIn("agree", identical.explain())

    async def test_create_collation_passthrough(self):
        async with aiosqlite.connect(":memory:") as db:
            await db.create_collation(
                "binary_asc", lambda left, right: (left > right) - (left < right)
            )
            await db.execute("CREATE TABLE t (name TEXT)")
            await db.executemany("INSERT INTO t VALUES (?)", [("b",), ("a",), ("c",)])
            await db.commit()
            async with db.execute(
                "SELECT name FROM t ORDER BY name COLLATE binary_asc"
            ) as cursor:
                rows = [row[0] for row in await cursor.fetchall()]
            self.assertEqual(rows, ["a", "b", "c"])

            await db.create_collation("binary_asc", None)
            with self.assertRaises(sqlite3.OperationalError):
                async with db.execute(
                    "SELECT name FROM t ORDER BY name COLLATE binary_asc"
                ) as cursor:
                    await cursor.fetchall()

    async def test_module_facade_and_alias_module(self):
        import aiosqlite.collations as collations_alias

        self.assertIs(collations_alias.CollationRegistry, aiosqlite.CollationRegistry)
        self.assertTrue(callable(aiosqlite.register_collation))

        async with aiosqlite.connect(":memory:") as db:
            handle = await aiosqlite.register_collation(
                db,
                "facade_cmp",
                lambda left, right: (left > right) - (left < right),
                "v1",
            )
            self.assertEqual(handle.version.version, "v1")
            self.assertEqual(handle.collation_name, "facade_cmp")

            async with db.collation(
                "ctx_cmp", lambda left, right: (left > right) - (left < right)
            ) as context_handle:
                self.assertEqual(context_handle.name, "ctx_cmp")


class CollationScenarioTest(IsolatedAsyncioTestCase):
    @classmethod
    def setUpClass(cls):
        from aiosqlite.tests.helpers import setup_logger

        setup_logger()

    def setUp(self):
        self._td = TemporaryDirectory()
        self.addCleanup(self._td.cleanup)
        self.db = Path(self._td.name).resolve() / "places.db"

    async def _seed(self, db, registry=None):
        handle = await db.register_collation(COLLATION, version="v1", registry=registry)
        await db.execute(
            "CREATE TABLE places (id INTEGER PRIMARY KEY, name TEXT NOT NULL)"
        )
        await db.executemany(
            "INSERT INTO places (name) VALUES (?)", [(name,) for name in PLACES]
        )
        await db.execute(
            f"CREATE INDEX {INDEX_NAME} ON places (name COLLATE {COLLATION})"
        )
        await db.commit()
        return handle

    async def test_reopen_connection_reregisters_same_version(self):
        registry = CollationRegistry()
        registry.register(COLLATION, "v1", compare_v1)

        async with aiosqlite.connect(self.db, collation_registry=registry) as db:
            handle = await self._seed(db, registry)
            reports = await handle.verify(indexes=[INDEX_NAME])
            self.assertEqual(reports[0].status, "ok")
            self.assertEqual(reports[0].checked_rows, len(PLACES))
            self.assertEqual(await fetch_names(db), V1_ORDER)

        async with aiosqlite.connect(self.db, collation_registry=registry) as reopened:
            handle = await reopened.register_collation(
                COLLATION, version="v1", indexes=[INDEX_NAME]
            )
            self.assertIs(handle.version, registry.get(COLLATION, "v1"))
            self.assertEqual(handle.reports[0].status, "ok")
            self.assertEqual(await fetch_names(reopened), V1_ORDER)

    async def test_equiv_change_index_and_parallel_cursors(self):
        registry = CollationRegistry()
        registry.register(COLLATION, "v1", compare_v1, description="startup table")
        registry.register(COLLATION, "v2", compare_v2, description="corrected table")

        # The long-lived online connection pins v1 at startup and stays open.
        old = await aiosqlite.connect(self.db, collation_registry=registry)
        try:
            old_handle = await self._seed(old, registry)
            self.assertTrue((await old_handle.verify(indexes=[INDEX_NAME]))[0].ok)

            # Registering v2 in the shared catalog cannot move the live pin.
            self.assertEqual(old_handle.version.version, "v1")
            self.assertEqual(old_handle.version("巳县", "已县"), 0)
            self.assertEqual(old_handle.version("已县", "巳县"), 0)

            new = await aiosqlite.connect(self.db, collation_registry=registry)
            try:
                new_handle = await new.register_collation(
                    COLLATION, version="v2", indexes=[INDEX_NAME]
                )
                report = new_handle.reports[0]
                self.assertEqual(report.status, "stale")
                self.assertTrue(report.stale)
                self.assertTrue(new_handle.stale_indexes)
                inversion_pairs = [
                    pair for issue in report.issues for pair in issue.pairs
                ]
                self.assertIn(("已县", "巳县", 1), inversion_pairs)
                self.assertIn(("郑州", "重庆", 1), inversion_pairs)
                self.assertIn("stale_order", [i.kind for i in report.issues])
                self.assertIn(INDEX_NAME, new_handle.explain())

                diff = old_handle.diff(new_handle, samples=PLACES)
                self.assertTrue(diff.has_changes)
                self.assertTrue(
                    any(change.kind == "equivalence_split" for change in diff.changes)
                )
                self.assertIn("equivalence_split", diff.explain())

                # Two parallel cursors, one per pinned version, on one database.
                old_rows, new_rows = await asyncio.gather(
                    fetch_names(old), fetch_names(new)
                )
                self.assertEqual(old_rows, V1_ORDER)
                self.assertEqual(new_rows, V2_ORDER)
                self.assertNotEqual(old_rows, new_rows)

                # Index queries reveal the stale v1-built index on the v2 conn.
                self.assertEqual(await fetch_names(new, indexed=True), V1_ORDER)

                # In-place overwrite of the live v1 pin is refused.
                with self.assertRaises(CollationVersionConflict):
                    await old.register_collation(COLLATION, compare_v2, version="v2")
                self.assertEqual(await fetch_names(old), V1_ORDER)

                # A bad candidate under a fresh name fails without touching v2.

                def broken_compare(left, right):
                    raise RuntimeError("candidate rule table unavailable")

                with self.assertRaises(CollationInstallError) as caught:
                    await new.register_collation(
                        "candidate_rule", broken_compare, version="v9"
                    )
                self.assertIsInstance(caught.exception.__cause__, RuntimeError)
                self.assertEqual(await fetch_names(new), V2_ORDER)

                # A failed candidate on a brand-new connection isolates the old
                # online connection and leaves the new connection usable.
                bad_connection = await aiosqlite.connect(self.db)
                try:
                    with self.assertRaises(CollationInstallError):
                        await bad_connection.register_collation(
                            COLLATION,
                            broken_compare,
                            version="bad",
                            indexes=[INDEX_NAME],
                        )
                    async with bad_connection.execute("SELECT 1") as cursor:
                        self.assertEqual(await cursor.fetchone(), (1,))
                finally:
                    await bad_connection.close()

                self.assertEqual(await fetch_names(old), V1_ORDER)

                # Declared index is rebuilt with the pinned v2 rule and verifies.
                rebuilt = await new_handle.rebuild()
                self.assertEqual(rebuilt[0].status, "ok")
                self.assertEqual(rebuilt[0].checked_rows, len(PLACES))
                self.assertEqual(await fetch_names(new, indexed=True), V2_ORDER)
                self.assertEqual(await fetch_names(new), V2_ORDER)
            finally:
                await new.close()
        finally:
            await old.close()

    async def test_same_connection_two_versioned_names_parallel_cursors(self):
        # Coexisting versioned SQLite names let one connection serve both rules
        # without any in-place overwrite.
        async with aiosqlite.connect(":memory:") as db:
            await db.register_collation(
                COLLATION, compare_v1, "v1", collation_name="place_v1"
            )
            await db.register_collation(
                COLLATION, compare_v2, "v2", collation_name="place_v2"
            )
            await db.execute("CREATE TABLE places (name TEXT)")
            await db.executemany(
                "INSERT INTO places (name) VALUES (?)",
                [("蔚县",), ("已县",)],
            )
            await db.commit()

            async def order(collation_name):
                return await fetch_names(db, collation=collation_name)

            v1_rows, v2_rows = await asyncio.gather(
                order("place_v1"), order("place_v2")
            )
            # The corrected readings flip the strict order of 蔚县/已县:
            # v1 orders wei < yi, v2 orders yi < yu.
            self.assertEqual(v1_rows, ["蔚县", "已县"])
            self.assertEqual(v2_rows, ["已县", "蔚县"])

    async def test_missing_and_mismatched_index_reports(self):
        async with aiosqlite.connect(":memory:") as db:
            await db.register_collation(COLLATION, compare_v2, version="v2")
            await db.execute("CREATE TABLE places (name TEXT)")
            await db.execute("CREATE INDEX idx_binary ON places (name)")
            await db.commit()

            handle = await db.register_collation(
                COLLATION,
                version="v2",
                indexes=["idx_does_not_exist", IndexSpec("idx_binary")],
            )
            statuses = {report.index: report.status for report in handle.reports}
            self.assertEqual(statuses["idx_does_not_exist"], "missing")
            self.assertEqual(statuses["idx_binary"], "mismatch")
            self.assertFalse(handle.all_ok)
            self.assertEqual(len(handle.stale_indexes), 1)
            explained = handle.explain()
            self.assertIn("missing", explained)
            self.assertIn("collation_mismatch", explained)

    async def test_active_streaming_cursor_keeps_startup_version(self):
        registry = CollationRegistry()
        registry.register(COLLATION, "v1", compare_v1)

        async with aiosqlite.connect(self.db, collation_registry=registry) as db:
            handle = await self._seed(db, registry)

            cursor = await db.cursor()
            await cursor.execute(
                f"SELECT name FROM places NOT INDEXED ORDER BY name COLLATE {COLLATION}"
            )
            first_batch = [row[0] for row in await cursor.fetchmany(4)]

            # A new version must not overwrite the callback behind the live read.
            with self.assertRaises(CollationVersionConflict):
                await db.register_collation(COLLATION, compare_v2, version="v2")

            remaining = [row[0] for row in await cursor.fetchall()]
            await cursor.close()

            self.assertEqual(first_batch + remaining, V1_ORDER)
            self.assertEqual(handle.version.version, "v1")
            self.assertEqual(handle.version("巳县", "已县"), 0)

    async def test_rebuild_true_rebuilds_declared_indexes(self):
        registry = CollationRegistry()
        registry.register(COLLATION, "v1", compare_v1)
        registry.register(COLLATION, "v2", compare_v2)

        async with aiosqlite.connect(self.db, collation_registry=registry) as setup:
            await self._seed(setup, registry)

        async with aiosqlite.connect(self.db, collation_registry=registry) as db:
            handle = await db.register_collation(
                COLLATION, version="v2", indexes=[INDEX_NAME], rebuild=True
            )
            self.assertEqual(handle.reports[0].status, "ok")
            self.assertEqual(await fetch_names(db, indexed=True), V2_ORDER)

    async def test_rebuild_indexes_keyword_shorthand(self):
        registry = CollationRegistry()
        registry.register(COLLATION, "v1", compare_v1)
        registry.register(COLLATION, "v2", compare_v2)

        async with aiosqlite.connect(self.db, collation_registry=registry) as setup:
            await self._seed(setup, registry)

        async with aiosqlite.connect(self.db, collation_registry=registry) as db:
            handle = await db.register_collation(
                COLLATION, version="v2", rebuild_indexes=[INDEX_NAME]
            )
            self.assertEqual(handle.reports[0].status, "ok")
            self.assertEqual(await fetch_names(db, indexed=True), V2_ORDER)

    async def test_registry_install_helper(self):
        registry = CollationRegistry()
        registry.register(COLLATION, "v1", compare_v1)

        async with aiosqlite.connect(":memory:", collation_registry=registry) as db:
            handle = await registry.install(db, COLLATION, "v1")
            self.assertIs(handle.version, registry.get(COLLATION, "v1"))
            self.assertEqual(handle.collation_name, COLLATION)
