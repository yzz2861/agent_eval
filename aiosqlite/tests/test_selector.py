# Copyright Amethyst Reese
# Licensed under the MIT license

import asyncio
from unittest import IsolatedAsyncioTestCase

import aiosqlite
from aiosqlite.selector import (
    Capability,
    CapabilityNotAvailable,
    ConnectionSelector,
    FunctionSpec,
    LeaseCleanupError,
    LeaseTimeout,
    SelectorClosed,
)


def syllable_key(value):
    return "-".join(value)


def int_total(value):
    return int(value) * 2


async def fetchall(connection, sql, parameters=()):
    cursor = await connection.execute(sql, parameters)
    try:
        return await cursor.fetchall()
    finally:
        await cursor.close()


class SelectorTest(IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.syllable_connection = await aiosqlite.connect(":memory:")
        self.int_connection = await aiosqlite.connect(":memory:")
        await self.syllable_connection.create_function(
            "syllable_key", 1, syllable_key, deterministic=True
        )
        await self.int_connection.create_function(
            "int_total", 1, int_total, deterministic=True
        )

    async def asyncTearDown(self):
        await self.syllable_connection.close()
        await self.int_connection.close()

    def make_selector(self):
        return ConnectionSelector(
            [
                (
                    self.syllable_connection,
                    {
                        "syllable_sort": Capability(
                            "syllable_sort",
                            functions=("syllable_key",),
                            probe="SELECT syllable_key(?) AS key",
                            parameters=("ba",),
                            expected="b-a",
                        )
                    },
                ),
                (
                    self.int_connection,
                    {
                        "int_aggregate": {
                            "functions": ("int_total",),
                            "probe": "SELECT int_total(?)",
                            "parameters": (21,),
                            "expected": 42,
                        }
                    },
                ),
            ]
        )

    async def test_selects_only_matching_verified_connection(self):
        selector = self.make_selector()
        try:
            async with selector.lease("syllable_sort") as lease:
                self.assertIs(lease.connection, self.syllable_connection)
                self.assertEqual(lease.capabilities, frozenset({"syllable_sort"}))
                self.assertEqual(
                    await lease.fetchall("SELECT syllable_key(?)", ("ka",)),
                    [("k-a",)],
                )

            self.assertEqual(
                await selector.query("int_aggregate", "SELECT int_total(21)"),
                [(42,)],
            )
            self.assertEqual(
                selector.capabilities["conn-2"], frozenset({"int_aggregate"})
            )
        finally:
            await selector.close()

    async def test_function_must_actually_be_registered(self):
        selector = ConnectionSelector(
            [
                (
                    self.syllable_connection,
                    {
                        "syllable_sort": {
                            "functions": ("not_registered_here",),
                            "probe": "SELECT 1",
                        }
                    },
                ),
                (
                    self.int_connection,
                    {
                        "int_aggregate": {
                            "functions": (FunctionSpec("int_total", arity=2),),
                            "probe": "SELECT int_total(21)",
                        }
                    },
                ),
            ]
        )
        try:
            with self.assertRaises(CapabilityNotAvailable):
                await selector.query("int_aggregate", "SELECT int_total(21)")

            self.assertEqual(selector.capabilities["conn-1"], frozenset())
            self.assertEqual(selector.capabilities["conn-2"], frozenset())
        finally:
            await selector.close()

    async def test_probe_mismatch_is_not_lent(self):
        selector = ConnectionSelector(
            [
                (
                    self.int_connection,
                    {
                        "int_aggregate": {
                            "functions": ("int_total",),
                            "probe": "SELECT int_total(?)",
                            "parameters": (21,),
                            "expected": 0,
                        }
                    },
                )
            ]
        )
        try:
            with self.assertRaises(CapabilityNotAvailable):
                await selector.acquire("int_aggregate")
        finally:
            await selector.close()

    async def test_cancelled_waiter_then_other_capability(self):
        selector = self.make_selector()
        try:
            holder = await selector.acquire("syllable_sort")

            async def wait_for_syllable():
                async with selector.lease("syllable_sort") as lease:
                    await lease.fetchall("SELECT 1")

            waiter = asyncio.create_task(wait_for_syllable())
            await asyncio.sleep(0.05)
            waiter.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await waiter

            await holder.release()

            rows = await selector.query("int_aggregate", "SELECT int_total(21)")
            self.assertEqual(rows, [(42,)])
            async with selector.lease("int_aggregate") as lease:
                self.assertEqual(lease.capabilities, frozenset({"int_aggregate"}))
                self.assertIs(lease.connection, self.int_connection)

            async with selector.lease("syllable_sort") as lease:
                self.assertIs(lease.connection, self.syllable_connection)
                self.assertEqual(
                    await lease.fetchall("SELECT syllable_key(?)", ("ma",)),
                    [("m-a",)],
                )
        finally:
            await selector.close()

    async def test_cleanup_runs_on_leased_connection_without_closing(self):
        selector = self.make_selector()
        try:
            lease = await selector.acquire("syllable_sort")
            await lease.fetchall("CREATE TEMP TABLE lease_tmp (value INTEGER)")
            await lease.fetchall("INSERT INTO lease_tmp VALUES (7)")
            lease.add_cleanup("DROP TABLE IF EXISTS temp.lease_tmp")
            await lease.release()

            remaining = await fetchall(
                self.syllable_connection,
                "SELECT name FROM sqlite_temp_master WHERE name = 'lease_tmp'",
            )
            self.assertEqual(remaining, [])
            self.assertEqual(
                await fetchall(
                    self.syllable_connection, "SELECT syllable_key(?)", ("xa",)
                ),
                [("x-a",)],
            )
            self.assertEqual(
                await fetchall(self.int_connection, "SELECT int_total(?)", (3,)),
                [(6,)],
            )
            self.assertEqual(selector.available("syllable_sort"), 1)
        finally:
            await selector.close()

    async def test_cleanup_failure_releases_without_closing_wrong_connection(self):
        selector = self.make_selector()
        try:
            lease = await selector.acquire("syllable_sort")
            lease.add_cleanup("DROP TABLE definitely_missing_table")
            with self.assertRaises(LeaseCleanupError):
                await lease.release()

            self.assertIs(lease.connection, self.syllable_connection)
            self.assertEqual(selector.available("syllable_sort"), 1)
            self.assertEqual(
                await fetchall(
                    self.syllable_connection, "SELECT syllable_key(?)", ("ya",)
                ),
                [("y-a",)],
            )
            self.assertEqual(
                await fetchall(self.int_connection, "SELECT int_total(?)", (4,)),
                [(8,)],
            )
        finally:
            await selector.close()

    async def test_wait_timeout(self):
        selector = self.make_selector()
        try:
            holder = await selector.acquire("syllable_sort")
            with self.assertRaises(LeaseTimeout):
                await selector.acquire("syllable_sort", timeout=0.01)
            await holder.release()
            self.assertEqual(selector.available("syllable_sort"), 1)
        finally:
            await selector.close()

    async def test_only_verified_connections_are_counted(self):
        selector = self.make_selector()
        try:
            self.assertEqual(selector.available("syllable_sort"), 0)
            self.assertEqual(selector.available("int_aggregate"), 0)
            await selector.refresh()
            self.assertEqual(selector.available("syllable_sort"), 1)
            self.assertEqual(selector.available("int_aggregate"), 1)
        finally:
            await selector.close()

    async def test_defined_capabilities_are_discovered_per_connection(self):
        selector = await ConnectionSelector.create(
            [self.syllable_connection, self.int_connection],
            capabilities={
                "syllable_sort": {
                    "functions": ("syllable_key",),
                    "probe": "SELECT syllable_key(?)",
                    "parameters": ("ba",),
                },
                "int_aggregate": {
                    "functions": ("int_total",),
                    "probe": "SELECT int_total(21)",
                    "expected": 42,
                },
            },
        )
        try:
            self.assertEqual(selector.available("syllable_sort"), 1)
            self.assertEqual(selector.available("int_aggregate"), 1)
            async with selector.lease("syllable_sort") as lease:
                self.assertIs(lease.connection, self.syllable_connection)
                self.assertEqual(lease.capabilities, frozenset({"syllable_sort"}))
            async with selector.lease("int_aggregate") as lease:
                self.assertIs(lease.connection, self.int_connection)
                self.assertEqual(lease.capabilities, frozenset({"int_aggregate"}))
        finally:
            await selector.close()

    async def test_spec_forms_and_lease_request_reuse(self):
        selector = ConnectionSelector()

        def verify_syllable(connection):
            return connection is self.syllable_connection

        selector.add(
            self.syllable_connection,
            {
                "syllable_sort": ["syllable_key"],
                "syllable_arity": FunctionSpec("syllable_key", arity=1),
                "custom_check": verify_syllable,
            },
            name="custom",
        )
        try:
            request = selector.lease(["syllable_sort", "syllable_arity"])
            async with request as first:
                self.assertIs(first.connection, self.syllable_connection)
                self.assertEqual(
                    first.capabilities,
                    frozenset({"syllable_sort", "syllable_arity", "custom_check"}),
                )
            async with request as second:
                self.assertIs(second.connection, self.syllable_connection)
                await second.close()

            self.assertEqual(selector.available("custom_check"), 1)
            async with selector.lease("custom_check") as lease:
                self.assertIn("custom_check", lease.capabilities)
        finally:
            await selector.close()

    async def test_closed_and_invalid_requests(self):
        selector = self.make_selector()
        with self.assertRaises(ValueError):
            selector.add(self.syllable_connection, {})
        with self.assertRaises(ValueError):
            selector.add(self.int_connection, {}, name="conn-1")
        with self.assertRaises(CapabilityNotAvailable):
            await selector.query("unknown", "SELECT 1")
        with self.assertRaises(TypeError):
            await selector.query("syllable_sort")
        with self.assertRaises(TypeError):
            await selector.query("syllable_sort", "SELECT 1", capability="x")

        await selector.close()
        self.assertTrue(selector.closed)
        with self.assertRaises(SelectorClosed):
            selector.add(self.syllable_connection, {})
        with self.assertRaises(SelectorClosed):
            await selector.acquire("syllable_sort")
        with self.assertRaises(SelectorClosed):
            await selector.refresh()

    async def test_close_can_leave_connections_open(self):
        selector = ConnectionSelector(
            [
                (
                    self.syllable_connection,
                    {"syllable_sort": {"functions": ("syllable_key",)}},
                )
            ],
            close_connections=False,
        )
        await selector.refresh()
        await selector.close()
        self.assertEqual(await fetchall(self.syllable_connection, "SELECT 1"), [(1,)])

    async def test_close_only_closes_registered_connections(self):
        unrelated = await aiosqlite.connect(":memory:")
        selector = self.make_selector()
        try:
            await selector.aclose()
            with self.assertRaises(ValueError):
                await self.syllable_connection.execute("SELECT 1")
            with self.assertRaises(ValueError):
                await self.int_connection.execute("SELECT 1")
            self.assertEqual(await fetchall(unrelated, "SELECT 1"), [(1,)])
        finally:
            await unrelated.close()
