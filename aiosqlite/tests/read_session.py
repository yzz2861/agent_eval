# Copyright Amethyst Reese
# Licensed under the MIT license

import asyncio
import sqlite3
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import IsolatedAsyncioTestCase
from unittest.mock import patch

import aiosqlite
from aiosqlite import read_session as read_session_module

from .helpers import setup_logger


class ReadSessionTest(IsolatedAsyncioTestCase):
    @classmethod
    def setUpClass(cls):
        setup_logger()

    def setUp(self):
        td = TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.db = Path(td.name).resolve() / "test.db"

    async def asyncSetUp(self):
        self.writer = await aiosqlite.connect(self.db)
        await self.writer.execute("PRAGMA journal_mode=WAL")
        await self.writer.execute("CREATE TABLE dashboard (version INTEGER)")
        await self.writer.execute("INSERT INTO dashboard VALUES (1)")
        await self.writer.commit()

    async def asyncTearDown(self):
        await self.writer.close()

    async def _set_version(self, version):
        await self.writer.execute("UPDATE dashboard SET version = ?", [version])
        await self.writer.commit()

    async def test_two_read_connections_and_a_writer_keep_separate_versions(self):
        async with aiosqlite.ReadSessionPool(self.db, max_connections=2) as pool:
            old = await pool.acquire("dashboard-old")
            old_before = await old.fetchall("SELECT version FROM dashboard")

            await self._set_version(2)

            # The old read transaction still pins the WAL snapshot from before
            # the writer's commit.
            old_after = await old.fetchall("SELECT version FROM dashboard")

            new = await pool.acquire("dashboard-new")
            self.assertNotEqual(old.snapshot_id, new.snapshot_id)
            new_after = await new.fetchall("SELECT version FROM dashboard")

            results = (
                old_before,  # old session, before commit
                old_after,  # old session, after commit
                new_after,  # new session, pinned after commit
            )
            self.assertEqual(results, ([(1,)], [(1,)], [(2,)]))

            await old.close()
            await new.close()

    async def test_same_session_id_shares_one_snapshot(self):
        async with aiosqlite.ReadSessionPool(self.db, max_connections=2) as pool:
            first = await pool.acquire("page-42")
            second = await pool.acquire("page-42")

            self.assertEqual(first.snapshot_id, second.snapshot_id)
            self.assertEqual(first.lease_count, 2)
            self.assertEqual(pool.active_sessions, 1)
            self.assertIs(first.connection, second.connection)

            rows = await asyncio.gather(
                first.fetchall("SELECT version FROM dashboard"),
                second.fetchall("SELECT version FROM dashboard"),
                first.fetchall("SELECT version FROM dashboard"),
            )
            self.assertEqual(rows, [[(1,)], [(1,)], [(1,)]])

            await first.close()
            self.assertEqual(second.lease_count, 1)
            self.assertTrue(first.closed)
            self.assertFalse(second.closed)
            self.assertEqual(
                await second.fetchall("SELECT version FROM dashboard"), [(1,)]
            )

            await second.close()

    async def test_session_context_manager_releases_lease(self):
        async with aiosqlite.ReadSessionPool(self.db, max_connections=1) as pool:
            async with pool.session("page") as session:
                async with session.execute("SELECT version FROM dashboard") as cursor:
                    self.assertEqual(await cursor.fetchone(), (1,))

            self.assertTrue(session.closed)
            self.assertEqual(pool.active_sessions, 0)
            self.assertEqual(pool.idle_connections, 1)

    async def test_capacity_wait_timeout_and_fresh_snapshot_after_release(self):
        async with aiosqlite.ReadSessionPool(self.db, max_connections=1) as pool:
            old = await pool.acquire("old")
            self.assertEqual(
                await old.fetchall("SELECT version FROM dashboard"), [(1,)]
            )

            await self._set_version(2)
            self.assertEqual(
                await old.fetchall("SELECT version FROM dashboard"), [(1,)]
            )

            self.assertIsNone(await pool.try_acquire("new"))
            with self.assertRaises(aiosqlite.ReadSessionCapacityError) as caught:
                await pool.acquire("new", timeout=0.01)
            self.assertEqual(caught.exception.capacity, 1)
            self.assertEqual(caught.exception.session_id, "new")

            await old.close()
            new = await pool.acquire("new")
            self.assertGreater(new.snapshot_id, old.snapshot_id)
            self.assertIs(new.connection, old.connection)
            self.assertEqual(
                await new.fetchall("SELECT version FROM dashboard"), [(2,)]
            )
            await new.close()

    async def test_cancelled_waiter_does_not_take_a_lease(self):
        async with aiosqlite.ReadSessionPool(self.db, max_connections=1) as pool:
            held = await pool.acquire("held")
            waiter = asyncio.create_task(pool.acquire("waiter"))
            await asyncio.sleep(0)
            waiter.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await waiter

            self.assertEqual(pool.active_sessions, 1)
            self.assertIsNone(await pool.try_acquire("waiter"))

            await held.close()
            recovered = await pool.acquire("waiter", timeout=0)
            self.assertEqual(
                await recovered.fetchall("SELECT version FROM dashboard"), [(1,)]
            )
            await recovered.close()

    async def test_cancelled_acquire_during_connect_does_not_leak_a_slot(self):
        async with aiosqlite.ReadSessionPool(self.db, max_connections=1) as pool:
            original_open = pool._open_connection
            started = asyncio.Event()

            async def slow_open():
                started.set()
                await asyncio.sleep(10)
                return await original_open()

            pool._open_connection = slow_open  # type: ignore[method-assign]
            task = asyncio.create_task(pool.acquire("page"))
            await started.wait()
            task.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await task

            self.assertEqual(pool.connection_count, 0)
            pool._open_connection = original_open  # type: ignore[method-assign]
            session = await pool.acquire("page")
            self.assertEqual(
                await session.fetchall("SELECT version FROM dashboard"), [(1,)]
            )
            await session.close()

    async def test_close_is_async_idempotent_and_returns_none(self):
        async with aiosqlite.ReadSessionPool(self.db, max_connections=1) as pool:
            session = await pool.acquire("page")
            self.assertIsNone(await session.close())
            self.assertIsNone(await session.close())
            self.assertTrue(session.closed)
            with self.assertRaises(aiosqlite.ReadSessionClosedError):
                await session.fetchall("SELECT version FROM dashboard")

            self.assertEqual(pool.active_sessions, 0)
            self.assertEqual(pool.idle_connections, 1)

            next_session = await pool.acquire("next-page")
            self.assertGreater(next_session.snapshot_id, session.snapshot_id)
            await next_session.close()

    async def test_pool_close_wakes_waiters_and_returns_none(self):
        pool = aiosqlite.ReadSessionPool(self.db, max_connections=1)
        held = await pool.acquire("held")
        waiter = asyncio.create_task(pool.acquire("waiter"))
        await asyncio.sleep(0)

        self.assertIsNone(await pool.close())
        with self.assertRaises(aiosqlite.ReadSessionClosedError):
            await waiter

        self.assertTrue(pool.closed)
        self.assertIsNone(await pool.close())
        self.assertEqual(await held.fetchall("SELECT version FROM dashboard"), [(1,)])
        await held.close()
        self.assertEqual(pool.connection_count, 0)

    async def test_cancelled_close_finishes_release_then_reraises(self):
        async with aiosqlite.ReadSessionPool(self.db, max_connections=1) as pool:
            session = await pool.acquire("page")
            original_release = pool._release
            started = asyncio.Event()
            finished = asyncio.Event()

            async def slow_release(core):
                started.set()
                await asyncio.sleep(0.05)
                await original_release(core)
                finished.set()

            pool._release = slow_release  # type: ignore[method-assign]
            closer = asyncio.create_task(session.close())
            await started.wait()
            closer.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await closer

            await asyncio.wait_for(finished.wait(), timeout=1)
            self.assertTrue(session.closed)
            self.assertEqual(pool.active_sessions, 0)
            self.assertEqual(pool.idle_connections, 1)

    async def test_pool_close_during_release_does_not_leave_idle_connection(self):
        pool = aiosqlite.ReadSessionPool(self.db, max_connections=1)
        session = await pool.acquire("page")
        started = asyncio.Event()
        proceed = asyncio.Event()
        original_rollback = read_session_module._rollback_quietly

        async def slow_rollback(connection):
            started.set()
            await proceed.wait()
            return await original_rollback(connection)

        with patch.object(read_session_module, "_rollback_quietly", slow_rollback):
            closer = asyncio.create_task(session.close())
            await started.wait()
            self.assertIsNone(await pool.close())
            proceed.set()
            await closer

        self.assertTrue(session.closed)
        self.assertEqual(pool.connection_count, 0)
        self.assertEqual(pool.idle_connections, 0)

    async def test_rejects_memory_and_non_wal_databases(self):
        with self.assertRaises(aiosqlite.ReadSessionUnsupportedError):
            aiosqlite.ReadSessionPool(":memory:")

        with self.assertRaises(aiosqlite.ReadSessionUnsupportedError) as caught:
            aiosqlite.ReadSessionPool(self.db, max_connections=10, parallel_reads=True)
        self.assertIn("parallel", str(caught.exception))

        non_wal = Path(self.db.parent) / "non_wal.db"
        async with aiosqlite.connect(non_wal) as writer:
            await writer.execute("CREATE TABLE dashboard (version INTEGER)")
            await writer.commit()
            async with aiosqlite.ReadSessionPool(non_wal, max_connections=1) as pool:
                with self.assertRaises(aiosqlite.ReadSessionUnsupportedError) as caught:
                    await pool.acquire("page")
                self.assertIn("journal_mode", str(caught.exception))

    async def test_read_sessions_are_query_only(self):
        async with aiosqlite.ReadSessionPool(self.db, max_connections=1) as pool:
            session = await pool.acquire("page")
            with self.assertRaises(sqlite3.OperationalError):
                await session.execute("UPDATE dashboard SET version = 99")
            self.assertEqual(
                await session.fetchall("SELECT version FROM dashboard"), [(1,)]
            )
            await session.close()
