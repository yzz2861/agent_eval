# Copyright Amethyst Reese
# Licensed under the MIT license

import sqlite3
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import IsolatedAsyncioTestCase
from unittest.mock import patch

import aiosqlite
from aiosqlite.pool import Pool, PoolClosedError, StaleCursorError, soundex

from .helpers import setup_logger


class SoundexTest(IsolatedAsyncioTestCase):
    def test_soundex_codes(self):
        self.assertEqual(soundex("Robert"), "R163")
        self.assertEqual(soundex("Rupert"), "R163")
        self.assertEqual(soundex("Ashcraft"), "A261")
        self.assertEqual(soundex("Lee"), "L000")
        self.assertIsNone(soundex(None))
        self.assertEqual(soundex("!!!"), "")


class PoolTest(IsolatedAsyncioTestCase):
    @classmethod
    def setUpClass(cls):
        setup_logger()

    def setUp(self):
        td = TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.db = Path(td.name).resolve() / "test.db"

    async def asyncSetUp(self):
        self.pool = Pool(self.db, size=2)
        await self.pool.open()
        self.addAsyncCleanup(self.pool.close)

    async def test_initialized_connections(self):
        async with self.pool.acquire() as lease:
            cursor = await lease.execute(
                "select soundex('Robert') = soundex('Rupert') as alike"
            )
            row = await cursor.fetchone()
            self.assertIsInstance(row, sqlite3.Row)
            self.assertEqual(row["alike"], 1)

            cursor = await lease.execute("pragma foreign_keys")
            row = await cursor.fetchone()
            self.assertEqual(row[0], 1)

    async def test_reopen_restores_initialization_after_file_swap(self):
        async with self.pool.acquire() as lease:
            await lease.execute("create table notes (body text)")
            await lease.execute("insert into notes values ('old')")
            await lease.commit()

        # the device swaps the file out from under the pool
        replacement = self.db.parent / "replacement.db"
        async with aiosqlite.connect(replacement) as db:
            await db.execute("create table notes (body text)")
            await db.execute("insert into notes values ('new')")
            await db.commit()
        replacement.replace(self.db)

        await self.pool.reopen()

        async with self.pool.acquire() as lease:
            cursor = await lease.execute("select body from notes")
            row = await cursor.fetchone()
            self.assertEqual(row["body"], "new")

            cursor = await lease.execute("select soundex('Robert') as code")
            row = await cursor.fetchone()
            self.assertEqual(row["code"], "R163")

            cursor = await lease.execute("pragma foreign_keys")
            row = await cursor.fetchone()
            self.assertEqual(row[0], 1)

    async def test_stale_cursor_after_reopen(self):
        async with self.pool.acquire() as lease:
            cursor = await lease.cursor()
            await cursor.execute("select 1")
            self.assertEqual((await cursor.fetchone())[0], 1)

            await self.pool.reopen()

            with self.assertRaises(StaleCursorError):
                await cursor.execute("select 1")
            with self.assertRaises(StaleCursorError):
                await cursor.fetchall()
            with self.assertRaises(StaleCursorError):
                await lease.execute("select 1")
            with self.assertRaises(StaleCursorError):
                _ = lease.connection

        # the stale lease was not returned to the pool; fresh leases work
        async with self.pool.acquire() as lease:
            cursor = await lease.execute("select 2")
            self.assertEqual((await cursor.fetchone())[0], 2)

    async def test_failed_reopen_hides_half_initialized_handles(self):
        async def fail_register(self, *args, **kwargs):
            raise RuntimeError("boom")

        with patch.object(aiosqlite.Connection, "create_function", fail_register):
            with self.assertRaises(RuntimeError):
                await self.pool.reopen()

        # no half-initialized handle can be borrowed
        with self.assertRaises(PoolClosedError):
            async with self.pool.acquire():
                pass
        self.assertEqual(self.pool._connections, [])

        # an explicit reopen recovers the pool
        await self.pool.reopen()
        async with self.pool.acquire() as lease:
            cursor = await lease.execute("select soundex('Robert') as code")
            row = await cursor.fetchone()
            self.assertEqual(row["code"], "R163")

    async def test_transactions_are_callers_responsibility(self):
        async with self.pool.acquire() as lease:
            await lease.execute("create table notes (body text)")
            await lease.commit()

        async with self.pool.acquire() as lease:
            await lease.execute("insert into notes values ('pending')")
            self.assertTrue(lease.in_transaction)
            # the caller explicitly disposes of the open transaction
            await lease.rollback()
            self.assertFalse(lease.in_transaction)

        async with self.pool.acquire() as lease:
            cursor = await lease.execute("select count(*) from notes")
            row = await cursor.fetchone()
            self.assertEqual(row[0], 0)

    async def test_acquire_requires_open_pool(self):
        pool = Pool(self.db)
        with self.assertRaises(PoolClosedError):
            async with pool.acquire():
                pass
