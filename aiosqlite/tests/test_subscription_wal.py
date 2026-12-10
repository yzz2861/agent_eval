import asyncio
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path

import aiosqlite


QUERY = "SELECT id, value FROM readings ORDER BY id"


def raw_connection(path: Path) -> sqlite3.Connection:
    return sqlite3.connect(str(path), timeout=0.05, isolation_level=None)


def seed_database(path: Path, rows: int = 128) -> None:
    db = raw_connection(path)
    try:
        db.execute("PRAGMA journal_mode=WAL")
        db.execute(
            "CREATE TABLE readings (id INTEGER PRIMARY KEY, value BLOB NOT NULL)"
        )
        db.executemany(
            "INSERT INTO readings(id, value) VALUES (?, ?)",
            ((row_id, b"x" * 16) for row_id in range(rows)),
        )
    finally:
        db.close()


def apply_updates(path: Path, count: int) -> None:
    db = raw_connection(path)
    try:
        db.execute("PRAGMA wal_autocheckpoint=0")
        for index in range(count):
            db.execute(
                "UPDATE readings SET value = ? WHERE id = ?",
                (bytes((index % 256,)), index),
            )
    finally:
        db.close()


def wal_size(path: Path) -> int:
    wal_path = Path(str(path) + "-wal")
    return wal_path.stat().st_size if wal_path.exists() else 0


def truncate_checkpoint(db: sqlite3.Connection) -> tuple[int, int, int]:
    return db.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()


class SubscriptionWalTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self.temporary_directory = tempfile.TemporaryDirectory(
            dir=os.environ.get("TMPDIR")
        )
        self.path = Path(self.temporary_directory.name) / "readings.db"
        seed_database(self.path)

    async def asyncTearDown(self) -> None:
        self.temporary_directory.cleanup()

    async def test_first_row_break_and_explicit_close_releases_checkpoint(self):
        for update_count in (4, 75):
            with self.subTest(update_count=update_count):
                path = (
                    Path(self.temporary_directory.name) / f"readings-{update_count}.db"
                )
                seed_database(path)
                page_db = await aiosqlite.connect(path, iter_chunk_size=12)
                checkpoint_db = raw_connection(path)
                try:
                    pragma_cursor = await page_db.execute("PRAGMA wal_autocheckpoint=0")
                    await pragma_cursor.close()

                    cursor = await page_db.execute(QUERY)
                    async for row in cursor:
                        self.assertEqual(row[0], 0)
                        break

                    checkpoint_db.execute("PRAGMA wal_autocheckpoint=0")
                    apply_updates(path, update_count)

                    held = truncate_checkpoint(checkpoint_db)
                    self.assertEqual(held[0], 1)
                    self.assertGreater(wal_size(path), 0)

                    await cursor.close()
                    freed = truncate_checkpoint(checkpoint_db)
                    self.assertEqual(freed, (0, 0, 0))
                    self.assertEqual(wal_size(path), 0)

                    count_cursor = await page_db.execute(
                        "SELECT COUNT(*) FROM readings"
                    )
                    count_row = await count_cursor.fetchone()
                    self.assertEqual(count_row[0], 128)
                finally:
                    checkpoint_db.close()
                    await page_db.close()

    async def test_async_context_first_row_break_releases_checkpoint(self):
        path = self.path
        page_db = await aiosqlite.connect(path, iter_chunk_size=12)
        checkpoint_db = raw_connection(path)
        try:
            async with page_db.execute(QUERY) as cursor:
                async for row in cursor:
                    self.assertEqual(row[0], 0)
                    break

            checkpoint_db.execute("PRAGMA wal_autocheckpoint=0")
            apply_updates(path, 75)
            freed = truncate_checkpoint(checkpoint_db)
            self.assertEqual(freed, (0, 0, 0))
            self.assertEqual(wal_size(path), 0)
        finally:
            checkpoint_db.close()
            await page_db.close()

    async def test_iterator_aclose_releases_abandoned_cursor(self):
        page_db = await aiosqlite.connect(self.path, iter_chunk_size=12)
        checkpoint_db = raw_connection(self.path)
        try:
            cursor = await page_db.execute(QUERY)
            iterator = cursor.__aiter__()
            first = await iterator.__anext__()
            self.assertEqual(first[0], 0)

            checkpoint_db.execute("PRAGMA wal_autocheckpoint=0")
            apply_updates(self.path, 75)
            held = truncate_checkpoint(checkpoint_db)
            self.assertEqual(held[0], 1)
            self.assertGreater(wal_size(self.path), 0)

            await iterator.aclose()
            freed = truncate_checkpoint(checkpoint_db)
            self.assertEqual(freed, (0, 0, 0))
            self.assertEqual(wal_size(self.path), 0)
        finally:
            checkpoint_db.close()
            await page_db.close()

    async def test_subscription_close_is_idempotent_and_releases_snapshot(self):
        page_db = await aiosqlite.connect(self.path, iter_chunk_size=12)
        checkpoint_db = raw_connection(self.path)
        try:
            subscription = await page_db.subscribe(QUERY, chunk_size=12)
            first = await subscription.fetchone()
            self.assertEqual(first[0], 0)

            checkpoint_db.execute("PRAGMA wal_autocheckpoint=0")
            apply_updates(self.path, 75)
            held = truncate_checkpoint(checkpoint_db)
            self.assertEqual(held[0], 1)

            await subscription.aclose()
            self.assertTrue(subscription.closed)
            await subscription.aclose()

            freed = truncate_checkpoint(checkpoint_db)
            self.assertEqual(freed, (0, 0, 0))
            self.assertEqual(wal_size(self.path), 0)
        finally:
            checkpoint_db.close()
            await page_db.close()

    async def test_subscription_context_factory_closes(self):
        page_db = await aiosqlite.connect(self.path, iter_chunk_size=12)
        checkpoint_db = raw_connection(self.path)
        try:
            async with page_db.subscribe(QUERY, chunk_size=12) as subscription:
                first = await subscription.fetchone()
                self.assertEqual(first[0], 0)
                self.assertFalse(subscription.closed)

                checkpoint_db.execute("PRAGMA wal_autocheckpoint=0")
                apply_updates(self.path, 75)
                held = truncate_checkpoint(checkpoint_db)
                self.assertEqual(held[0], 1)

            self.assertTrue(subscription.closed)
            freed = truncate_checkpoint(checkpoint_db)
            self.assertEqual(freed, (0, 0, 0))
            self.assertEqual(wal_size(self.path), 0)
        finally:
            checkpoint_db.close()
            await page_db.close()

    async def test_cancelled_subscription_releases_snapshot(self):
        page_db = await aiosqlite.connect(self.path, iter_chunk_size=12)
        checkpoint_db = raw_connection(self.path)
        subscription = await page_db.subscribe(QUERY, chunk_size=1)
        started = asyncio.Event()

        async def consume() -> None:
            async with subscription:
                first = await subscription.fetchone()
                self.assertEqual(first[0], 0)
                started.set()
                await asyncio.Event().wait()

        consumer = asyncio.create_task(consume())
        await started.wait()

        try:
            checkpoint_db.execute("PRAGMA wal_autocheckpoint=0")
            apply_updates(self.path, 75)
            held = truncate_checkpoint(checkpoint_db)
            self.assertEqual(held[0], 1)

            consumer.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await consumer

            self.assertTrue(subscription.closed)
            freed = truncate_checkpoint(checkpoint_db)
            self.assertEqual(freed, (0, 0, 0))
            self.assertEqual(wal_size(self.path), 0)
        finally:
            checkpoint_db.close()
            await page_db.close()

    async def test_read_error_closes_subscription(self):
        page_db = await aiosqlite.connect(self.path, iter_chunk_size=12)
        checkpoint_db = raw_connection(self.path)
        state = {"fail": False}

        def maybe_fail() -> int:
            if state["fail"]:
                raise sqlite3.OperationalError("simulated read failure")
            return 0

        await page_db.create_function("maybe_fail", 0, maybe_fail)
        subscription = await page_db.subscribe(
            "SELECT id, maybe_fail() FROM readings ORDER BY id",
            chunk_size=1,
        )
        checkpoint_db.execute("PRAGMA wal_autocheckpoint=0")
        try:
            first = await subscription.fetchone()
            self.assertEqual(first[0], 0)

            state["fail"] = True

            with self.assertRaises(sqlite3.Error):
                await subscription.fetchone()
            self.assertTrue(subscription.closed)

            apply_updates(self.path, 75)
            freed = truncate_checkpoint(checkpoint_db)
            self.assertEqual(freed, (0, 0, 0))
            self.assertEqual(wal_size(self.path), 0)
        finally:
            checkpoint_db.close()
            await page_db.close()

    async def test_active_independent_reader_keeps_original_view(self):
        page_db = await aiosqlite.connect(self.path)
        independent_db = await aiosqlite.connect(self.path)
        checkpoint_db = raw_connection(self.path)
        try:
            page_subscription = await page_db.subscribe(QUERY, chunk_size=12)
            page_first = await page_subscription.fetchone()
            self.assertEqual(page_first[0], 0)

            independent_cursor = await independent_db.execute(QUERY)
            independent_first = await independent_cursor.fetchone()
            self.assertEqual(independent_first[0], 0)

            checkpoint_db.execute("PRAGMA wal_autocheckpoint=0")
            apply_updates(self.path, 75)
            held = truncate_checkpoint(checkpoint_db)
            self.assertEqual(held[0], 1)

            await page_subscription.aclose()
            blocked_by_independent_reader = truncate_checkpoint(checkpoint_db)
            self.assertEqual(blocked_by_independent_reader[0], 1)
            self.assertGreater(wal_size(self.path), 0)

            remaining = await independent_cursor.fetchall()
            self.assertEqual(len(remaining), 127)
            self.assertTrue(all(row[1] == b"x" * 16 for row in remaining))

            await independent_cursor.close()
            freed = truncate_checkpoint(checkpoint_db)
            self.assertEqual(freed, (0, 0, 0))
            self.assertEqual(wal_size(self.path), 0)
        finally:
            checkpoint_db.close()
            await independent_db.close()
            await page_db.close()

    async def test_drained_independent_reader_remains_open_after_truncate(self):
        independent_db = await aiosqlite.connect(self.path)
        page_db = await aiosqlite.connect(self.path)
        checkpoint_db = raw_connection(self.path)
        try:
            independent_cursor = await independent_db.execute(QUERY)
            independent_snapshot = await independent_cursor.fetchall()
            self.assertEqual(len(independent_snapshot), 128)

            page_subscription = await page_db.subscribe(QUERY, chunk_size=12)
            page_first = await page_subscription.fetchone()
            self.assertEqual(page_first[0], 0)

            checkpoint_db.execute("PRAGMA wal_autocheckpoint=0")
            apply_updates(self.path, 75)
            held = truncate_checkpoint(checkpoint_db)
            self.assertEqual(held[0], 1)

            await page_subscription.aclose()
            freed = truncate_checkpoint(checkpoint_db)
            self.assertEqual(freed, (0, 0, 0))
            self.assertEqual(wal_size(self.path), 0)

            self.assertTrue(all(row[1] == b"x" * 16 for row in independent_snapshot))
            self.assertIsNotNone(independent_db._connection)

            await independent_cursor.close()
        finally:
            checkpoint_db.close()
            await independent_db.close()
            await page_db.close()


if __name__ == "__main__":
    unittest.main()
