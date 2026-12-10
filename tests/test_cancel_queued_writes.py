"""Scenario regressions for cancellation-safe queued writes.

Encodes the measurement-point duplicate-ingestion acceptance criteria:

* a write cancelled before the worker starts it never executes, so it is
  absent from the next commit and after reopening the database;
* a write that already started reaches a verifiable terminal state
  (completed and durable, or explicitly rolled back);
* with a blocked head operation, 25 cancelled pending writes are dropped
  cheaply and the following successful commit returns within 50 ms.
"""

from __future__ import annotations

import asyncio
import sqlite3
import threading
import time
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

import aiosqlite


CANCELLED_COUNT = 25
COMMIT_LIMIT_SECONDS = 0.05


class CancellationQueueTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self._tempdir = TemporaryDirectory()
        self.addCleanup(self._tempdir.cleanup)
        self.db_path = Path(self._tempdir.name) / "measurements.db"
        self.db: aiosqlite.Connection = await aiosqlite.connect(self.db_path)
        await self.db.execute(
            "CREATE TABLE measurements ("
            "id INTEGER PRIMARY KEY AUTOINCREMENT, "
            "point TEXT NOT NULL UNIQUE, "
            "note TEXT)"
        )
        await self.db.commit()

    async def asyncTearDown(self) -> None:
        if self.db is not None:
            await self.db.close()

    async def _points(self, db: aiosqlite.Connection | None = None) -> list[str]:
        connection = db or self.db
        async with connection.execute(
            "SELECT point FROM measurements ORDER BY id"
        ) as cursor:
            return [row[0] for row in await cursor.fetchall()]

    @staticmethod
    def _barrier():
        entered = threading.Event()
        release = threading.Event()

        def blocked() -> str:
            entered.set()
            if not release.wait(10):
                raise RuntimeError("barrier release timed out")
            return "barrier-ok"

        return entered, release, blocked

    async def _cancel_queued_inserts(
        self, count: int, *, via_context_manager: bool = False
    ) -> None:
        tasks = []
        for index in range(count):
            point = f"cancel-{index}"

            if via_context_manager:

                async def write_one(point: str = point):
                    async with self.db.execute(
                        "INSERT INTO measurements(point) VALUES (?)", (point,)
                    ) as cursor:
                        return cursor.lastrowid

            else:

                async def write_one(point: str = point):
                    return await self.db.execute_insert(
                        "INSERT INTO measurements(point) VALUES (?)", (point,)
                    )

            tasks.append(asyncio.create_task(write_one()))

        # Let every task enqueue its item behind the blocked head operation.
        await asyncio.sleep(0.2)

        for task in tasks:
            task.cancel()
        results = await asyncio.gather(*tasks, return_exceptions=True)
        self.assertTrue(
            all(isinstance(result, asyncio.CancelledError) for result in results),
            results,
        )

    async def test_25_cancelled_writes_absent_after_commit_and_reopen(self) -> None:
        entered, release, blocked = self._barrier()
        head = asyncio.create_task(self.db._execute(blocked))
        self.assertTrue(await asyncio.to_thread(entered.wait, 5))

        await self._cancel_queued_inserts(CANCELLED_COUNT)

        release.set()
        self.assertEqual(await head, "barrier-ok")

        start = time.perf_counter()
        async with self.db.execute(
            "INSERT INTO measurements(point, note) VALUES (?, ?)",
            ("real-1", "normal"),
        ) as cursor:
            real_id = cursor.lastrowid
        await self.db.commit()
        elapsed = time.perf_counter() - start

        self.assertLess(
            elapsed,
            COMMIT_LIMIT_SECONDS,
            f"next commit took {elapsed * 1000:.1f} ms",
        )
        self.assertEqual(real_id, 1)

        points = await self._points()
        self.assertEqual(points, ["real-1"])

        await self.db.close()
        self.db = None
        reopened = await aiosqlite.connect(self.db_path)
        try:
            self.assertEqual(await self._points(reopened), ["real-1"])
        finally:
            await reopened.close()

    async def test_cancellation_through_context_manager_path(self) -> None:
        entered, release, blocked = self._barrier()
        head = asyncio.create_task(self.db._execute(blocked))
        await asyncio.to_thread(entered.wait, 5)

        await self._cancel_queued_inserts(8, via_context_manager=True)

        release.set()
        await head

        async with self.db.execute(
            "INSERT INTO measurements(point) VALUES (?)", ("cm-real",)
        ):
            pass
        await self.db.commit()

        self.assertEqual(await self._points(), ["cm-real"])

    async def test_repeated_rounds_do_not_resurrect_cancelled_records(self) -> None:
        for round_index in range(3):
            entered, release, blocked = self._barrier()
            head = asyncio.create_task(self.db._execute(blocked))
            await asyncio.to_thread(entered.wait, 5)

            await self._cancel_queued_inserts(CANCELLED_COUNT)

            release.set()
            await head

            point = f"round-{round_index}"
            async with self.db.execute(
                "INSERT INTO measurements(point) VALUES (?)", (point,)
            ):
                pass
            await self.db.commit()

            self.assertEqual(
                await self._points(),
                [f"round-{index}" for index in range(round_index + 1)],
            )

        await self.db.close()
        self.db = None
        reopened = await aiosqlite.connect(self.db_path)
        try:
            self.assertEqual(
                await self._points(reopened),
                [f"round-{index}" for index in range(3)],
            )
        finally:
            await reopened.close()

    async def test_blocked_by_sqlite_write_lock_keeps_cancelled_out(self) -> None:
        locker = sqlite3.connect(str(self.db_path), timeout=5)
        try:
            locker.execute("BEGIN IMMEDIATE")

            async def blocked_insert() -> None:
                async with self.db.execute(
                    "INSERT INTO measurements(point) VALUES (?)", ("lock-head",)
                ):
                    pass

            head = asyncio.create_task(blocked_insert())
            # The worker is now blocked inside SQLite waiting for the lock.
            await asyncio.sleep(0.3)

            await self._cancel_queued_inserts(CANCELLED_COUNT)

            locker.rollback()
            await head

            async with self.db.execute(
                "INSERT INTO measurements(point) VALUES (?)", ("lock-real",)
            ):
                pass
            await self.db.commit()

            self.assertEqual(sorted(await self._points()), ["lock-head", "lock-real"])
        finally:
            locker.close()

    async def test_started_write_completes_and_remains_verifiable(self) -> None:
        entered = threading.Event()
        proceed = threading.Event()

        def started_write() -> int:
            entered.set()
            if not proceed.wait(10):
                raise RuntimeError("proceed timed out")
            cursor = self.db._conn.execute(
                "INSERT INTO measurements(point) VALUES (?)", ("started-done",)
            )
            cursor.execute("SELECT last_insert_rowid()")
            return cursor.fetchone()[0]

        task = asyncio.create_task(self.db._execute(started_write))
        await asyncio.to_thread(entered.wait, 5)

        task.cancel()
        await asyncio.sleep(0.05)  # let cancellation reach the claimed item
        proceed.set()

        outcome = await asyncio.gather(task, return_exceptions=True)
        self.assertIsInstance(outcome[0], asyncio.CancelledError)

        # FIFO marker: returning proves the already-started write finished.
        self.assertEqual(await self.db._execute(lambda: "drained"), "drained")

        self.assertIn("started-done", await self._points())
        await self.db.commit()

        await self.db.close()
        self.db = None
        reopened = await aiosqlite.connect(self.db_path)
        try:
            self.assertIn("started-done", await self._points(reopened))
        finally:
            await reopened.close()

    async def test_started_write_can_be_rolled_back(self) -> None:
        entered = threading.Event()
        proceed = threading.Event()

        def started_write() -> str:
            entered.set()
            if not proceed.wait(10):
                raise RuntimeError("proceed timed out")
            self.db._conn.execute(
                "INSERT INTO measurements(point) VALUES (?)",
                ("started-rollback",),
            )
            return "written"

        task = asyncio.create_task(self.db._execute(started_write))
        await asyncio.to_thread(entered.wait, 5)

        task.cancel()
        await asyncio.sleep(0.05)
        proceed.set()
        await asyncio.gather(task, return_exceptions=True)
        await self.db._execute(lambda: "drained")

        await self.db.rollback()
        self.assertEqual(await self._points(), [])

        async with self.db.execute(
            "INSERT INTO measurements(point) VALUES (?)", ("after-rollback",)
        ):
            pass
        await self.db.commit()

        self.assertEqual(await self._points(), ["after-rollback"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
