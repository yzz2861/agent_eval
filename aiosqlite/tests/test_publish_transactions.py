# Copyright Amethyst Reese
# Licensed under the MIT license

import asyncio
import contextlib
import sqlite3
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import IsolatedAsyncioTestCase

import aiosqlite
from aiosqlite.publish import PUBLICATION_SCHEMA, PublishService
from aiosqlite.transactions import (
    ConnectionStatus,
    RetryPolicy,
    RunStatus,
    Stage,
    TransactionExecutor,
    VirtualClock,
    aiosqlite_connection_factory,
    savepoint,
)


class TwoConflictClock(VirtualClock):
    """Advance virtual time and release the peer lock at each retry boundary."""

    def __init__(self, peer: aiosqlite.Connection) -> None:
        super().__init__(hook=self._release_peer_lock)
        self.peer = peer

    async def _release_peer_lock(self, sleep_count: int, delay: float) -> None:
        if sleep_count == 1:
            # The peer held BEGIN IMMEDIATE and blocked the publisher's BEGIN.
            await self.peer.execute("COMMIT")
        elif sleep_count == 2:
            # The peer held a read lock and blocked the publisher's COMMIT.
            await self.peer.execute("ROLLBACK")


class BlockingClock:
    """Clock that stays in retry sleep until the test cancels the run."""

    def __init__(self) -> None:
        self.entered = asyncio.Event()
        self.release = asyncio.Event()
        self.delays: list[float] = []

    def now(self) -> float:
        return 100.0

    async def sleep(self, delay: float) -> None:
        self.delays.append(delay)
        self.entered.set()
        await self.release.wait()


class PublishTransactionTests(IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        self.temporary_directory = TemporaryDirectory()
        self.addCleanup(self.temporary_directory.cleanup)
        self.database = Path(self.temporary_directory.name).resolve() / "publish.db"

    async def test_two_real_lock_conflicts_commit_retry_keeps_generation_once(
        self,
    ) -> None:
        peer = await aiosqlite.connect(
            self.database,
            isolation_level=None,
            timeout=0,
        )
        self.addAsyncCleanup(peer.close)

        await peer.execute(PUBLICATION_SCHEMA)
        # Conflict one: the peer already owns the write lock.
        await peer.execute("BEGIN IMMEDIATE")

        generator_calls = 0

        async def content_provider(publish_id: str):
            nonlocal generator_calls
            generator_calls += 1
            await asyncio.sleep(0)
            return {
                "title": f"发布标题 {publish_id}",
                "body": f"已经完成的内容生成 {publish_id}",
                "generated_at": 20261206.0,
            }

        publisher_connections: list[aiosqlite.Connection] = []

        def connection_factory() -> aiosqlite.Connection:
            connection = aiosqlite.connect(
                self.database,
                isolation_level=None,
                timeout=0,
            )
            publisher_connections.append(connection)
            return connection

        clock = TwoConflictClock(peer)
        policy = RetryPolicy(initial_delay=0.01, max_commit_retries=3)
        executor = TransactionExecutor(
            connection_factory=connection_factory,
            clock=clock,
            policy=policy,
            name="publish-acceptance",
        )
        service = PublishService(executor, content_provider, clock=clock)

        async def prepare_and_arm_commit_conflict(context):
            publication = await service.prepare("pub-001", context)

            # Conflict two: the second local connection holds a shared lock.
            await peer.execute("BEGIN")
            cursor = await peer.execute(
                "SELECT id FROM publications WHERE id = ?",
                ("pub-001",),
            )
            await cursor.fetchone()
            await cursor.close()
            return publication

        handle = executor.submit(prepare_and_arm_commit_conflict)
        outcome = await handle.wait(timeout=10)
        with contextlib.suppress(asyncio.CancelledError):
            await handle.join()

        snapshot = outcome.snapshot
        self.assertEqual(
            snapshot.status,
            RunStatus.SUCCEEDED,
            msg=snapshot.error,
        )
        self.assertIsNone(outcome.error)
        self.assertEqual(len(publisher_connections), 1)
        self.assertEqual(snapshot.connection_generations, 1)
        self.assertEqual(snapshot.transaction_attempts, 2)
        self.assertEqual(snapshot.prepare_calls, 1)
        self.assertEqual(snapshot.commit_attempts, 2)
        self.assertEqual(snapshot.lock_conflicts, 2)
        self.assertEqual(
            [event.stage for event in snapshot.retries],
            [Stage.BEGIN_IMMEDIATE, Stage.COMMIT],
        )
        self.assertEqual([event.attempt for event in snapshot.retries], [1, 1])
        self.assertEqual(clock.sleep_count, 2)
        self.assertEqual(clock.sleep_delays, [0.01, 0.01])
        self.assertEqual(clock.now(), 0.02)
        self.assertEqual(generator_calls, 1)
        self.assertEqual(service.generation_calls, 1)

        verifier = sqlite3.connect(self.database)
        try:
            row = verifier.execute(
                """
                SELECT id, title, body, status, revision, generated_at
                FROM publications WHERE id = ?
                """,
                ("pub-001",),
            ).fetchone()
        finally:
            verifier.close()

        self.assertEqual(
            row,
            (
                "pub-001",
                "发布标题 pub-001",
                "已经完成的内容生成 pub-001",
                "published",
                1,
                20261206.0,
            ),
        )

        async with peer.execute(
            """
            SELECT title, body, status, revision
            FROM publications WHERE id = ?
            """,
            ("pub-001",),
        ) as cursor:
            peer_row = await cursor.fetchone()
        self.assertEqual(
            peer_row,
            (
                "发布标题 pub-001",
                "已经完成的内容生成 pub-001",
                "published",
                1,
            ),
        )

    async def test_operation_exception_has_queryable_failed_terminal(self) -> None:
        async with aiosqlite.connect(
            self.database,
            isolation_level=None,
        ) as database:
            await database.execute(
                "CREATE TABLE items (id INTEGER PRIMARY KEY, note TEXT NOT NULL)"
            )

        executor = TransactionExecutor(
            database=self.database,
            clock=VirtualClock(),
        )
        prepare_calls = 0

        async def failing_prepare(context):
            nonlocal prepare_calls
            prepare_calls += 1
            await context.execute(
                "INSERT INTO items (note) VALUES (?)",
                ("partial write",),
            )
            raise RuntimeError("content action failed")

        handle = executor.submit(failing_prepare)
        outcome = await handle.wait(timeout=5)
        await handle.join()

        snapshot = outcome.snapshot
        self.assertEqual(snapshot.status, RunStatus.FAILED)
        self.assertIsInstance(outcome.error, RuntimeError)
        self.assertIsNotNone(snapshot.error)
        assert snapshot.error is not None
        self.assertEqual(snapshot.error.type_name, "RuntimeError")
        self.assertFalse(snapshot.error.retryable)
        self.assertEqual(prepare_calls, 1)
        self.assertTrue(handle.terminal)

        verifier = sqlite3.connect(self.database)
        try:
            count = verifier.execute("SELECT COUNT(*) FROM items").fetchone()[0]
        finally:
            verifier.close()
        self.assertEqual(count, 0)

        with self.assertRaisesRegex(RuntimeError, "content action failed"):
            await executor.run(failing_prepare)

    async def test_cancellation_has_queryable_cancelled_terminal(self) -> None:
        peer = await aiosqlite.connect(
            self.database,
            isolation_level=None,
            timeout=0,
        )
        self.addAsyncCleanup(peer.close)
        await peer.execute(
            "CREATE TABLE items (id INTEGER PRIMARY KEY, note TEXT NOT NULL)"
        )
        await peer.execute("BEGIN IMMEDIATE")

        clock = BlockingClock()
        executor = TransactionExecutor(
            connection_factory=aiosqlite_connection_factory(
                self.database,
                timeout=0,
            ),
            clock=clock,
            policy=RetryPolicy(initial_delay=0.01),
        )

        async def prepare(context):
            await context.execute(
                "INSERT INTO items (note) VALUES (?)",
                ("never committed",),
            )

        handle = executor.submit(prepare)
        try:
            await asyncio.wait_for(clock.entered.wait(), timeout=2)
            self.assertEqual(handle.stage, Stage.RETRY_WAIT)
            self.assertTrue(handle.cancel())

            outcome = await handle.wait(timeout=2)
            self.assertEqual(outcome.snapshot.status, RunStatus.CANCELLED)
            self.assertIsInstance(outcome.error, asyncio.CancelledError)
            self.assertTrue(handle.terminal)

            with contextlib.suppress(asyncio.CancelledError):
                await handle.join()
        finally:
            clock.release.set()

    async def test_connection_reopen_replays_action_without_regenerating_content(
        self,
    ) -> None:
        async with aiosqlite.connect(
            self.database,
            isolation_level=None,
        ) as setup_connection:
            await setup_connection.execute(PUBLICATION_SCHEMA)

        connections: list[aiosqlite.Connection] = []

        def connection_factory() -> aiosqlite.Connection:
            connection = aiosqlite.connect(
                self.database,
                isolation_level=None,
                timeout=0,
            )
            connections.append(connection)
            return connection

        clock = VirtualClock()
        executor = TransactionExecutor(
            connection_factory=connection_factory,
            clock=clock,
            policy=RetryPolicy(max_reconnects=1),
        )
        provider_calls = 0

        async def content_provider(publish_id: str):
            nonlocal provider_calls
            provider_calls += 1
            return {
                "title": "重开后的标题",
                "body": "重开后复用的正文",
                "generated_at": 7.0,
            }

        service = PublishService(executor, content_provider, clock=clock)
        closed_first_connection = False

        async def prepare_with_connection_failure(context):
            nonlocal closed_first_connection
            if not closed_first_connection:
                closed_first_connection = True
                await context.connection.close()
            return await service.prepare("pub-reopen", context)

        handle = executor.submit(prepare_with_connection_failure)
        outcome = await handle.wait(timeout=5)
        await handle.join()

        snapshot = outcome.snapshot
        self.assertEqual(
            snapshot.status,
            RunStatus.SUCCEEDED,
            msg=snapshot.error,
        )
        self.assertEqual(len(connections), 2)
        self.assertEqual(snapshot.connection_generations, 2)
        self.assertIn(
            ConnectionStatus.REOPENED,
            [event.status for event in snapshot.connection_events],
        )
        self.assertEqual(snapshot.prepare_calls, 2)
        self.assertEqual(provider_calls, 1)
        self.assertEqual(service.generation_calls, 1)
        self.assertIsNone(connections[0]._connection)
        self.assertIsNone(connections[1]._connection)

        verifier = sqlite3.connect(self.database)
        try:
            row = verifier.execute(
                "SELECT title, body, status, revision, generated_at "
                "FROM publications WHERE id = ?",
                ("pub-reopen",),
            ).fetchone()
        finally:
            verifier.close()
        self.assertEqual(
            row,
            ("重开后的标题", "重开后复用的正文", "published", 1, 7.0),
        )

    async def test_savepoint_rolls_back_failed_prepare(self) -> None:
        async with aiosqlite.connect(
            self.database,
            isolation_level=None,
        ) as database:
            await database.execute(
                "CREATE TABLE savepoint_items "
                "(id INTEGER PRIMARY KEY, note TEXT NOT NULL)"
            )
            await database.execute("BEGIN IMMEDIATE")

            with self.assertRaisesRegex(RuntimeError, "savepoint boom"):
                async with savepoint(database, "sp_demo"):
                    await database.execute(
                        "INSERT INTO savepoint_items (note) VALUES (?)",
                        ("undone",),
                    )
                    raise RuntimeError("savepoint boom")

            cursor = await database.execute("SELECT COUNT(*) FROM savepoint_items")
            self.assertEqual(await cursor.fetchone(), (0,))
            self.assertTrue(database.in_transaction)
            await database.commit()

        verifier = sqlite3.connect(self.database)
        try:
            count = verifier.execute("SELECT COUNT(*) FROM savepoint_items").fetchone()[
                0
            ]
        finally:
            verifier.close()
        self.assertEqual(count, 0)

    async def test_prepare_busy_is_retried_inside_savepoint(self) -> None:
        async with aiosqlite.connect(
            self.database,
            isolation_level=None,
        ) as database:
            await database.execute(
                "CREATE TABLE retry_items (id INTEGER PRIMARY KEY, note TEXT)"
            )

        executor = TransactionExecutor(
            database=self.database,
            clock=VirtualClock(),
            policy=RetryPolicy(),
        )
        prepare_calls = 0

        async def prepare(context):
            nonlocal prepare_calls
            prepare_calls += 1
            if prepare_calls == 1:
                raise sqlite3.OperationalError("database is locked")
            await context.execute(
                "INSERT INTO retry_items (note) VALUES (?)",
                ("recovered",),
            )
            return prepare_calls

        handle = executor.submit(prepare)
        outcome = await handle.wait(timeout=5)
        await handle.join()

        snapshot = outcome.snapshot
        self.assertEqual(snapshot.status, RunStatus.SUCCEEDED, msg=snapshot.error)
        self.assertEqual(prepare_calls, 2)
        self.assertEqual(snapshot.prepare_calls, 2)
        self.assertEqual(snapshot.transaction_attempts, 1)
        self.assertEqual(snapshot.commit_attempts, 1)
        self.assertEqual(snapshot.lock_conflicts, 1)
        self.assertEqual(snapshot.retries[0].stage, Stage.PREPARE)

        verifier = sqlite3.connect(self.database)
        try:
            rows = verifier.execute("SELECT note FROM retry_items").fetchall()
        finally:
            verifier.close()
        self.assertEqual(rows, [("recovered",)])
