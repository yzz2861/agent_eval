# Copyright Amethyst Reese
# Licensed under the MIT license

from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import IsolatedAsyncioTestCase

import aiosqlite

from .helpers import setup_logger


class OutboxTest(IsolatedAsyncioTestCase):
    @classmethod
    def setUpClass(cls):
        setup_logger()

    def setUp(self):
        td = TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.db = Path(td.name).resolve() / "outbox.db"

    async def connect(self):
        return await aiosqlite.connect(self.db)

    async def test_rollback_then_reopen_only_delivers_committed_messages(self):
        writer = await self.connect()
        outbox = await aiosqlite.Outbox.create(writer)
        await writer.execute(
            "CREATE TABLE invoices (id INTEGER PRIMARY KEY, amount REAL NOT NULL)"
        )
        await writer.commit()

        await writer.execute("BEGIN IMMEDIATE")
        with self.assertRaises(RuntimeError):
            async with outbox.savepoint() as savepoint:
                await writer.execute("INSERT INTO invoices VALUES (1, 12.50)")
                await savepoint.publish(
                    "invoice.created", {"invoice_id": 1, "amount": 12.50}
                )
                raise RuntimeError("simulated crash in the middle")
        await writer.rollback()
        await writer.close()

        writer = await self.connect()
        reader = await self.connect()
        writer_outbox = await aiosqlite.Outbox.create(writer)
        reader_outbox = await aiosqlite.Outbox.create(reader)

        self.assertEqual(await reader_outbox.read("billing"), [])
        async with reader.execute("SELECT id FROM invoices") as cursor:
            self.assertEqual(await cursor.fetchall(), [])

        await writer.execute("BEGIN IMMEDIATE")
        async with writer_outbox.savepoint() as savepoint:
            await writer.execute("INSERT INTO invoices VALUES (2, 30.00)")
            message = await savepoint.publish(
                "invoice.created", {"invoice_id": 2, "amount": 30.00}, key="2"
            )
        await writer.commit()

        batch = await reader_outbox.read("billing")
        self.assertEqual(len(batch), 1)
        self.assertEqual(batch[0].id, message.id)
        self.assertEqual(batch[0].payload, {"invoice_id": 2, "amount": 30.00})
        self.assertEqual(batch[0].key, "2")

        await writer.close()
        await reader.close()

    async def test_second_connection_does_not_see_uncommitted_message(self):
        writer = await self.connect()
        reader = await self.connect()
        writer_outbox = await aiosqlite.Outbox.create(writer)
        reader_outbox = await aiosqlite.Outbox.create(reader)

        await writer.execute("BEGIN IMMEDIATE")
        async with writer_outbox.savepoint() as savepoint:
            await savepoint.publish("invoice.created", {"invoice_id": 3})
        self.assertEqual(await reader_outbox.read("notifier"), [])

        await writer.commit()
        batch = await reader_outbox.read("notifier")
        self.assertEqual([message.payload for message in batch], [{"invoice_id": 3}])

        await writer.close()
        await reader.close()

    async def test_two_subscribers_stop_at_independent_idempotent_positions(self):
        writer = await self.connect()
        reader = await self.connect()
        outbox = await aiosqlite.Outbox.create(writer)
        reader_outbox = await aiosqlite.Outbox.create(reader)

        await writer.execute("BEGIN IMMEDIATE")
        async with outbox.savepoint() as savepoint:
            for i in range(1, 5):
                await savepoint.publish("invoice.created", {"invoice_id": i})
        await writer.commit()

        subscriber_a = outbox.subscriber("billing-a", limit=2)
        subscriber_b = reader_outbox.subscriber("billing-b", limit=1)

        first_a = await subscriber_a.read()
        self.assertEqual([message.payload["invoice_id"] for message in first_a], [1, 2])
        self.assertEqual(await first_a.ack(), 2)
        self.assertEqual(await first_a.ack(), 2)
        self.assertEqual(await outbox.ack("billing-a", 1), 2)

        first_b = await subscriber_b.read()
        self.assertEqual([message.payload["invoice_id"] for message in first_b], [1])
        self.assertEqual(await subscriber_b.ack(), 1)
        self.assertEqual(await subscriber_b.ack(), 1)

        self.assertEqual(await subscriber_a.position(), 2)
        self.assertEqual(await subscriber_b.position(), 1)

        second_a = await subscriber_a.read()
        self.assertEqual(
            [message.payload["invoice_id"] for message in second_a], [3, 4]
        )
        self.assertEqual(await second_a.ack(), 4)
        self.assertEqual(await subscriber_a.ack(second_a), 4)

        rest_b = await subscriber_b.read(limit=2)
        self.assertEqual([message.payload["invoice_id"] for message in rest_b], [2, 3])
        self.assertEqual(await rest_b.ack(), 3)
        last_b = await subscriber_b.read()
        self.assertEqual([message.payload["invoice_id"] for message in last_b], [4])
        self.assertEqual(await last_b.ack(), 4)

        self.assertEqual(await subscriber_a.position(), 4)
        self.assertEqual(await subscriber_b.position(), 4)
        self.assertEqual(await reader_outbox.ack("billing-b", 2), 4)

        await writer.close()
        await reader.close()

        writer = await self.connect()
        reader = await self.connect()
        reopened = await aiosqlite.Outbox.create(reader)
        self.assertEqual(await reopened.position("billing-a"), 4)
        self.assertEqual(await reopened.position("billing-b"), 4)
        await writer.close()
        await reader.close()

    async def test_position_can_be_replayed_from_an_explicit_offset(self):
        writer = await self.connect()
        outbox = await aiosqlite.Outbox.create(writer)
        subscriber = outbox.subscriber("replay")

        await outbox.publish("invoice.created", {"invoice_id": 1})
        await writer.commit()
        await outbox.ack("replay", 1)

        await outbox.reset("replay", 0)
        batch = await subscriber.read()
        self.assertEqual([message.payload["invoice_id"] for message in batch], [1])
        await batch.ack()

        await writer.close()
