# Copyright 2014-2021 The aiosmtpd Developers
# SPDX-License-Identifier: Apache-2.0

import asyncio

import pytest

from aiosmtpd.handlers import Sink
from aiosmtpd.smtp import (
    MissingSizePolicy,
    SMTP,
    StorageQuota,
)


class MemoryTransport:
    def __init__(self):
        self.written = []
        self.closed = False

    def write(self, data):
        self.written.append(data)

    def close(self):
        self.closed = True

    def is_closing(self):
        return self.closed

    def get_extra_info(self, name):
        if name == "peername":
            return ("127.0.0.1", 12345)
        return None


class RejectingRecipientHandler:
    async def handle_RCPT(self, server, session, envelope, address, rcpt_options):
        return "550 recipient rejected"


@pytest.fixture
def event_loop():
    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)
    yield loop
    loop.close()


@pytest.fixture
def protocol_factory(event_loop):
    def factory(quota=None):
        transport = MemoryTransport()
        protocol = SMTP(Sink(), loop=event_loop, storage_quota=quota)
        protocol.connection_made(transport)
        protocol.session.host_name = "example.com"
        protocol.session.extended_smtp = True

        async def drain():
            return None

        protocol._writer.drain = drain
        return protocol

    return factory


class TestStorageQuota:
    def test_rejects_invalid_quota_values(self):
        with pytest.raises(ValueError):
            StorageQuota(capacity=-1, default_size=1)
        with pytest.raises(ValueError):
            StorageQuota(capacity=10, default_size=-1)
        with pytest.raises(ValueError):
            StorageQuota(
                capacity=10,
                default_size=1,
                missing_size_strategy=-1,
            )

    def test_rejects_negative_custom_reservation(self):
        quota = StorageQuota(
            capacity=10,
            default_size=1,
            missing_size_strategy=lambda sender, options: -1,
        )
        with pytest.raises(ValueError):
            quota.create_reservation(None, "a@example.com", [])

    def test_duplicate_recipient_reserved_and_settled_once(
        self, event_loop, protocol_factory
    ):
        quota = StorageQuota(capacity=10, default_size=5)
        protocol = protocol_factory(quota)

        async def exercise():
            await protocol.smtp_MAIL("FROM:<a@example.com> SIZE=4")
            await protocol.smtp_RCPT("TO:<b@example.com>")
            await protocol.smtp_RCPT("TO:<b@example.com>")
            assert quota.reserved == 4
            protocol.envelope.original_content = b"body\r\n"
            await quota.settle(protocol.envelope.storage_reservation, 6)
            assert quota.used == 6

        event_loop.run_until_complete(exercise())

    def test_rset_releases_reservation(self, event_loop, protocol_factory):
        quota = StorageQuota(capacity=10, default_size=5)
        protocol = protocol_factory(quota)

        async def exercise():
            await protocol.smtp_MAIL("FROM:<a@example.com> SIZE=4")
            await protocol.smtp_RCPT("TO:<b@example.com>")
            assert quota.reserved == 4
            await protocol.smtp_RSET("")
            assert quota.reserved == 0

        event_loop.run_until_complete(exercise())

    def test_ehlo_releases_reservation(self, event_loop, protocol_factory):
        quota = StorageQuota(capacity=10, default_size=5)
        protocol = protocol_factory(quota)

        async def exercise():
            await protocol.smtp_MAIL("FROM:<a@example.com> SIZE=4")
            await protocol.smtp_RCPT("TO:<b@example.com>")
            await protocol.smtp_EHLO("new.example.com")
            assert quota.reserved == 0

        event_loop.run_until_complete(exercise())

    def test_connection_lost_releases_reservation(self, event_loop, protocol_factory):
        quota = StorageQuota(capacity=10, default_size=5)
        protocol = protocol_factory(quota)

        async def exercise():
            await protocol.smtp_MAIL("FROM:<a@example.com> SIZE=4")
            await protocol.smtp_RCPT("TO:<b@example.com>")
            protocol.connection_lost(None)
            assert quota.reserved == 0

        event_loop.run_until_complete(exercise())

    def test_missing_size_uses_configured_default(self, event_loop, protocol_factory):
        quota = StorageQuota(capacity=10, default_size=5)
        protocol = protocol_factory(quota)

        async def exercise():
            await protocol.smtp_MAIL("FROM:<a@example.com>")
            await protocol.smtp_RCPT("TO:<b@example.com>")
            assert quota.reserved == 5
            reservation = protocol.envelope.storage_reservation
            assert await quota.settle(reservation, 4)
            assert quota.used == 4

        event_loop.run_until_complete(exercise())

    def test_missing_size_can_be_rejected(self, event_loop, protocol_factory):
        quota = StorageQuota(
            capacity=10,
            default_size=5,
            missing_size_strategy=MissingSizePolicy.REJECT,
        )
        protocol = protocol_factory(quota)

        async def exercise():
            await protocol.smtp_MAIL("FROM:<a@example.com>")
            assert b"452" in protocol.transport.written[-1]
            assert protocol.envelope.storage_reservation is None

        event_loop.run_until_complete(exercise())

    def test_missing_size_uses_custom_strategy(self, event_loop):
        quota = StorageQuota(
            capacity=20,
            default_size=5,
            missing_size_strategy=lambda sender, options: 7,
        )
        transport = MemoryTransport()
        protocol = SMTP(Sink(), loop=event_loop, storage_quota=quota)
        protocol.connection_made(transport)
        protocol.session.host_name = "example.com"
        protocol.session.extended_smtp = True

        async def drain():
            return None

        protocol._writer.drain = drain

        async def exercise():
            await protocol.smtp_MAIL("FROM:<a@example.com>")
            await protocol.smtp_RCPT("TO:<b@example.com>")
            assert quota.reserved == 7

        event_loop.run_until_complete(exercise())

    def test_rejected_recipient_releases_reservation(self, event_loop):
        quota = StorageQuota(capacity=10, default_size=5)
        transport = MemoryTransport()
        protocol = SMTP(
            RejectingRecipientHandler(),
            loop=event_loop,
            storage_quota=quota,
        )
        protocol.connection_made(transport)
        protocol.session.host_name = "example.com"
        protocol.session.extended_smtp = True

        async def drain():
            return None

        protocol._writer.drain = drain

        async def exercise():
            await protocol.smtp_MAIL("FROM:<a@example.com> SIZE=4")
            await protocol.smtp_RCPT("TO:<b@example.com>")
            assert b"550" in protocol.transport.written[-1]
            assert quota.reserved == 0

        event_loop.run_until_complete(exercise())

    def test_two_connections_compete_for_last_capacity(
        self, event_loop, protocol_factory
    ):
        quota = StorageQuota(capacity=10, default_size=10)
        first = protocol_factory(quota)
        second = protocol_factory(quota)

        async def exercise():
            await first.smtp_MAIL("FROM:<a@example.com> SIZE=10")
            await first.smtp_RCPT("TO:<b@example.com>")
            await second.smtp_MAIL("FROM:<c@example.com> SIZE=10")
            await second.smtp_RCPT("TO:<d@example.com>")
            assert b"452" in second.transport.written[-1]

            first.connection_lost(None)
            assert quota.reserved == 0

            await second.smtp_RCPT("TO:<d@example.com>")
            reservation = second.envelope.storage_reservation
            assert await quota.settle(reservation, 8)
            second._set_post_data_state(release_reservation=False)
            assert quota.used == 8
            assert quota.reserved == 0

        event_loop.run_until_complete(exercise())

    def test_settle_uses_actual_length_for_multiple_recipients(
        self, event_loop, protocol_factory
    ):
        quota = StorageQuota(capacity=30, default_size=10)
        protocol = protocol_factory(quota)

        async def exercise():
            await protocol.smtp_MAIL("FROM:<a@example.com> SIZE=10")
            await protocol.smtp_RCPT("TO:<b@example.com>")
            await protocol.smtp_RCPT("TO:<c@example.com>")
            assert quota.reserved == 20
            reservation = protocol.envelope.storage_reservation
            assert await quota.settle(reservation, 7)
            assert quota.used == 14

        event_loop.run_until_complete(exercise())

    def test_data_settles_with_actual_body_length(self, event_loop, protocol_factory):
        quota = StorageQuota(capacity=20, default_size=10)
        protocol = protocol_factory(quota)
        protocol._handler_coroutine.cancel()

        async def exercise():
            await protocol.smtp_MAIL("FROM:<a@example.com> SIZE=10")
            await protocol.smtp_RCPT("TO:<b@example.com>")
            data_task = event_loop.create_task(protocol.smtp_DATA(""))
            await asyncio.sleep(0)
            protocol._reader.feed_data(b"1234567\r\n.\r\n")
            await data_task

            assert b"250" in protocol.transport.written[-1]
            assert quota.used == 9
            assert quota.reserved == 0
            assert protocol.envelope.storage_reservation is None
            protocol.connection_lost(None)
            assert quota.used == 9
            assert quota.reserved == 0

        event_loop.run_until_complete(exercise())

    def test_data_settles_de_transparated_length(self, event_loop, protocol_factory):
        quota = StorageQuota(capacity=100, default_size=100)
        protocol = protocol_factory(quota)
        protocol._handler_coroutine.cancel()

        async def exercise():
            await protocol.smtp_MAIL("FROM:<a@example.com> SIZE=100")
            await protocol.smtp_RCPT("TO:<b@example.com>")
            data_task = event_loop.create_task(protocol.smtp_DATA(""))
            await asyncio.sleep(0)
            protocol._reader.feed_data(b"..dot\r\n.line\r\n.\r\n")
            await data_task

            assert quota.used == len(b".dot\r\nline\r\n")

        event_loop.run_until_complete(exercise())
