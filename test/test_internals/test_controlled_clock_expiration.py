"""Controlled-clock tests make active expiration and lazy read expiration independently observable."""

import pytest

import fakeredis

pytestmark = [pytest.mark.fake]


def _clients() -> tuple[fakeredis.FakeServer, fakeredis.FakeRedis, fakeredis.FakeRedis]:
    server = fakeredis.FakeServer(version=(8,))
    server.freeze_time(1000.0)
    return server, fakeredis.FakeRedis(server=server, db=0), fakeredis.FakeRedis(server=server, db=0)


def test_active_expiration_is_separate_from_lazy_read_expiration():
    server, first_client, second_client = _clients()
    first_client.set("key", "value", ex=60)

    assert first_client.ttl("key") == 60
    assert second_client.get("key") == b"value"
    server.freeze_time(server.now() + 61)
    assert second_client.time() == (1061, 0)

    assert server.active_expirations == []
    assert server.read_expirations == []

    expired_keys = server.expire_due_keys()

    assert expired_keys == [b"key"]
    assert second_client.ttl("key") == -2
    assert second_client.get("key") is None
    assert len(server.active_expirations) == 1
    assert server.read_expirations == []
    record = server.active_expirations[0]
    assert (record.db, record.key, record.expireat, record.when, record.cause) == (
        0,
        b"key",
        1060.0,
        1061.0,
        fakeredis.ACTIVE_EXPIRATION,
    )


def test_lazy_read_expiration_keeps_active_expiration_record_empty():
    server, first_client, second_client = _clients()
    first_client.set("key", "value", ex=60)

    assert first_client.ttl("key") == 60
    assert second_client.get("key") == b"value"
    assert server.advance_time(61) == 1061.0
    assert second_client.time() == (1061, 0)

    assert server.active_expirations == []
    assert second_client.ttl("key") == -2
    assert second_client.get("key") is None
    assert len(server.read_expirations) == 1
    record = server.read_expirations[0]
    assert (record.db, record.key, record.expireat, record.when, record.cause) == (
        0,
        b"key",
        1060.0,
        1061.0,
        fakeredis.READ_EXPIRATION,
    )


def test_expiration_records_keep_their_database_index():
    server = fakeredis.FakeServer(version=(8,))
    server.freeze_time(1000.0)
    active_client = fakeredis.FakeRedis(server=server, db=1)
    lazy_client = fakeredis.FakeRedis(server=server, db=2)
    active_client.set("active", "value", ex=1)
    lazy_client.set("lazy", "value", ex=1)

    server.freeze_time(1002.0)
    assert server.expire_due_keys(1) == [b"active"]
    assert lazy_client.get("lazy") is None

    assert [record.db for record in server.active_expirations] == [1]
    assert [record.db for record in server.read_expirations] == [2]


def test_swapdb_keeps_expiration_records_aligned_with_the_database_index():
    server = fakeredis.FakeServer(version=(8,))
    server.freeze_time(1000.0)
    client = fakeredis.FakeRedis(server=server, db=0)
    other_client = fakeredis.FakeRedis(server=server, db=1)
    client.set("key", "value", ex=1)

    client.swapdb(0, 1)
    server.freeze_time(1002.0)
    assert other_client.get("key") is None

    assert [record.db for record in server.read_expirations] == [1]
    assert server.active_expirations == []


def test_time_and_info_use_the_controlled_service_clock():
    server = fakeredis.FakeServer(version=(8,))
    client = fakeredis.FakeRedis(server=server)
    server.freeze_time(1000.25)

    assert client.time() == (1000, 250000)
    assert server.info_server_fields()["server_time_usec"] == 1_000_250_000
