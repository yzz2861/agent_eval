"""Tests for versioned DatabaseCatalog mappings and transaction version pinning.

The scenario mirrors application integration tests that keep several cache
configurations: switching the database mapping must not move a connection that
already bound a database -- in particular a connection with an open MULTI
transaction keeps finishing in the catalog version it adopted at MULTI time,
while a new connection after the switch reads the new mapping.

These tests build their own FakeServer/DatabaseCatalog and do not need the real
Redis server on localhost:6390 that the repository-wide test conftest connects to.
"""

from __future__ import annotations

from typing import Any

import pytest

import fakeredis
from fakeredis import (
    CATALOG_SELECT,
    CATALOG_SWITCH_FAILED,
    CATALOG_SWITCHED,
    CATALOG_TRANSACTION_BOUND,
    CatalogEvent,
    CatalogEventRecorder,
    DatabaseCatalog,
)
from fakeredis._core._database import Database

pytestmark = pytest.mark.fake

KEY = "cache:same-key"
OLD_VALUE = "value-from-old-database"
NEW_VALUE = "value-from-new-mapping"


class FlakyDatabaseFactory:
    """Database factory whose next call can simulate creation failure."""

    def __init__(self) -> None:
        self.fail_next = False
        self.calls = 0

    def __call__(self, lock: Any) -> Database:
        self.calls += 1
        if self.fail_next:
            self.fail_next = False
            raise RuntimeError("injected empty-database creation failure")
        return Database(lock)


def _raw_connection(client: fakeredis.FakeRedis) -> tuple[Any, Any]:
    """Check out the underlying fake connection and its FakeSocket."""
    connection = client.connection_pool.get_connection()
    return connection, connection.get_socket()


def test_switch_mapping_pins_open_transaction_to_old_database() -> None:
    server = fakeredis.FakeServer()
    recorder = CatalogEventRecorder()
    catalog = DatabaseCatalog(server, indices=(0,), observers=[recorder])
    catalog.register("v1", indices=(0,))
    catalog.register("v2", indices=(0,))
    catalog.switch("v1")

    old_client = fakeredis.FakeRedis(server=server, decode_responses=True)
    assert old_client.set(KEY, OLD_VALUE) is True

    # Keep a MULTI transaction open on the old connection and queue a GET in it.
    old_connection, old_socket = _raw_connection(old_client)
    old_connection.send_command("MULTI")
    assert old_connection.read_response() == "OK"
    old_connection.send_command("GET", KEY)
    assert old_connection.read_response() == "QUEUED"

    # The open transaction is labelled with its catalog version and its replay is
    # pinned to that version's Database object.
    assert old_socket.catalog_version == "v1"
    assert old_socket.transaction_catalog_version == "v1"
    assert old_socket._transaction_db is catalog.get_database(0, "v1")

    # Switch the mapping while the transaction is still open.
    catalog.switch("v2")
    assert catalog.active_version == "v2"
    assert server.dbs is catalog.get_version("v2").databases
    assert old_socket.transaction_catalog_version == "v1"

    # A connection created after the switch resolves the new mapping.
    new_client = fakeredis.FakeRedis(server=server, decode_responses=True)
    assert new_client.set(KEY, NEW_VALUE) is True
    assert new_client.get(KEY) == NEW_VALUE

    # EXEC the old transaction: its queued GET is served from the old database.
    old_connection.send_command("EXEC")
    assert old_connection.read_response() == [OLD_VALUE]

    # The pin is released once the transaction is forgotten.
    assert old_socket.transaction_catalog_version is None
    assert old_socket._transaction_db is None

    # Observation points recorded the switches and the transaction binding.
    switch_versions = [(event.old_version, event.version) for event in recorder.switches]
    assert switch_versions == [("default", "v1"), ("v1", "v2")]
    binds = recorder.transaction_binds
    assert len(binds) == 1
    assert binds[0].kind == CATALOG_TRANSACTION_BOUND
    assert binds[0].version == "v1"
    assert binds[0].client_id == old_socket._client_info["id"]
    assert binds[0].socket_id == id(old_socket)

    kinds = [event.kind for event in catalog.events]
    assert CATALOG_SWITCHED in kinds
    assert CATALOG_TRANSACTION_BOUND in kinds


def test_failed_new_version_creation_retains_old_mapping() -> None:
    factory = FlakyDatabaseFactory()
    server = fakeredis.FakeServer()
    recorder = CatalogEventRecorder()
    catalog = DatabaseCatalog(server, indices=(0,), database_factory=factory, observers=[recorder])
    catalog.register("v1", indices=(0,))
    catalog.switch("v1")

    old_client = fakeredis.FakeRedis(server=server)
    assert old_client.set(KEY, OLD_VALUE) is True

    # Creating the missing v2 empty database fails; the switch must not take effect.
    factory.fail_next = True
    with pytest.raises(RuntimeError, match="injected empty-database creation failure"):
        catalog.switch("v2")

    assert catalog.active_version == "v1"
    assert server.catalog is catalog
    assert server.dbs is catalog.get_version("v1").databases
    assert "v2" not in catalog.versions()

    # The old mapping still serves the old logical database.
    assert old_client.get(KEY) == OLD_VALUE.encode()

    failures = recorder.failures
    assert len(failures) == 1
    failure = failures[0]
    assert failure.kind == CATALOG_SWITCH_FAILED
    assert failure.old_version == "v1"
    assert failure.version == "v2"
    assert isinstance(failure.error, RuntimeError)

    assert [event.version for event in recorder.switches] == ["v1"]
    assert catalog.events[-1].kind == CATALOG_SWITCH_FAILED


def test_normal_select_works_and_is_observed() -> None:
    server = fakeredis.FakeServer()
    recorder = CatalogEventRecorder()
    catalog = DatabaseCatalog(server, indices=(0, 1), observers=[recorder])
    catalog.register("v1", indices=(0, 1))
    catalog.switch("v1")

    client = fakeredis.FakeRedis(server=server, decode_responses=True)
    connection, socket = _raw_connection(client)

    connection.send_command("SELECT", 1)
    assert connection.read_response() == "OK"
    assert socket._db_num == 1
    assert socket.catalog_version == "v1"
    assert socket._db is catalog.get_database(1, "v1")

    connection.send_command("SET", "k1", "one")
    assert connection.read_response() == "OK"
    connection.send_command("GET", "k1")
    assert connection.read_response() == "one"

    connection.send_command("SELECT", 0)
    assert connection.read_response() == "OK"
    assert socket._db_num == 0
    assert socket._db is catalog.get_database(0, "v1")

    select_events = recorder.of_kind(CATALOG_SELECT)
    assert [event.index for event in select_events] == [1, 0]
    assert all(event.version == "v1" for event in select_events)
    assert all(event.client_id == socket._client_info["id"] for event in select_events)


def test_unprepared_select_index_is_lazily_materialized() -> None:
    server = fakeredis.FakeServer()
    catalog = DatabaseCatalog(server, indices=(0,))
    catalog.register("v1", indices=(0,))
    catalog.switch("v1")

    # A client pinned to a non-pre-created db index (the repository fixtures use db=2)
    # connects and works: the catalog mapping behaves like the classic defaultdict.
    client = fakeredis.FakeRedis(server=server, db=3)
    assert client.set("k", "three") is True
    assert client.get("k") == b"three"

    connection, socket = _raw_connection(client)
    assert socket._db_num == 3
    assert socket._db is catalog.get_database(3, "v1")

    connection.send_command("SELECT", 5)
    assert connection.read_response() == b"OK"
    assert socket._db_num == 5
    assert socket._db is catalog.get_database(5, "v1")

    connection.send_command("SET", "z", "five")
    assert connection.read_response() == b"OK"
    connection.send_command("GET", "z")
    assert connection.read_response() == b"five"


def test_discard_clears_transaction_catalog_pin() -> None:
    server = fakeredis.FakeServer()
    catalog = DatabaseCatalog(server, indices=(0,))
    catalog.register("v1", indices=(0,))
    catalog.switch("v1")

    client = fakeredis.FakeRedis(server=server, decode_responses=True)
    connection, socket = _raw_connection(client)
    connection.send_command("MULTI")
    assert connection.read_response() == "OK"
    assert socket.transaction_catalog_version == "v1"

    connection.send_command("DISCARD")
    assert connection.read_response() == "OK"
    assert socket.transaction_catalog_version is None
    assert socket._transaction_db is None


def test_explicit_mapping_and_callable_observer() -> None:
    server = fakeredis.FakeServer()
    catalog = DatabaseCatalog(server, indices=(0,))

    old_database = Database(server.lock)
    new_database = Database(server.lock)
    catalog.register("legacy", {0: old_database}, replace=True)
    catalog.register("next", {0: new_database})
    catalog.switch("legacy")

    events: list[CatalogEvent] = []
    unsubscribe = catalog.subscribe(events.append)

    old_client = fakeredis.FakeRedis(server=server)
    old_client.set(KEY, OLD_VALUE)

    catalog.switch("next")
    new_client = fakeredis.FakeRedis(server=server)
    new_client.set(KEY, NEW_VALUE)

    assert old_database is catalog.get_database(0, "legacy")
    assert new_database is catalog.get_database(0, "next")
    assert new_client.get(KEY) == NEW_VALUE.encode()
    # The old client still holds the legacy Database reference.
    assert old_client.get(KEY) == OLD_VALUE.encode()

    switched = [event for event in events if event.kind == CATALOG_SWITCHED]
    # The callback was subscribed after the "legacy" switch, so it only sees "next".
    assert [event.version for event in switched] == ["next"]

    unsubscribe()
    event_count = len(catalog.events)
    catalog.switch("legacy")
    assert len(catalog.events) == event_count + 1  # the catalog log keeps recording
    assert len(events) == 1  # the unsubscribed callback receives no further events


@pytest.mark.asyncio
async def test_async_clients_bind_to_their_mapping_version() -> None:
    server = fakeredis.FakeServer()
    catalog = DatabaseCatalog(server, indices=(0,))
    catalog.register("v1", indices=(0,))
    catalog.register("v2", indices=(0,))
    catalog.switch("v1")

    old_client = fakeredis.FakeAsyncRedis(server=server, decode_responses=True)
    await old_client.set(KEY, OLD_VALUE)

    catalog.switch("v2")
    new_client = fakeredis.FakeAsyncRedis(server=server, decode_responses=True)
    await new_client.set(KEY, NEW_VALUE)

    assert await new_client.get(KEY) == NEW_VALUE
    # The old async connection resolved the v1 Database at connect and keeps it.
    assert await old_client.get(KEY) == OLD_VALUE

    await old_client.aclose()
    await new_client.aclose()
