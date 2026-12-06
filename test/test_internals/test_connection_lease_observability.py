"""Controlled lease/return observation for shared redis-py pools.

Two synchronous accessors share one redis.ConnectionPool and one asynchronous
accessor uses a separate async pool on the same FakeServer. The observer ties
pool leases and socket SELECT/SETNAME events to the server client id, preventing
logs from attributing reused connections by name only.

Run with::

    uv run pytest -q test/test_internals/test_connection_lease_observability.py

The same module has a main() entry point that prints the lease trace when run
with a Python environment containing pytest.
"""

from __future__ import annotations

import asyncio
import contextlib
import inspect
import json
from dataclasses import dataclass
from typing import Any, Iterator

import pytest
import redis

import fakeredis
from fakeredis._clients._sync import FakeRedisConnection
from fakeredis._core import FakeServer
from fakeredis._socket._base import BaseFakeSocket
from fakeredis.commands_mixins.connection_mixin import ConnectionCommandsMixin

pytestmark = [pytest.mark.asyncio, pytest.mark.fake]

SHARED_POOL_LABEL = "sync-two-accessors"
INSPECTOR_POOL_LABEL = "client-list-inspector"
ASYNC_POOL_LABEL = "async-accessor"
SHARED_CLIENT_NAME = "shared-log-name"


@dataclass(frozen=True)
class AccessorWrite:
    label: str
    db: int
    key: str
    value: str
    client_name: str


def socket_snapshot(socket: Any = None, connection: Any = None) -> dict[str, Any]:
    """Return the server-visible identity and selected database of a fake socket."""
    if socket is None:
        socket = getattr(connection, "_sock", None)
    if socket is None:
        return {
            "socket_id": None,
            "info_db": None,
            "selected_db": None,
            "client_name": None,
            "socket_alive": False,
        }
    client_info = dict(socket._client_info)
    server = getattr(socket, "_server", None)
    return {
        "socket_id": int(client_info["id"]),
        "info_db": int(client_info.get("db", 0)),
        "selected_db": int(getattr(socket, "_db_num", 0)),
        "client_name": str(client_info.get("name", "") or ""),
        "socket_alive": server is not None and socket in server.sockets,
    }


class LeaseObserver:
    """Record pool checkout/return events and socket state at each boundary."""

    def __init__(self) -> None:
        self.events: list[dict[str, Any]] = []
        self._pool_restore: list[tuple[Any, str, Any]] = []

    def record(self, event: str, **payload: Any) -> None:
        self.events.append({"event": event, **payload})

    def attach_pool(self, pool: Any, label: str) -> None:
        original_get_connection = pool.get_connection
        original_release = pool.release

        if inspect.iscoroutinefunction(original_get_connection):

            async def get_connection(*args: Any, **kwargs: Any) -> Any:
                connection = await original_get_connection(*args, **kwargs)
                self.record(
                    "lease-checkout",
                    pool=label,
                    connection_id=id(connection),
                    **socket_snapshot(connection=connection),
                )
                return connection

            async def release(connection: Any) -> None:
                self.record(
                    "lease-return-before",
                    pool=label,
                    connection_id=id(connection),
                    **socket_snapshot(connection=connection),
                )
                await original_release(connection)
                self.record(
                    "lease-return-after",
                    pool=label,
                    connection_id=id(connection),
                    **socket_snapshot(connection=connection),
                )
        else:

            def get_connection(*args: Any, **kwargs: Any) -> Any:
                connection = original_get_connection(*args, **kwargs)
                self.record(
                    "lease-checkout",
                    pool=label,
                    connection_id=id(connection),
                    **socket_snapshot(connection=connection),
                )
                return connection

            def release(connection: Any) -> None:
                self.record(
                    "lease-return-before",
                    pool=label,
                    connection_id=id(connection),
                    **socket_snapshot(connection=connection),
                )
                original_release(connection)
                self.record(
                    "lease-return-after",
                    pool=label,
                    connection_id=id(connection),
                    **socket_snapshot(connection=connection),
                )

        pool.get_connection = get_connection
        pool.release = release
        self._pool_restore.extend(
            [
                (pool, "get_connection", original_get_connection),
                (pool, "release", original_release),
            ]
        )

    def restore_pools(self) -> None:
        for pool, attribute, original in reversed(self._pool_restore):
            try:
                delattr(pool, attribute)
            except AttributeError:
                setattr(pool, attribute, original)
        self._pool_restore.clear()


@contextlib.contextmanager
def trace_socket_events(observer: LeaseObserver) -> Iterator[None]:
    """Trace state-changing connection commands on every fake socket."""
    original_select = ConnectionCommandsMixin.select
    original_setname = ConnectionCommandsMixin.client_setname
    original_close = BaseFakeSocket.close

    def select(self: Any, index: int) -> Any:
        result = original_select(self, index)
        observer.record("socket-select", index=index, **socket_snapshot(socket=self))
        return result

    def client_setname(self: Any, value: bytes | str) -> Any:
        result = original_setname(self, value)
        requested_name = value.decode("utf-8") if isinstance(value, bytes) else str(value)
        observer.record(
            "socket-setname",
            requested_name=requested_name,
            **socket_snapshot(socket=self),
        )
        return result

    def close(self: Any) -> None:
        before = socket_snapshot(socket=self)
        try:
            original_close(self)
        finally:
            observer.record(
                "socket-close",
                **before,
                after=socket_snapshot(socket=self),
            )

    ConnectionCommandsMixin.select = select  # type: ignore[method-assign]
    ConnectionCommandsMixin.client_setname = client_setname  # type: ignore[method-assign]
    BaseFakeSocket.close = close  # type: ignore[method-assign]
    try:
        yield
    finally:
        ConnectionCommandsMixin.select = original_select  # type: ignore[method-assign]
        ConnectionCommandsMixin.client_setname = original_setname  # type: ignore[method-assign]
        BaseFakeSocket.close = original_close  # type: ignore[method-assign]


def write_sync_transaction(client: redis.Redis, write: AccessorWrite) -> list[Any]:
    pipeline = client.pipeline(transaction=True)
    pipeline.select(write.db)
    pipeline.client_setname(write.client_name)
    pipeline.set(write.key, write.value)
    pipeline.get(write.key)
    return pipeline.execute()


async def write_async_transaction(client: Any, write: AccessorWrite) -> list[Any]:
    pipeline = client.pipeline(transaction=True)
    pipeline.select(write.db)
    pipeline.client_setname(write.client_name)
    pipeline.set(write.key, write.value)
    pipeline.get(write.key)
    return await pipeline.execute()


def stored_value(server: FakeServer, db: int, key: str) -> str | None:
    item = server.dbs[db].get(key.encode("utf-8"))
    if item is None:
        return None
    value = item.value
    return value.decode("utf-8") if isinstance(value, bytes) else str(value)


def client_record(records: list[dict[str, str]], client_id: int) -> dict[str, str]:
    matches = [record for record in records if int(record["id"]) == client_id]
    assert len(matches) == 1, f"expected one CLIENT LIST record for {client_id}, got {matches}"
    return matches[0]


async def run_connection_lease_self_check(protocol: int = 3) -> dict[str, Any]:
    server = FakeServer()
    observer = LeaseObserver()

    sync_pool = redis.ConnectionPool(
        connection_class=FakeRedisConnection,
        server=server,
        host="lease-observability",
        port=0,
        db=0,
        client_name=SHARED_CLIENT_NAME,
        max_connections=4,
        decode_responses=True,
        protocol=protocol,
    )
    observer.attach_pool(sync_pool, SHARED_POOL_LABEL)
    sync_accessor_a = redis.Redis(connection_pool=sync_pool)
    sync_accessor_b = redis.Redis(connection_pool=sync_pool)

    inspector = fakeredis.FakeRedis(
        server=server,
        decode_responses=True,
        client_name="lease-client-list-inspector",
        protocol=protocol,
    )
    observer.attach_pool(inspector.connection_pool, INSPECTOR_POOL_LABEL)

    async_accessor = fakeredis.FakeAsyncRedis(
        server=server,
        decode_responses=True,
        client_name="async-pool-name",
        protocol=protocol,
    )
    observer.attach_pool(async_accessor.connection_pool, ASYNC_POOL_LABEL)

    sync_a_write = AccessorWrite("sync-a", 1, "lease:sync-a", "value-a", "sync-a-db1")
    sync_b_write = AccessorWrite("sync-b", 2, "lease:sync-b", "value-b", "sync-b-db2")
    sync_reborn_write = AccessorWrite("sync-a-reborn", 1, "lease:sync-a-reborn", "value-a-reborn", "sync-a-reborn-db1")
    async_write = AccessorWrite("async-c", 3, "lease:async-c", "value-c", "async-c-db3")

    report: dict[str, Any] = {}
    with trace_socket_events(observer):
        try:
            sync_a_results = write_sync_transaction(sync_accessor_a, sync_a_write)
            sync_b_results = write_sync_transaction(sync_accessor_b, sync_b_write)

            sync_list_before_disconnect = inspector.client_list()
            old_sync_id = next(
                event["socket_id"] for event in reversed(observer.events) if event["event"] == "socket-select"
            )

            sync_pool.disconnect()
            sync_list_after_disconnect = inspector.client_list()

            sync_reborn_results = write_sync_transaction(sync_accessor_a, sync_reborn_write)
            new_sync_id = sync_accessor_a.client_id()
            sync_reconnected_record = inspector.client_list(client_id=[str(new_sync_id)])

            async_results = await write_async_transaction(async_accessor, async_write)
            async_id = next(
                event["socket_id"]
                for event in reversed(observer.events)
                if event["event"] == "socket-select" and event["selected_db"] == async_write.db
            )
            async_records = await async_accessor.client_list(client_id=[str(async_id)])
            final_client_list = inspector.client_list()

            stored_values: dict[int, dict[str, str | None]] = {}
            for write in (
                sync_a_write,
                sync_b_write,
                sync_reborn_write,
                async_write,
            ):
                stored_values.setdefault(write.db, {})[write.key] = stored_value(server, write.db, write.key)

            report = {
                "events": observer.events,
                "write_results": {
                    sync_a_write.label: sync_a_results,
                    sync_b_write.label: sync_b_results,
                    sync_reborn_write.label: sync_reborn_results,
                    async_write.label: async_results,
                },
                "old_sync_id": old_sync_id,
                "new_sync_id": new_sync_id,
                "async_id": async_id,
                "sync_list_before_disconnect": sync_list_before_disconnect,
                "sync_list_after_disconnect": sync_list_after_disconnect,
                "sync_reconnected_record": sync_reconnected_record,
                "async_records": async_records,
                "final_client_list": final_client_list,
                "stored": stored_values,
            }
        finally:
            sync_pool.disconnect()
            inspector.connection_pool.disconnect()
            await async_accessor.connection_pool.disconnect()
            observer.restore_pools()

    return report


def assert_connection_lease_report(report: dict[str, Any]) -> None:
    events = report["events"]
    old_sync_id = report["old_sync_id"]
    new_sync_id = report["new_sync_id"]
    async_id = report["async_id"]

    assert report["write_results"] == {
        "sync-a": [True, True, True, "value-a"],
        "sync-b": [True, True, True, "value-b"],
        "sync-a-reborn": [True, True, True, "value-a-reborn"],
        "async-c": [True, True, True, "value-c"],
    }
    assert report["stored"] == {
        1: {"lease:sync-a": "value-a", "lease:sync-a-reborn": "value-a-reborn"},
        2: {"lease:sync-b": "value-b"},
        3: {"lease:async-c": "value-c"},
    }

    before = {int(record["id"]): record for record in report["sync_list_before_disconnect"]}
    assert old_sync_id in before
    assert before[old_sync_id]["db"] == "2"
    assert before[old_sync_id]["name"] == "sync-b-db2"

    after_disconnect_ids = {int(record["id"]) for record in report["sync_list_after_disconnect"]}
    assert old_sync_id not in after_disconnect_ids
    assert any(event["event"] == "socket-close" and event.get("socket_id") == old_sync_id for event in events)

    reconnected = client_record(report["sync_reconnected_record"], new_sync_id)
    assert new_sync_id != old_sync_id
    assert reconnected["db"] == "1"
    assert reconnected["name"] == "sync-a-reborn-db1"

    async_record = client_record(report["async_records"], async_id)
    assert async_record["db"] == "3"
    assert async_record["name"] == "async-c-db3"

    final_clients = {int(record["id"]): record for record in report["final_client_list"]}
    assert old_sync_id not in final_clients
    assert final_clients[new_sync_id]["db"] == "1"
    assert final_clients[new_sync_id]["name"] == "sync-a-reborn-db1"
    assert final_clients[async_id]["db"] == "3"
    assert final_clients[async_id]["name"] == "async-c-db3"

    shared_checkouts = [
        event for event in events if event["event"] == "lease-checkout" and event.get("pool") == SHARED_POOL_LABEL
    ]
    shared_returns = [
        event for event in events if event["event"] == "lease-return-after" and event.get("pool") == SHARED_POOL_LABEL
    ]
    assert len(shared_checkouts) == 4
    assert len(shared_returns) == 4
    assert [event["socket_id"] for event in shared_checkouts] == [
        old_sync_id,
        old_sync_id,
        new_sync_id,
        new_sync_id,
    ]
    assert [event["socket_id"] for event in shared_returns] == [
        old_sync_id,
        old_sync_id,
        new_sync_id,
        new_sync_id,
    ]

    async_checkouts = [
        event for event in events if event["event"] == "lease-checkout" and event.get("pool") == ASYNC_POOL_LABEL
    ]
    async_returns = [
        event for event in events if event["event"] == "lease-return-after" and event.get("pool") == ASYNC_POOL_LABEL
    ]
    assert len(async_checkouts) == 2
    assert len(async_returns) == 2
    assert all(event["socket_id"] == async_id for event in async_checkouts + async_returns)

    old_socket_trace = [
        (
            event["event"],
            event.get("index"),
            event.get("requested_name") or event.get("client_name"),
            event.get("info_db"),
        )
        for event in events
        if event.get("socket_id") == old_sync_id and event["event"] in {"socket-select", "socket-setname"}
    ]
    assert old_socket_trace == [
        ("socket-setname", None, SHARED_CLIENT_NAME, 0),
        ("socket-select", 1, SHARED_CLIENT_NAME, 1),
        ("socket-setname", None, "sync-a-db1", 1),
        ("socket-select", 2, "sync-a-db1", 2),
        ("socket-setname", None, "sync-b-db2", 2),
    ]


@pytest.mark.parametrize("protocol", [2, 3], ids=["resp2", "resp3"])
async def test_connection_lease_observability_tracks_three_accessors(protocol: int) -> None:
    report = await run_connection_lease_self_check(protocol)
    assert_connection_lease_report(report)


def main() -> int:
    report = asyncio.run(run_connection_lease_self_check(protocol=3))
    assert_connection_lease_report(report)

    print("Connection lease self-check passed")
    print(f"client ids: sync-old={report['old_sync_id']} sync-new={report['new_sync_id']} async={report['async_id']}")
    for event in report["events"]:
        if event["event"] in {
            "lease-checkout",
            "lease-return-after",
            "socket-select",
            "socket-setname",
            "socket-close",
        }:
            print(json.dumps(event, ensure_ascii=False, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
