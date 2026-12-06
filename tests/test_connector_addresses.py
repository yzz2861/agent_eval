from __future__ import annotations

import asyncio
import socket
from time import monotonic
from typing import Any

import pytest

from aiohttp.abc import AbstractResolver, ResolveResult
from aiohttp.client_reqrep import ConnectionKey
from aiohttp.connector import TCPConnector


def make_addr(port: int, host: str = "127.0.0.1") -> ResolveResult:
    return {
        "hostname": "example.com",
        "host": host,
        "port": port,
        "family": socket.AF_INET6 if ":" in host else socket.AF_INET,
        "proto": 0,
        "flags": socket.AI_NUMERICHOST,
    }


class _FakeTransport:
    def is_closing(self) -> bool:
        return False

    def close(self) -> None:
        pass

    def get_extra_info(self, name: str, default: Any = None) -> Any:
        return default


class _FakeProto:
    def __init__(self, host: str, port: int) -> None:
        self._connected_addr = (host, port)
        self.transport: _FakeTransport | None = _FakeTransport()
        self.closed = None
        self.should_close = False

    def is_connected(self) -> bool:
        return self.transport is not None

    def close(self) -> None:
        self.transport = None


class _DelayedResolver(AbstractResolver):
    def __init__(self, result: ResolveResult) -> None:
        self.result = result
        self.started = asyncio.Event()
        self.release = asyncio.Event()

    async def resolve(
        self, host: str, port: int = 0, family: socket.AddressFamily = socket.AF_INET
    ) -> list[ResolveResult]:
        self.started.set()
        await self.release.wait()
        return [self.result]

    async def close(self) -> None:
        pass


async def test_update_addresses_replaces_cache() -> None:
    connector = TCPConnector(ttl_dns_cache=None)
    try:
        connector.update_addresses("example.com", 80, [make_addr(1234)])
        assert connector._cached_hosts.next_addrs(("example.com", 80)) == [
            make_addr(1234)
        ]

        connector.update_addresses("example.com", 80, addresses=[make_addr(5678)])
        assert connector._cached_hosts.next_addrs(("example.com", 80)) == [
            make_addr(5678)
        ]
    finally:
        await connector.close()


@pytest.mark.parametrize(
    "addrs",
    [
        [],
        [{"host": "example.com", "port": 80}],
        [{"host": "127.0.0.1", "port": "80"}],
        [{"host": "127.0.0.1", "port": 80, "family": socket.AF_INET6}],
    ],
)
async def test_update_addresses_rejects_invalid_addresses(addrs: list[Any]) -> None:
    connector = TCPConnector()
    try:
        with pytest.raises(ValueError):
            connector.update_addresses("example.com", 80, addrs)
        assert ("example.com", 80) not in connector._cached_hosts
    finally:
        await connector.close()


async def test_pool_skips_removed_address_and_reuses_after_revert() -> None:
    connector = TCPConnector(ttl_dns_cache=None)
    key = ConnectionKey("example.com", 80, False, True, None, None, None)
    old = _FakeProto("127.0.0.1", 1234)
    new = _FakeProto("127.0.0.1", 5678)
    try:
        connector._conns[key].extend([(old, monotonic()), (new, monotonic())])

        connector.update_addresses("example.com", 80, [make_addr(5678)])
        connection = await connector._get(key, [])
        assert connection is not None
        assert connection.protocol is new
        connection.release()

        connector.update_addresses("example.com", 80, [make_addr(1234)])
        connection = await connector._get(key, [])
        assert connection is not None
        assert connection.protocol is old
        connection.release()
    finally:
        await connector.close()


async def test_inflight_resolution_does_not_overwrite_update() -> None:
    resolver = _DelayedResolver(make_addr(1234))
    connector = TCPConnector(resolver=resolver, ttl_dns_cache=None)
    try:
        resolve_task = asyncio.create_task(connector._resolve_host("example.com", 80))
        await resolver.started.wait()

        connector.update_addresses("example.com", 80, [make_addr(5678)])
        resolver.release.set()

        assert await resolve_task == [make_addr(5678)]
        assert connector._cached_hosts.next_addrs(("example.com", 80)) == [
            make_addr(5678)
        ]
    finally:
        await connector.close()
