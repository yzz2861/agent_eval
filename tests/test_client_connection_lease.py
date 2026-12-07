from __future__ import annotations

import asyncio
import contextlib
import json
from collections.abc import AsyncIterator
from typing import Any

import pytest

from aiohttp import ClientSession, TCPConnector
from aiohttp.client_exceptions import ClientConnectionError
from aiohttp.connection_lease import ConnectionLeaseBusyError


class NumberedConnectionServer:
    """Minimal keep-alive HTTP server that numbers accepted TCP connections."""

    def __init__(self) -> None:
        self._next_connection_id = 0
        self._writers: dict[int, asyncio.StreamWriter] = {}
        self.requests: list[tuple[int, str]] = []
        self.query_count = 0
        self.query_gate = asyncio.Event()
        self._server: asyncio.AbstractServer | None = None
        self.port = 0

    async def start(self) -> None:
        self._server = await asyncio.start_server(
            self._handle_connection, "127.0.0.1", 0
        )
        assert self._server.sockets is not None
        self.port = self._server.sockets[0].getsockname()[1]

    async def close(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
        for writer in list(self._writers.values()):
            writer.close()
        for writer in list(self._writers.values()):
            with contextlib.suppress(Exception):
                await writer.wait_closed()

    def url(self, path: str) -> str:
        return f"http://127.0.0.1:{self.port}{path}"

    async def close_connection(self, connection_id: int) -> None:
        writer = self._writers.get(connection_id)
        if writer is None:
            return
        writer.close()
        with contextlib.suppress(Exception):
            await writer.wait_closed()

    def release_queries(self) -> None:
        self.query_gate.set()

    async def _handle_connection(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        self._next_connection_id += 1
        connection_id = self._next_connection_id
        self._writers[connection_id] = writer
        try:
            while True:
                request_line = await reader.readline()
                if not request_line:
                    break
                parts = request_line.decode("ascii").split()
                if len(parts) < 3:
                    break
                _method, target, _version = parts

                headers: dict[str, str] = {}
                while True:
                    header_line = await reader.readline()
                    if header_line in (b"\r\n", b"\n", b""):
                        break
                    name, value = header_line.decode("ascii").split(":", 1)
                    headers[name.strip().lower()] = value.strip()

                content_length = int(headers.get("content-length", "0"))
                if content_length:
                    await reader.readexactly(content_length)

                self.requests.append((connection_id, target))
                path = target.split("?", 1)[0]

                if path == "/query":
                    self.query_count += 1
                    await self.query_gate.wait()
                    payload = {
                        "connection_id": connection_id,
                        "phase": "query",
                    }
                elif path == "/zero":
                    payload = {
                        "connection_id": connection_id,
                        "phase": "zero",
                        "zero": 0,
                    }
                elif path == "/read":
                    payload = {
                        "connection_id": connection_id,
                        "phase": "read",
                        "reading": 42,
                        "calibrated": True,
                    }
                else:
                    payload = {"connection_id": connection_id, "phase": "other"}

                self._write_json(writer, payload)
                await writer.drain()
        except (asyncio.IncompleteReadError, ConnectionError, RuntimeError):
            pass
        finally:
            self._writers.pop(connection_id, None)
            writer.close()

    @staticmethod
    def _write_json(writer: asyncio.StreamWriter, payload: dict[str, Any]) -> None:
        body = json.dumps(payload).encode("utf-8")
        headers = (
            b"HTTP/1.1 200 OK\r\n"
            b"Content-Type: application/json\r\n"
            + f"Content-Length: {len(body)}\r\n".encode("ascii")
            + b"Connection: keep-alive\r\n\r\n"
        )
        writer.write(headers + body)


@contextlib.asynccontextmanager
async def numbered_server() -> AsyncIterator[NumberedConnectionServer]:
    server = NumberedConnectionServer()
    await server.start()
    try:
        yield server
    finally:
        await server.close()


async def _get_json(session: ClientSession, url: str) -> dict[str, Any]:
    async with session.get(url) as response:
        return await response.json()


async def _wait_for(predicate: Any, timeout: float = 5.0) -> None:
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout
    while not predicate():
        if loop.time() > deadline:
            raise AssertionError("timed out waiting for test condition")
        await asyncio.sleep(0.01)


async def test_two_leases_pin_same_number_and_other_requests_get_connections() -> None:
    async with numbered_server() as server:
        read_gate = asyncio.Event()
        results: dict[str, int] = {}

        async with ClientSession(
            connector=TCPConnector(limit=20, limit_per_host=20)
        ) as session:

            async def group(name: str) -> None:
                async with session.connection_lease() as lease:
                    zero_response = await lease.get(server.url(f"/zero?group={name}"))
                    zero = await zero_response.json()
                    results[f"{name}_zero"] = zero["connection_id"]

                    await read_gate.wait()

                    read_response = await lease.get(server.url(f"/read?group={name}"))
                    read = await read_response.json()
                    results[f"{name}_read"] = read["connection_id"]

            group_a = asyncio.create_task(group("A"))
            group_b = asyncio.create_task(group("B"))
            await _wait_for(lambda: "A_zero" in results and "B_zero" in results)

            query_tasks = [
                asyncio.create_task(_get_json(session, server.url(f"/query?i={i}")))
                for i in range(3)
            ]
            await _wait_for(lambda: server.query_count == 3)
            server.release_queries()
            query_results = await asyncio.gather(*query_tasks)
            query_ids = [item["connection_id"] for item in query_results]

            read_gate.set()
            await asyncio.gather(group_a, group_b)

    assert results["A_zero"] == results["A_read"]
    assert results["B_zero"] == results["B_read"]
    assert results["A_zero"] != results["B_zero"]
    assert len(set(query_ids)) == 3
    assert set(query_ids).isdisjoint({results["A_zero"], results["B_zero"]})

    a_targets = [target for cid, target in server.requests if cid == results["A_zero"]]
    b_targets = [target for cid, target in server.requests if cid == results["B_zero"]]
    assert a_targets == ["/zero?group=A", "/read?group=A"]
    assert b_targets == ["/zero?group=B", "/read?group=B"]


async def test_lease_rejects_unconsumed_response_and_returns_to_pool() -> None:
    async with numbered_server() as server:
        async with ClientSession() as session:
            async with session.connection_lease() as lease:
                first_response = await lease.get(server.url("/zero?group=busy"))
                with pytest.raises(ConnectionLeaseBusyError):
                    await lease.get(server.url("/read?group=busy-blocked"))

                zero = await first_response.json()
                read_response = await lease.get(server.url("/read?group=busy-ok"))
                read = await read_response.json()

            assert zero["connection_id"] == read["connection_id"]

            pooled = await _get_json(session, server.url("/query?after=lease"))
            assert pooled["connection_id"] == read["connection_id"]

    assert not any("busy-blocked" in target for _cid, target in server.requests)


async def test_server_close_fails_group_and_keeps_first_response() -> None:
    async with numbered_server() as server:
        async with ClientSession() as session:
            async with session.connection_lease() as lease:
                first_response = await lease.get(server.url("/zero?group=close"))
                zero = await first_response.json()
                connection_id = zero["connection_id"]

                await server.close_connection(connection_id)
                await asyncio.sleep(0.05)

                with pytest.raises(ClientConnectionError):
                    await lease.get(server.url("/read?group=close-second"))

                assert zero == {
                    "connection_id": connection_id,
                    "phase": "zero",
                    "zero": 0,
                }

    close_targets = [
        target for _cid, target in server.requests if "group=close" in target
    ]
    assert "/zero?group=close" in close_targets
    assert not any("close-second" in target for target in close_targets)
