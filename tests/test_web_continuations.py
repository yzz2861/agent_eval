import asyncio
import logging
from collections.abc import Callable, Coroutine
from typing import Any, cast
from unittest import mock

import pytest

from aiohttp import web
from aiohttp.test_utils import make_mocked_request
from aiohttp.web_protocol import RequestHandler
from aiohttp.web_request import Request
from aiohttp.web_response import StreamResponse


def make_writer() -> mock.Mock:
    writer = mock.Mock()
    writer.write_headers = mock.AsyncMock(return_value=None)
    writer.write = mock.AsyncMock(return_value=None)
    writer.write_eof = mock.AsyncMock(return_value=None)
    writer.drain = mock.AsyncMock(return_value=None)
    writer.output_size = 0
    return writer


def written_bytes(writer: mock.Mock) -> bytes:
    chunks = [call.args[0] for call in writer.write.call_args_list]
    chunks += [call.args[0] for call in writer.write_eof.call_args_list if call.args]
    return b"".join(chunks)


def make_protocol(app: web.Application) -> RequestHandler[Request]:
    manager = web.Server(app._handle, access_log=None)
    return cast(RequestHandler[Request], manager())


async def drive_request(
    proto: RequestHandler[Request], app: web.Application, method: str, path: str
) -> tuple[StreamResponse, mock.Mock, Request]:
    writer = make_writer()
    request = make_mocked_request(method, path, app=app, writer=writer)
    resp, reset = await proto._handle_request(request, None, app._handle)
    assert not reset
    return resp, writer, request


async def settle() -> None:
    # Let scheduled task steps and done callbacks run.
    for _ in range(5):
        await asyncio.sleep(0)


async def test_response_finished_but_continuation_fails(
    caplog: pytest.LogCaptureFixture,
) -> None:
    # The 202 response is fully written, the continuation keeps running and
    # fails later: the failure is attributed to the owning application's
    # shutdown stage, not to the already answered request.
    proceed = asyncio.Event()
    sub_logger = logging.getLogger("tests.web_continuations.sub")

    async def continuation() -> None:
        await proceed.wait()
        raise ValueError("map conversion failed")

    async def handler(request: web.Request) -> web.Response:
        _ = request.register_continuation(continuation)
        return web.Response(status=202, text="accepted")

    root = web.Application()
    sub = web.Application(logger=sub_logger)
    sub.router.add_post("/convert", handler)
    root.add_subapp("/maps", sub)
    root.freeze()
    proto = make_protocol(root)

    resp, writer, request = await drive_request(proto, root, "POST", "/maps/convert")
    assert resp.status == 202
    assert b"accepted" in written_bytes(writer)
    # The ticket outlives its response and is retained by the sub-application.
    (ticket,) = sub.continuations
    assert not root.continuations

    # A request whose response is over may no longer register tickets.
    with pytest.raises(RuntimeError, match="already been answered"):
        _ = request.register_continuation(continuation)

    shutdown = asyncio.create_task(sub.shutdown())
    await settle()
    # The shutdown stage waits for the outstanding ticket.
    assert not shutdown.done()
    with caplog.at_level(logging.ERROR, logger=sub_logger.name):
        proceed.set()
        await asyncio.wait_for(shutdown, timeout=1)

    assert ticket.done()
    assert not sub.continuations
    records = [
        record
        for record in caplog.records
        if record.name == sub_logger.name and record.exc_info is not None
    ]
    assert len(records) == 1
    assert "Continuation ticket" in records[0].message
    exc_info = records[0].exc_info
    assert exc_info is not None
    assert isinstance(exc_info[1], ValueError)
    assert "map conversion failed" in str(exc_info[1])


async def test_prepare_failure_cancels_continuation(
    caplog: pytest.LogCaptureFixture,
) -> None:
    # Preparing the response fails: the ticket is cancelled together with
    # the request and the error is attributed to the request handling,
    # not leaked into the application's shutdown stage.
    started = asyncio.Event()
    ticket: asyncio.Task[None]

    class BrokenPrepareResponse(web.StreamResponse):
        async def _start(self, request: web.BaseRequest) -> Any:
            raise ValueError("prepare failed")

    async def continuation() -> None:
        started.set()
        await asyncio.Event().wait()

    async def handler(request: web.Request) -> web.StreamResponse:
        nonlocal ticket
        ticket = request.register_continuation(continuation())
        await asyncio.sleep(0)  # let the continuation actually start
        resp = BrokenPrepareResponse()
        await resp.prepare(request)
        return resp

    app = web.Application()
    app.router.add_get("/convert", handler)
    app.freeze()
    proto = make_protocol(app)

    with caplog.at_level(logging.ERROR):
        resp, _, _ = await drive_request(proto, app, "GET", "/convert")
    assert resp.status == 500

    await asyncio.wait_for(started.wait(), timeout=1)
    results = await asyncio.gather(ticket, return_exceptions=True)
    assert isinstance(results[0], asyncio.CancelledError)
    await settle()
    # Nothing leaks into the shutdown stage.
    assert not app.continuations

    # The prepare failure is attributed to the request handling.
    server_errors = [
        record
        for record in caplog.records
        if record.name == "aiohttp.server" and record.exc_info is not None
    ]
    assert len(server_errors) == 1
    server_exc_info = server_errors[0].exc_info
    assert server_exc_info is not None
    assert isinstance(server_exc_info[1], ValueError)
    assert "prepare failed" in str(server_exc_info[1])
    assert not [r for r in caplog.records if "Continuation ticket" in r.message]

    caplog.clear()
    await asyncio.wait_for(app.shutdown(), timeout=1)
    assert not caplog.records


async def test_full_site_shutdown_stops_issuing_and_settles() -> None:
    # Full-site shutdown: the whole tree stops issuing tickets up front and
    # every application's outstanding tickets are awaited, parents first.
    gate = asyncio.Event()
    events: list[str] = []
    tickets: dict[str, asyncio.Task[None]] = {}

    def make_handler(
        name: str,
    ) -> Callable[[web.Request], Coroutine[Any, Any, web.Response]]:
        async def handler(request: web.Request) -> web.Response:
            async def continuation() -> None:
                await gate.wait()
                events.append(f"{name}:finished")

            try:
                tickets[name] = request.register_continuation(continuation())
            except RuntimeError:
                return web.Response(status=503, text="closed")
            events.append(f"{name}:registered")
            return web.Response(status=202, text="accepted")

        return handler

    root = web.Application()
    sub_a = web.Application()
    sub_b = web.Application()
    root.router.add_get("/root", make_handler("root"))
    sub_a.router.add_get("/", make_handler("a"))
    sub_b.router.add_get("/", make_handler("b"))

    async def sub_a_probe(app: web.Application) -> None:
        events.append(f"probe:root_done={tickets['root'].done()}")

    sub_a.on_shutdown.append(sub_a_probe)
    root.add_subapp("/a", sub_a)
    root.add_subapp("/b", sub_b)
    root.freeze()
    proto = make_protocol(root)

    for path in ("/root", "/a/", "/b/"):
        resp, _, _ = await drive_request(proto, root, "GET", path)
        assert resp.status == 202
    assert len(root.continuations) == 1
    assert len(sub_a.continuations) == 1
    assert len(sub_b.continuations) == 1

    shutdown = asyncio.create_task(root.shutdown())
    await settle()
    assert not shutdown.done()

    # Issuing stops across the whole tree immediately, even for a
    # sub-application whose own shutdown stage has not run yet.
    resp, _, _ = await drive_request(proto, root, "GET", "/b/")
    assert resp.status == 503

    gate.set()
    await asyncio.wait_for(shutdown, timeout=1)

    assert {f"{name}:finished" for name in ("root", "a", "b")} <= set(events)
    # A parent settles its own tickets before sub-applications shut down.
    assert "probe:root_done=True" in events
    assert not root.continuations
    assert not sub_a.continuations
    assert not sub_b.continuations


async def test_subapp_shutdown_does_not_touch_siblings() -> None:
    # A sub-application exiting on its own settles only its own tickets.
    gates = {"a": asyncio.Event(), "b": asyncio.Event()}
    tickets: dict[str, asyncio.Task[None]] = {}

    def make_handler(
        name: str,
    ) -> Callable[[web.Request], Coroutine[Any, Any, web.Response]]:
        async def handler(request: web.Request) -> web.Response:
            async def continuation() -> None:
                await gates[name].wait()

            tickets[name] = request.register_continuation(continuation())
            return web.Response(status=202, text="accepted")

        return handler

    root = web.Application()
    sub_a = web.Application()
    sub_b = web.Application()
    sub_a.router.add_get("/", make_handler("a"))
    sub_b.router.add_get("/", make_handler("b"))
    root.add_subapp("/a", sub_a)
    root.add_subapp("/b", sub_b)
    root.freeze()
    proto = make_protocol(root)

    for path in ("/a/", "/b/"):
        resp, _, _ = await drive_request(proto, root, "GET", path)
        assert resp.status == 202

    gates["a"].set()
    await asyncio.wait_for(sub_a.shutdown(), timeout=1)

    assert tickets["a"].done()
    assert not sub_a.continuations
    # The sibling keeps its ticket and may still issue new ones.
    assert not tickets["b"].done()
    assert len(sub_b.continuations) == 1
    resp, _, _ = await drive_request(proto, root, "GET", "/b/")
    assert resp.status == 202
    assert len(sub_b.continuations) == 2

    gates["b"].set()
    await asyncio.wait_for(root.shutdown(), timeout=1)
    assert not sub_b.continuations
