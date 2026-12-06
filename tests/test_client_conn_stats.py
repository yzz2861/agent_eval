import asyncio
import gzip
from typing import NoReturn

import pytest
from pytest_aiohttp import AiohttpServer

from aiohttp import ClientPayloadError, ClientSession, TCPConnector, hdrs, web
from aiohttp.client_proto import ConnectionStats, ResponseHandler


async def test_response_handler_conn_stats_disabled_by_default() -> None:
    proto = ResponseHandler(asyncio.get_running_loop())
    assert proto.conn_stats is None
    proto.data_received(b"data")
    proto.connection_lost(None)


async def test_response_handler_conn_stats_raw_bytes_counted_once() -> None:
    seen: list[ConnectionStats] = []
    proto = ResponseHandler(asyncio.get_running_loop(), conn_stats_callback=seen.append)
    assert proto.conn_stats is not None
    head = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhe"
    # No parser yet: the bytes are buffered in the tail and re-fed once
    # set_response_params() installs the parser. They must not be
    # counted twice.
    proto.data_received(head)
    proto.set_response_params()
    proto.data_received(b"llo")
    total = len(head) + len(b"llo")
    assert proto.conn_stats.raw_bytes_read == total
    proto.connection_lost(None)
    assert len(seen) == 1
    report = seen[0]
    assert report.raw_bytes_read == total
    assert report.finalized
    assert report.pending_responses == 0


async def test_conn_stats_early_release(aiohttp_server: AiohttpServer) -> None:
    async def handler(request: web.Request) -> web.Response:
        return web.Response(body=b"x" * 100)

    app = web.Application()
    app.router.add_get("/", handler)
    server = await aiohttp_server(app)

    reports: list[ConnectionStats] = []
    connector = TCPConnector(conn_stats_callback=reports.append)
    async with ClientSession(connector=connector) as session:
        resp = await session.get(server.make_url("/"))
        # Release without reading the body: the connection cannot be
        # reused and the response is accounted as released.
        resp.release()

    await asyncio.sleep(0)
    await asyncio.sleep(0)

    assert len(reports) == 1
    report = reports[0]
    assert report.responses_completed == 0
    assert report.responses_released == 1
    assert report.decoded_bytes_delivered == 0
    assert report.raw_bytes_read > 0


async def test_conn_stats_redirect_gzip_truncated(
    aiohttp_server: AiohttpServer,
) -> None:
    """The gateway can locate the connection behind the last anomaly.

    The service answers, in sequence, an empty redirect, a gzip body and
    a truncated body. Each hop is attributed to the connection that
    actually carried it, and the report identifies which connection the
    truncated response died on.
    """
    payload = b"keep-alive delivery\n" * 100
    gzipped = gzip.compress(payload)

    async def gzip_handler(request: web.Request) -> web.Response:
        return web.Response(body=gzipped, headers={hdrs.CONTENT_ENCODING: "gzip"})

    async def truncated_handler(request: web.Request) -> NoReturn:
        resp = web.StreamResponse()
        resp.content_length = len(payload)  # promise the full body
        await resp.prepare(request)
        await resp.write(payload[:10])  # then close before completing
        assert request.transport is not None
        request.transport.close()
        assert False, "Will not return"

    app2 = web.Application()
    app2.router.add_get("/gzip", gzip_handler)
    app2.router.add_get("/truncated", truncated_handler)
    server2 = await aiohttp_server(app2)

    async def redirect_handler(request: web.Request) -> web.Response:
        raise web.HTTPFound(server2.make_url("/gzip"))

    app1 = web.Application()
    app1.router.add_get("/start", redirect_handler)
    server1 = await aiohttp_server(app1)

    reports: list[ConnectionStats] = []
    connector = TCPConnector(conn_stats_callback=reports.append)
    async with ClientSession(connector=connector) as session:
        async with session.get(server1.make_url("/start")) as resp:
            assert resp.status == 200
            body = await resp.read()
        assert body == payload

        with pytest.raises(ClientPayloadError):
            async with session.get(server2.make_url("/truncated")) as resp2:
                await resp2.read()

    # Let the event loop deliver connection_lost for the idle connection.
    await asyncio.sleep(0)
    await asyncio.sleep(0)

    # The redirect hop and the gzip/truncated hops used different
    # transports, so they are reported on their own connections.
    assert len(reports) == 2
    assert len({r.conn_id for r in reports}) == 2
    assert all(r.finalized and r.pending_responses == 0 for r in reports)

    # The last anomaly is locatable: exactly one connection released a
    # response early, and it is the one that delivered the gzip body.
    anomalous = [r for r in reports if r.responses_released]
    assert len(anomalous) == 1
    bad = anomalous[0]
    assert bad.responses_completed == 1  # the gzip response
    assert bad.responses_released == 1  # the truncated response
    assert bad.decoded_bytes_delivered == len(payload)
    assert bad.raw_bytes_read >= len(gzipped)

    healthy = [r for r in reports if not r.responses_released]
    assert len(healthy) == 1
    good = healthy[0]
    assert good.responses_completed == 1  # the empty redirect
    assert good.decoded_bytes_delivered == 0
