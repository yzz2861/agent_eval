"""Tests for streaming media handlers on the ASGI surface.

The ASGI app is driven with a recording send callable so that the actual
http.response.start and http.response.body event sequence is asserted,
including the preparation-phase commit point and the async close contract.
"""

from __future__ import annotations

import asyncio
import json
from typing import Any

import pytest

import falcon
import falcon.asgi
from falcon.asgi.response import _close_async_media_iterator
from falcon.media.base import BaseHandler
from falcon.media.base import handler_supports_streaming
from falcon.testing import TestClient

MEDIA_TYPE = 'application/x-device-inspection'

RECORDS = {
    'records': [
        {'device_id': 'DEV-01', 'reading': 12.5},
        {'device_id': 'DEV-02', 'reading': 13.1},
        {'device_id': 'DEV-03', 'reading': 999.0},
    ]
}


class AsyncInspectionHandler(BaseHandler):
    """Encode device inspection records as async JSON Lines chunks."""

    def __init__(self, mode: str = 'ok') -> None:
        self.mode = mode
        self.closed_count = 0

    @staticmethod
    def _encode(record: dict[str, Any]) -> bytes:
        return (json.dumps(record, ensure_ascii=False) + '\n').encode('utf-8')

    async def serialize_async_stream(self, media: object, content_type: str):
        try:
            if self.mode == 'start_fail':
                raise ValueError('illegal first sample: missing device_id')

            if self.mode == 'empty':
                return

            records = media['records']  # type: ignore[index]
            for index, record in enumerate(records):
                if self.mode == 'after_one' and index == 1:
                    raise ValueError('illegal sample at index 1: bad calibration')
                yield self._encode(record)
        finally:
            self.closed_count += 1


class AsyncOnlyHandler(BaseHandler):
    """Handler declaring only the async streaming hook."""

    async def serialize_async_stream(self, media: object, content_type: str):
        yield b'async-only\n'


class InspectionResource:
    def __init__(self, media: object = RECORDS, media_type: str = MEDIA_TYPE):
        self._media = media
        self._media_type = media_type

    async def on_get(self, req: falcon.asgi.Request, resp: falcon.asgi.Response):
        resp.content_type = self._media_type
        resp.media = self._media


def build_asgi_app(
    handler: BaseHandler, response_type: type[falcon.asgi.Response] | None = None
) -> falcon.asgi.App:
    app = falcon.asgi.App(response_type=response_type)
    app.resp_options.media_handlers[MEDIA_TYPE] = handler
    app.req_options.media_handlers[MEDIA_TYPE] = handler
    app.add_route('/inspections', InspectionResource())
    return app


def record_asgi_exchange(
    app: falcon.asgi.App, path: str = '/inspections'
) -> dict[str, Any]:
    """Drive an ASGI app and record every send event and raised error."""
    messages: list[dict[str, Any]] = []

    async def receive() -> dict[str, Any]:
        return {'type': 'http.request', 'body': b'', 'more_body': False}

    async def send(message: dict[str, Any]) -> None:
        messages.append(message)

    scope = {
        'type': 'http',
        'asgi': {'version': '3.0', 'spec_version': '2.3'},
        'http_version': '1.1',
        'method': 'GET',
        'scheme': 'http',
        'path': path,
        'raw_path': path.encode('ascii'),
        'query_string': b'',
        'headers': [(b'accept', b'application/json')],
        'client': ('127.0.0.1', 1),
        'server': ('lab', 80),
        'root_path': '',
    }

    app_error: Exception | None = None
    try:
        asyncio.run(app(scope, receive, send))
    except Exception as ex:  # noqa: BLE001 - recorded for assertions
        app_error = ex

    return {'messages': messages, 'app_error': app_error}


def _header_map(message: dict[str, Any]) -> dict[str, str]:
    return {name.decode(): value.decode() for name, value in message.get('headers', [])}


def test_async_capability_detection() -> None:
    handler = AsyncInspectionHandler()
    assert handler_supports_streaming(handler, asynchronous=True)
    assert handler_supports_streaming(handler, asynchronous=False) is False

    async_only = AsyncOnlyHandler()
    assert handler_supports_streaming(async_only, asynchronous=True)
    assert handler_supports_streaming(async_only, asynchronous=False) is False
    assert (
        handler_supports_streaming(falcon.media.JSONHandler(), asynchronous=True)
        is False
    )


def test_asgi_streaming_happy_path_events_and_close() -> None:
    handler = AsyncInspectionHandler('ok')
    exchange = record_asgi_exchange(build_asgi_app(handler))
    messages = exchange['messages']

    assert exchange['app_error'] is None
    assert messages[0]['type'] == 'http.response.start'
    assert messages[0]['status'] == 200
    headers = _header_map(messages[0])
    assert headers['content-type'] == MEDIA_TYPE
    assert 'content-length' not in headers

    body_events = [
        message for message in messages if message['type'] == 'http.response.body'
    ]
    assert [event.get('body') for event in body_events[:-1]] == [
        b'{"device_id": "DEV-01", "reading": 12.5}\n',
        b'{"device_id": "DEV-02", "reading": 13.1}\n',
        b'{"device_id": "DEV-03", "reading": 999.0}\n',
    ]
    assert all(event.get('more_body') is True for event in body_events[:-1])
    assert body_events[-1] == {'type': 'http.response.body'}
    assert handler.closed_count == 1


def test_asgi_first_sample_failure_returns_error_structure() -> None:
    handler = AsyncInspectionHandler('start_fail')
    app = build_asgi_app(handler)
    exchange = record_asgi_exchange(app)
    messages = exchange['messages']

    assert exchange['app_error'] is None
    assert messages[0]['type'] == 'http.response.start'
    assert messages[0]['status'] == 500
    headers = _header_map(messages[0])
    assert headers['content-type'] == 'application/json'
    assert headers['content-length'] == '38'

    body_events = [m for m in messages if m['type'] == 'http.response.body']
    assert len(body_events) == 1
    assert body_events[0]['body'] == b'{"title": "500 Internal Server Error"}'
    assert handler.closed_count == 1

    result = TestClient(app).simulate_get(
        '/inspections', headers={'Accept': 'application/json'}
    )
    assert result.status_code == 500
    assert result.headers['content-type'] == 'application/json'
    assert result.json == {'title': '500 Internal Server Error'}


def test_asgi_failure_after_first_chunk_truncates_and_closes() -> None:
    handler = AsyncInspectionHandler('after_one')
    exchange = record_asgi_exchange(build_asgi_app(handler))
    messages = exchange['messages']

    assert isinstance(exchange['app_error'], ValueError)
    assert str(exchange['app_error']) == 'illegal sample at index 1: bad calibration'

    assert messages[0]['type'] == 'http.response.start'
    assert messages[0]['status'] == 200
    assert _header_map(messages[0])['content-type'] == MEDIA_TYPE

    body_events = [m for m in messages if m['type'] == 'http.response.body']
    assert len(body_events) == 1
    assert body_events[0]['body'] == (b'{"device_id": "DEV-01", "reading": 12.5}\n')
    assert body_events[0]['more_body'] is True
    assert handler.closed_count == 1


def test_asgi_empty_stream_emits_empty_terminal_body() -> None:
    handler = AsyncInspectionHandler('empty')
    exchange = record_asgi_exchange(build_asgi_app(handler))
    messages = exchange['messages']

    assert exchange['app_error'] is None
    assert messages[0]['status'] == 200
    headers = _header_map(messages[0])
    assert headers['content-type'] == MEDIA_TYPE
    assert headers['content-length'] == '0'

    body_events = [m for m in messages if m['type'] == 'http.response.body']
    assert body_events == [{'type': 'http.response.body', 'body': b''}]
    assert handler.closed_count == 1


@pytest.mark.parametrize('mode', ['ok', 'empty'])
def test_asgi_custom_response_type_uses_stream_preparation(mode: str) -> None:
    class CustomResponse(falcon.asgi.Response):
        pass

    handler = AsyncInspectionHandler(mode)
    app = build_asgi_app(handler, response_type=CustomResponse)
    exchange = record_asgi_exchange(app)

    assert exchange['app_error'] is None
    body_events = [m for m in exchange['messages'] if m['type'] == 'http.response.body']
    if mode == 'ok':
        bodies = [m.get('body') for m in body_events if m.get('body')]
        assert len(bodies) == 3
    else:
        assert body_events == [{'type': 'http.response.body', 'body': b''}]
    assert handler.closed_count == 1


def test_asgi_custom_response_type_falls_back_to_render_body() -> None:
    class CustomResponse(falcon.asgi.Response):
        pass

    app = falcon.asgi.App(response_type=CustomResponse)

    class JsonResource:
        async def on_get(self, req: falcon.asgi.Request, resp: falcon.asgi.Response):
            resp.media = {'hello': 'world'}

    app.add_route('/json', JsonResource())
    exchange = record_asgi_exchange(app, path='/json')

    assert exchange['app_error'] is None
    assert exchange['messages'][0]['status'] == 200
    body_events = [m for m in exchange['messages'] if m['type'] == 'http.response.body']
    assert body_events[-1]['body'] == b'{"hello": "world"}'


def test_async_close_helper_variants() -> None:
    class AcloseOnly:
        def __init__(self) -> None:
            self.closed = False

        async def aclose(self) -> None:
            self.closed = True

    class SyncCloseNone:
        def __init__(self) -> None:
            self.closed = False

        def close(self) -> None:
            self.closed = True

    class SyncCloseAwaitable:
        def __init__(self) -> None:
            self.closed = False

        def close(self):
            async def _close() -> None:
                self.closed = True

            return _close()

    class NoClose:
        pass

    async def run() -> None:
        aclose_only = AcloseOnly()
        await _close_async_media_iterator(aclose_only)
        assert aclose_only.closed

        sync_none = SyncCloseNone()
        await _close_async_media_iterator(sync_none)
        assert sync_none.closed

        sync_awaitable = SyncCloseAwaitable()
        await _close_async_media_iterator(sync_awaitable)
        assert sync_awaitable.closed

        await _close_async_media_iterator(NoClose())

    asyncio.run(run())
