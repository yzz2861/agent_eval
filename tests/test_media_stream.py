"""Tests for streaming media handlers on the WSGI surface.

These tests drive the WSGI app with a recording start_response callable and
a manual body iteration so that the exact records handed to the server or
gateway are asserted, including the preparation-phase commit point and the
close contract.
"""

from __future__ import annotations

import asyncio
import io
import json
import sys
from typing import Any

import pytest

import falcon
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


class InspectionStreamHandler(BaseHandler):
    """Encode device inspection records as JSON Lines chunks.

    The mode selects the generator failure or empty behavior used by the
    tests. closed_count tracks how often the generator finally block runs,
    proving that the stream is released.
    """

    def __init__(self, mode: str = 'ok') -> None:
        self.mode = mode
        self.closed_count = 0

    @staticmethod
    def _encode(record: dict[str, Any]) -> bytes:
        return (json.dumps(record, ensure_ascii=False) + '\n').encode('utf-8')

    def serialize_stream(self, media: object, content_type: str):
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


class PlainBytesHandler(BaseHandler):
    """Minimal buffered handler without a streaming override."""

    def serialize(self, media: object, content_type: str) -> bytes:
        return json.dumps(media).encode('utf-8')


class BareIteratorStream:
    """A chunk iterator without a close method."""

    def __init__(self, chunks: list[bytes]) -> None:
        self._chunks = list(chunks)

    def __iter__(self) -> BareIteratorStream:
        return self

    def __next__(self) -> bytes:
        if not self._chunks:
            raise StopIteration
        return self._chunks.pop(0)


class BareIteratorHandler(BaseHandler):
    """Streaming handler returning a close-less iterator."""

    def serialize_stream(self, media: object, content_type: str):
        return BareIteratorStream([b'one\n', b'two\n'])


class InspectionResource:
    def __init__(self, media: object = RECORDS, media_type: str = MEDIA_TYPE):
        self._media = media
        self._media_type = media_type

    def on_get(self, req: falcon.Request, resp: falcon.Response) -> None:
        resp.content_type = self._media_type
        resp.media = self._media


def build_app(handler: BaseHandler) -> falcon.App:
    app = falcon.App()
    app.resp_options.media_handlers[MEDIA_TYPE] = handler
    app.req_options.media_handlers[MEDIA_TYPE] = handler
    app.add_route('/inspections', InspectionResource())
    return app


def record_wsgi_exchange(app: falcon.App) -> dict[str, Any]:
    """Drive a WSGI app and record start, chunks, errors, and close."""
    records: list[tuple[Any, ...]] = []

    def start_response(
        status: str,
        headers: list[tuple[str, str]],
        exc_info: Any = None,
    ):
        records.append(('start', status, list(headers)))

        def write(data: bytes) -> None:
            records.append(('write', data))

        return write

    environ = {
        'REQUEST_METHOD': 'GET',
        'PATH_INFO': '/inspections',
        'SERVER_NAME': 'lab',
        'SERVER_PORT': '80',
        'wsgi.url_scheme': 'http',
        'wsgi.input': io.BytesIO(b''),
        'wsgi.errors': sys.stderr,
        'HTTP_ACCEPT': 'application/json',
    }

    body_iterable = app(environ, start_response)
    records.append(('app_returned', type(body_iterable).__name__))

    chunks: list[bytes] = []
    iteration_error: Exception | None = None
    try:
        for chunk in body_iterable:
            chunks.append(chunk)
            records.append(('chunk', chunk))
    except Exception as ex:  # noqa: BLE001 - recorded for assertions
        iteration_error = ex
        records.append(('iteration_error', type(ex).__name__, str(ex)))
    finally:
        close = getattr(body_iterable, 'close', None)
        if callable(close):
            close()
            records.append(('close', 'called'))

    return {
        'records': records,
        'chunks': chunks,
        'iteration_error': iteration_error,
    }


def test_handler_capability_detection() -> None:
    assert handler_supports_streaming(InspectionStreamHandler(), asynchronous=False)
    assert (
        handler_supports_streaming(InspectionStreamHandler(), asynchronous=True)
        is False
    )
    assert handler_supports_streaming(PlainBytesHandler(), asynchronous=False) is False
    assert handler_supports_streaming(PlainBytesHandler(), asynchronous=True) is False
    assert (
        handler_supports_streaming(falcon.media.JSONHandler(), asynchronous=False)
        is False
    )


def test_base_handler_streaming_defaults_raise_not_implemented() -> None:
    handler = BaseHandler()

    with pytest.raises(NotImplementedError):
        handler.serialize_stream(None, MEDIA_TYPE)

    async def check_async_default() -> None:
        with pytest.raises(NotImplementedError):
            await handler.serialize_async_stream(None, MEDIA_TYPE)

    asyncio.run(check_async_default())


def test_default_media_type_is_used_when_content_type_unset() -> None:
    app = falcon.App()

    class Resource:
        def on_get(self, req: falcon.Request, resp: falcon.Response) -> None:
            resp.media = {'hello': 'world'}

    app.add_route('/default', Resource())
    result = TestClient(app).simulate_get('/default')
    assert result.status_code == 200
    assert result.json == {'hello': 'world'}


def test_streaming_happy_path_records_all_chunks_and_closes() -> None:
    handler = InspectionStreamHandler('ok')
    exchange = record_wsgi_exchange(build_app(handler))

    start = exchange['records'][0]
    assert start[0] == 'start'
    assert start[1] == '200 OK'
    headers = dict(start[2])
    assert headers['content-type'] == MEDIA_TYPE
    assert 'content-length' not in headers

    assert exchange['chunks'] == [
        b'{"device_id": "DEV-01", "reading": 12.5}\n',
        b'{"device_id": "DEV-02", "reading": 13.1}\n',
        b'{"device_id": "DEV-03", "reading": 999.0}\n',
    ]
    assert exchange['iteration_error'] is None
    assert ('close', 'called') in exchange['records']
    assert handler.closed_count == 1


def test_first_sample_failure_yields_regular_error_structure() -> None:
    handler = InspectionStreamHandler('start_fail')
    app = build_app(handler)
    exchange = record_wsgi_exchange(app)

    start = exchange['records'][0]
    assert start[1] == '500 Internal Server Error'
    headers = dict(start[2])
    assert headers['content-type'] == 'application/json'

    assert exchange['chunks'] == [b'{"title": "500 Internal Server Error"}']
    assert exchange['iteration_error'] is None
    assert handler.closed_count == 1

    client = TestClient(app)
    result = client.simulate_get('/inspections', headers={'Accept': 'application/json'})
    assert result.status_code == 500
    assert result.headers['content-type'] == 'application/json'
    assert result.json == {'title': '500 Internal Server Error'}


def test_failure_after_first_chunk_truncates_and_releases() -> None:
    handler = InspectionStreamHandler('after_one')
    exchange = record_wsgi_exchange(build_app(handler))

    start = exchange['records'][0]
    assert start[1] == '200 OK'
    assert dict(start[2])['content-type'] == MEDIA_TYPE

    assert exchange['chunks'] == [
        b'{"device_id": "DEV-01", "reading": 12.5}\n',
    ]
    assert isinstance(exchange['iteration_error'], ValueError)
    assert str(exchange['iteration_error']) == (
        'illegal sample at index 1: bad calibration'
    )
    assert ('close', 'called') in exchange['records']
    assert handler.closed_count == 1

    record_kinds = [record[0] for record in exchange['records']]
    assert record_kinds.index('start') < record_kinds.index('chunk')
    assert 'iteration_error' in record_kinds


def test_empty_stream_uses_empty_body_contract() -> None:
    handler = InspectionStreamHandler('empty')
    exchange = record_wsgi_exchange(build_app(handler))

    start = exchange['records'][0]
    assert start[1] == '200 OK'
    headers = dict(start[2])
    assert headers['content-type'] == MEDIA_TYPE
    assert headers['content-length'] == '0'
    assert exchange['chunks'] == []
    assert exchange['iteration_error'] is None
    assert handler.closed_count == 1


def test_buffered_handler_still_renders_via_serialize() -> None:
    app = falcon.App()
    app.resp_options.media_handlers[MEDIA_TYPE] = PlainBytesHandler()
    app.add_route('/inspections', InspectionResource())

    result = TestClient(app).simulate_get('/inspections')
    assert result.status_code == 200
    assert result.headers['content-type'] == MEDIA_TYPE
    assert result.json == RECORDS


def test_stream_without_close_method_is_supported() -> None:
    app = falcon.App()
    handler = BareIteratorHandler()
    app.resp_options.media_handlers[MEDIA_TYPE] = handler
    app.add_route('/inspections', InspectionResource())

    exchange = record_wsgi_exchange(app)
    assert exchange['chunks'] == [b'one\n', b'two\n']
    assert exchange['iteration_error'] is None
    assert ('close', 'called') in exchange['records']


def test_prepare_hook_skipped_for_text_response() -> None:
    app = falcon.App()

    class Resource:
        def on_get(self, req: falcon.Request, resp: falcon.Response) -> None:
            resp.text = 'plain text'

    app.add_route('/text', Resource())
    result = TestClient(app).simulate_get('/text')
    assert result.status_code == 200
    assert result.text == 'plain text'


@pytest.mark.parametrize('mode', ['start_fail', 'after_one'])
def test_early_and_late_failures_are_distinct_at_commit_point(mode: str) -> None:
    # The regular error structure is only possible before success headers commit.
    exchange = record_wsgi_exchange(build_app(InspectionStreamHandler(mode)))
    status = exchange['records'][0][1]

    if mode == 'start_fail':
        assert status == '500 Internal Server Error'
        assert exchange['chunks'] == [b'{"title": "500 Internal Server Error"}']
    else:
        assert status == '200 OK'
        assert len(exchange['chunks']) == 1
        assert exchange['iteration_error'] is not None
