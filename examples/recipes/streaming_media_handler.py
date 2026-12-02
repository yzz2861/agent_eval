"""Streaming media handler with a first preparation phase.

This recipe serializes device inspection records as JSON Lines chunks via a
custom media handler that declares streaming output. It records the actual
WSGI start_response/body sequence and ASGI send events for two failure
points: the generator raises on its first pull (the first sample is
illegal), or it yields one chunk and then raises (a later sample is bad).

Run from the repository root with Falcon importable, for example:

    PYTHONPATH=. python examples/recipes/streaming_media_handler.py

The script prints the recorded wire events and asserts the commit-point
contract: an early failure becomes a regular 500 error structure before
success headers are committed, while a failure after the first chunk is
observable as a truncated stream with the encoder closed.
"""

from __future__ import annotations

import asyncio
import io
import json
import sys
from typing import Any

import falcon
import falcon.asgi
from falcon.media.base import BaseHandler

MEDIA_TYPE = 'application/x-device-inspection'

RECORDS: dict[str, Any] = {
    'records': [
        {'device_id': 'DEV-01', 'reading': 12.5},
        {'device_id': 'DEV-02', 'reading': 13.1},
        {'device_id': 'DEV-03', 'reading': 999.0},
    ]
}


# -- streaming-handler-snippet --
class DeviceInspectionHandler(BaseHandler):
    """Encode inspection records as JSON Lines byte chunks.

    The mode selects the fault injection point: ok streams every record,
    start_fail raises before the first chunk, after_one yields one line
    and then raises, and empty yields no chunks.
    """

    def __init__(self, mode: str = 'ok') -> None:
        self.mode = mode
        self.closed_count = 0

    @staticmethod
    def _encode_line(record: dict[str, Any]) -> bytes:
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
                yield self._encode_line(record)
        finally:
            self.closed_count += 1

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
                yield self._encode_line(record)
        finally:
            self.closed_count += 1


class WsgiInspectionResource:
    def on_get(self, req: falcon.Request, resp: falcon.Response) -> None:
        resp.content_type = MEDIA_TYPE
        resp.media = RECORDS


class AsgiInspectionResource:
    async def on_get(
        self, req: falcon.asgi.Request, resp: falcon.asgi.Response
    ) -> None:
        resp.content_type = MEDIA_TYPE
        resp.media = RECORDS


# -- evidence-recorders --
def record_wsgi(mode: str) -> dict[str, Any]:
    app = falcon.App()
    handler = DeviceInspectionHandler(mode)
    app.resp_options.media_handlers[MEDIA_TYPE] = handler
    app.req_options.media_handlers[MEDIA_TYPE] = handler
    app.add_route('/inspections', WsgiInspectionResource())
    records: list[tuple[Any, ...]] = []

    def start_response(
        status: str,
        headers: list[tuple[str, str]],
        exc_info: Any = None,
    ):
        records.append(('start_response', status, list(headers)))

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

    body = app(environ, start_response)
    chunks: list[bytes] = []
    error: Exception | None = None
    try:
        for chunk in body:
            chunks.append(chunk)
            records.append(('body_chunk', chunk))
    except Exception as ex:  # noqa: BLE001 - evidence recording
        error = ex
        records.append(('iteration_raised', type(ex).__name__, str(ex)))
    finally:
        close = getattr(body, 'close', None)
        if callable(close):
            close()
            records.append(('close', 'called'))

    return {
        'transport': 'WSGI',
        'mode': mode,
        'records': records,
        'chunks': chunks,
        'error': error,
        'closed': handler.closed_count,
    }


async def record_asgi(mode: str) -> dict[str, Any]:
    app = falcon.asgi.App()
    handler = DeviceInspectionHandler(mode)
    app.resp_options.media_handlers[MEDIA_TYPE] = handler
    app.req_options.media_handlers[MEDIA_TYPE] = handler
    app.add_route('/inspections', AsgiInspectionResource())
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
        'path': '/inspections',
        'raw_path': b'/inspections',
        'query_string': b'',
        'headers': [(b'accept', b'application/json')],
        'client': ('127.0.0.1', 1),
        'server': ('lab', 80),
        'root_path': '',
    }

    error: Exception | None = None
    try:
        await app(scope, receive, send)
    except Exception as ex:  # noqa: BLE001 - evidence recording
        error = ex

    return {
        'transport': 'ASGI',
        'mode': mode,
        'messages': messages,
        'error': error,
        'closed': handler.closed_count,
    }


def render_wsgi(result: dict[str, Any]) -> list[str]:
    lines = [f'[{result["transport"]}] mode={result["mode"]}']
    for record in result['records']:
        lines.append(f'  {record!r}')
    lines.append(f'  encoder_finally_runs={result["closed"]}')
    return lines


def render_asgi(result: dict[str, Any]) -> list[str]:
    lines = [f'[{result["transport"]}] mode={result["mode"]}']
    for message in result['messages']:
        view = dict(message)
        if 'headers' in view:
            view['headers'] = [
                (name.decode(), value.decode()) for name, value in message['headers']
            ]
        lines.append(f'  send {view!r}')
    lines.append(f'  app_raised={result["error"]!r}')
    lines.append(f'  encoder_finally_runs={result["closed"]}')
    return lines


def assert_evidence(results: list[dict[str, Any]]) -> None:
    by_key = {(r['transport'], r['mode']): r for r in results}

    early_wsgi = by_key[('WSGI', 'start_fail')]
    assert early_wsgi['records'][0][1] == '500 Internal Server Error'
    assert early_wsgi['chunks'] == [b'{"title": "500 Internal Server Error"}']
    assert early_wsgi['error'] is None

    early_asgi = by_key[('ASGI', 'start_fail')]
    assert early_asgi['messages'][0]['status'] == 500
    assert early_asgi['messages'][-1]['body'] == (
        b'{"title": "500 Internal Server Error"}'
    )
    assert early_asgi['error'] is None

    late_wsgi = by_key[('WSGI', 'after_one')]
    assert late_wsgi['records'][0][1] == '200 OK'
    assert len(late_wsgi['chunks']) == 1
    assert isinstance(late_wsgi['error'], ValueError)
    assert late_wsgi['closed'] == 1

    late_asgi = by_key[('ASGI', 'after_one')]
    assert late_asgi['messages'][0]['status'] == 200
    body_events = [
        m for m in late_asgi['messages'] if m['type'] == 'http.response.body'
    ]
    assert len(body_events) == 1
    assert body_events[0]['more_body'] is True
    assert isinstance(late_asgi['error'], ValueError)
    assert late_asgi['closed'] == 1


def main() -> int:
    results: list[dict[str, Any]] = []
    output: list[str] = ['Device inspection streaming media - actual send records']

    for mode in ('start_fail', 'after_one', 'ok', 'empty'):
        result = record_wsgi(mode)
        results.append(result)
        output.extend(render_wsgi(result))

    async def collect_asgi() -> None:
        for mode in ('start_fail', 'after_one', 'ok', 'empty'):
            result = await record_asgi(mode)
            results.append(result)
            output.extend(render_asgi(result))

    asyncio.run(collect_asgi())

    assert_evidence(results)
    output.append('')
    output.append('All evidence assertions passed.')

    print('\n'.join(output))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
