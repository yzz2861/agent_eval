import io
import json

import pytest

import falcon
from falcon import media
from falcon import testing
from falcon.asgi.stream import BoundedStream as ASGIBoundedStream
from falcon.stream import BoundedStream as WSGIBoundedStream

HANDLER_MEDIA_TYPE = falcon.MEDIA_JSON_LINES
BODY = b'{"id": 1}\n{"id": 2}\n{bad}\n{"id": 4}\n'


def test_json_lines_handler_is_not_enabled_by_default():
    handlers = media.Handlers()

    assert falcon.MEDIA_JSON_LINES not in handlers


def make_stream(asgi, body, chunk_size=None):
    if asgi:
        emitter = testing.ASGIRequestEventEmitter(body)
        if chunk_size is not None:
            emitter._chunk_size = chunk_size
        return ASGIBoundedStream(emitter, content_length=len(body))

    return WSGIBoundedStream(io.BytesIO(body), len(body))


def deserialize(asgi, handler, stream, body):
    if asgi:
        return falcon.async_to_sync(
            handler.deserialize_async,
            stream,
            HANDLER_MEDIA_TYPE,
            len(body),
        )

    return handler.deserialize(stream, HANDLER_MEDIA_TYPE, len(body))


@pytest.mark.parametrize('asgi', [False, True])
@pytest.mark.parametrize('chunk_size', [None, 1, 3, 64 * 1024])
def test_json_lines_returns_partial_result_and_first_bad_position(asgi, chunk_size):
    handler = media.JSONLinesHandler()
    stream = make_stream(asgi, BODY, chunk_size)

    result = deserialize(asgi, handler, stream, BODY)

    assert result.items == [{'id': 1}, {'id': 2}]
    assert result.complete is False
    assert result.line_number == 3
    assert result.offset == BODY.index(b'{bad}')
    assert isinstance(result.error, json.JSONDecodeError)
    with pytest.raises(json.JSONDecodeError):
        json.loads('{bad}')


def test_json_lines_uses_wsgi_stream_position_for_bad_line():
    handler = media.JSONLinesHandler()
    stream = WSGIBoundedStream(io.BytesIO(BODY), len(BODY))

    result = handler.deserialize(stream, HANDLER_MEDIA_TYPE, len(BODY))

    assert result.offset == BODY.index(b'{bad}')
    assert stream.tell() == result.offset + len(b'{bad}\n')
    assert not stream.eof


def test_json_lines_uses_asgi_stream_position_for_bad_line():
    handler = media.JSONLinesHandler()
    emitter = testing.ASGIRequestEventEmitter(BODY)
    emitter._chunk_size = 1
    stream = ASGIBoundedStream(emitter, content_length=len(BODY))

    result = falcon.async_to_sync(
        handler.deserialize_async, stream, HANDLER_MEDIA_TYPE, len(BODY)
    )

    assert result.offset == BODY.index(b'{bad}')
    assert stream.tell() == result.offset + len(b'{bad}\n')
    assert not stream.eof


@pytest.mark.parametrize('asgi', [False, True])
def test_json_lines_reports_bad_final_line_without_newline(asgi):
    body = b'1\nbad'
    stream = make_stream(asgi, body, chunk_size=1)

    result = deserialize(asgi, media.JSONLinesHandler(), stream, body)

    assert result.items == [1]
    assert result.line_number == 2
    assert result.offset == body.index(b'bad')
    assert isinstance(result.error, json.JSONDecodeError)


@pytest.mark.parametrize('asgi', [False, True])
def test_json_lines_accepts_valid_and_empty_bodies(asgi):
    handler = media.JSONLinesHandler()

    for body in (b'', b'\n', b'123\n"text"\n', b'123\r\n"text"\r\n'):
        stream = make_stream(asgi, body, chunk_size=1)
        result = deserialize(asgi, handler, stream, body)

        assert result.complete is True
        assert result.error is None
        assert result.line_number is None
        assert result.offset is None
        assert (
            result.items == []
            if not body or body in (b'\n',)
            else [
                123,
                'text',
            ]
        )


@pytest.mark.parametrize('asgi', [False, True])
def test_json_lines_uses_custom_loads_and_preserves_error(asgi):
    class CustomJSONError(ValueError):
        pass

    def loads(value):
        parsed = json.loads(value)
        if parsed == 'bad':
            raise CustomJSONError('custom failure')
        return parsed

    body = b'1\n"bad"\n3\n'
    handler = media.JSONLinesHandler(loads=loads)
    stream = make_stream(asgi, body, chunk_size=1)

    result = deserialize(asgi, handler, stream, body)

    assert result.items == [1]
    assert result.line_number == 2
    assert result.offset == body.index(b'"bad"')
    assert isinstance(result.error, CustomJSONError)
    assert str(result.error) == 'custom failure'


class CachingMiddleware:
    def process_request(self, req, resp):
        self.result = req.get_media()

    async def process_request_async(self, req, resp):
        self.result = await req.get_media()


class CachingResource:
    def __init__(self, middleware):
        self._middleware = middleware

    def on_post(self, req, resp):
        result = req.get_media()
        assert result is self._middleware.result
        resp.media = {
            'items': result.items,
            'line_number': result.line_number,
            'offset': result.offset,
            'eof': req.bounded_stream.eof,
        }

    async def on_post_async(self, req, resp):
        result = await req.get_media()
        assert result is self._middleware.result
        resp.media = {
            'items': result.items,
            'line_number': result.line_number,
            'offset': result.offset,
            'eof': req.stream.eof,
        }


@pytest.mark.parametrize('asgi', [False, True])
def test_request_media_cache_does_not_reconsume_stream(asgi):
    middleware = CachingMiddleware()
    app = (
        falcon.asgi.App(middleware=middleware)
        if asgi
        else falcon.App(middleware=middleware)
    )
    app.add_route(
        '/items', CachingResource(middleware), suffix='async' if asgi else None
    )
    app.req_options.media_handlers[falcon.MEDIA_JSON_LINES] = media.JSONLinesHandler()

    response = testing.simulate_post(
        app,
        '/items',
        body=BODY,
        headers={'Content-Type': falcon.MEDIA_JSON_LINES},
    )

    assert response.status_code == 200
    assert response.json == {
        'items': [{'id': 1}, {'id': 2}],
        'line_number': 3,
        'offset': BODY.index(b'{bad}'),
        'eof': True,
    }
