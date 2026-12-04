import asyncio
import io
import json

import pytest

import falcon
from falcon import errors
from falcon import media
from falcon import testing
import falcon.asgi


def create_client(asgi, handler=None, resource=None):
    handler = handler or media.NDJSONHandler()
    if resource is None:
        resource = ReceiptResourceAsync() if asgi else ReceiptResource()

    app_cls = falcon.asgi.App if asgi else falcon.App
    app = app_cls()
    app.add_route('/', resource)

    extra_handlers = {falcon.MEDIA_NDJSON: handler}
    app.req_options.media_handlers.update(extra_handlers)
    app.resp_options.media_handlers.update(extra_handlers)

    client = testing.TestClient(app)
    client.resource = resource

    return client


def receipt_dict(receipt):
    return {
        'items': receipt.items,
        'indices': receipt.indices,
        'errors': [
            {'index': error.index, 'reason': error.reason} for error in receipt.errors
        ],
        'truncated': receipt.truncated,
        'ok': receipt.ok,
    }


class ReceiptResource:
    def on_post(self, req, resp):
        self.captured_receipt = req.get_media()
        resp.media = receipt_dict(self.captured_receipt)


class ReceiptResourceAsync:
    async def on_post(self, req, resp):
        self.captured_receipt = await req.get_media()
        resp.media = receipt_dict(self.captured_receipt)


@pytest.fixture()
def client(asgi):
    return create_client(asgi)


def test_not_enabled_by_default(asgi):
    app_cls = falcon.asgi.App if asgi else falcon.App
    app = app_cls()
    app.add_route('/', ReceiptResourceAsync() if asgi else ReceiptResource())

    client = testing.TestClient(app)
    result = client.simulate_post(
        '/', body=b'{"sensor": 1}', headers={'Content-Type': falcon.MEDIA_NDJSON}
    )

    assert result.status_code == 415


def test_deserialize_valid_payload(client):
    body = b'{"sensor": 1}\n{"sensor": 2}\n{"sensor": 3}\n'
    result = client.simulate_post(
        '/', body=body, headers={'Content-Type': falcon.MEDIA_NDJSON}
    )

    assert result.status_code == 200
    assert result.json == {
        'items': [{'sensor': 1}, {'sensor': 2}, {'sensor': 3}],
        'indices': [0, 1, 2],
        'errors': [],
        'truncated': False,
        'ok': True,
    }


def test_malformed_and_too_long_lines_do_not_stop_parsing(asgi):
    handler = media.NDJSONHandler(max_line_length=24)
    client = create_client(asgi, handler=handler)

    body = (
        b'{"sensor": 1}\n'
        b'{broken json\n'
        b'{"sensor": "way too long value"}\n'
        b'{"sensor": 2}\n'
    )
    result = client.simulate_post(
        '/', body=body, headers={'Content-Type': falcon.MEDIA_NDJSON}
    )

    assert result.status_code == 200
    assert result.json == {
        'items': [{'sensor': 1}, {'sensor': 2}],
        'indices': [0, 3],
        'errors': [
            {'index': 1, 'reason': 'malformed'},
            {'index': 2, 'reason': 'too_long'},
        ],
        'truncated': False,
        'ok': False,
    }


def test_blank_lines_are_skipped(client):
    body = b'{"sensor": 1}\n\n   \n{"sensor": 2}'
    result = client.simulate_post(
        '/', body=body, headers={'Content-Type': falcon.MEDIA_NDJSON}
    )

    assert result.status_code == 200
    assert result.json['items'] == [{'sensor': 1}, {'sensor': 2}]
    assert result.json['indices'] == [0, 3]
    assert result.json['errors'] == []


def test_empty_body_raises_media_not_found(client):
    result = client.simulate_post(
        '/', body=b'', headers={'Content-Type': falcon.MEDIA_NDJSON}
    )

    assert result.status_code == 400


def test_max_body_size_is_enforced(asgi):
    handler = media.NDJSONHandler(max_body_size=16)
    client = create_client(asgi, handler=handler)

    result = client.simulate_post(
        '/',
        body=b'{"sensor": 1}\n{"sensor": 2}\n',
        headers={'Content-Type': falcon.MEDIA_NDJSON},
    )

    assert result.status_code == 413


def test_max_body_size_ignores_content_length_mismatch():
    handler = media.NDJSONHandler(max_body_size=16)

    with pytest.raises(errors.HTTPContentTooLarge):
        handler.deserialize(
            io.BytesIO(b'{"sensor": 1}\n{"sensor": 2}\n'),
            falcon.MEDIA_NDJSON,
            None,
        )


def test_max_body_size_within_limit():
    handler = media.NDJSONHandler(max_body_size=64)

    receipt = handler.deserialize(
        io.BytesIO(b'{"sensor": 1}\n'), falcon.MEDIA_NDJSON, 13
    )

    assert receipt.items == [{'sensor': 1}]


def test_max_body_size_async_without_content_length():
    handler = media.NDJSONHandler(max_body_size=16)

    class Stream:
        def __init__(self, data):
            self._data = data

        async def read(self, size=None):
            if size is None:
                return self._data
            return self._data[:size]

    async def run():
        receipt = await handler.deserialize_async(
            Stream(b'{"a": 1}\n'), falcon.MEDIA_NDJSON, None
        )
        assert receipt.items == [{'a': 1}]

        with pytest.raises(errors.HTTPContentTooLarge):
            await handler.deserialize_async(
                Stream(b'{"sensor": 1}\n{"sensor": 2}\n'),
                falcon.MEDIA_NDJSON,
                None,
            )

    asyncio.run(run())


def test_max_lines_marks_receipt_as_truncated(asgi):
    handler = media.NDJSONHandler(max_lines=2)
    client = create_client(asgi, handler=handler)

    body = b'{"sensor": 1}\n{"sensor": 2}\n{"sensor": 3}\n'
    result = client.simulate_post(
        '/', body=body, headers={'Content-Type': falcon.MEDIA_NDJSON}
    )

    assert result.status_code == 200
    assert result.json == {
        'items': [{'sensor': 1}, {'sensor': 2}],
        'indices': [0, 1],
        'errors': [],
        'truncated': True,
        'ok': False,
    }


def test_serialize_response(asgi):
    class Resource:
        def on_get(self, req, resp):
            resp.content_type = falcon.MEDIA_NDJSON
            resp.media = [{'sensor': 1}, {'sensor': 2}]

    class ResourceAsync:
        async def on_get(self, req, resp):
            resp.content_type = falcon.MEDIA_NDJSON
            resp.media = [{'sensor': 1}, {'sensor': 2}]

    client = create_client(asgi, resource=ResourceAsync() if asgi else Resource())
    result = client.simulate_get('/')

    assert result.status_code == 200
    assert result.content == b'{"sensor": 1}\n{"sensor": 2}\n'


def test_serialize_empty():
    handler = media.NDJSONHandler()
    assert handler.serialize([], falcon.MEDIA_NDJSON) == b''


def test_custom_dumps_and_loads():
    handler = media.NDJSONHandler(
        dumps=lambda media: json.dumps(media, sort_keys=True).encode(),
        loads=lambda line: json.loads(line.upper()),
    )

    receipt = handler.parse_lines([b'{"a": 1}'])
    assert receipt.items == [{'A': 1}]
    assert handler.serialize([{'b': 2, 'a': 1}], falcon.MEDIA_NDJSON) == (
        b'{"a": 1, "b": 2}\n'
    )


def test_custom_loads_nonstandard_error():
    class CustomError(Exception):
        pass

    def loads(line):
        if line == 'frozenset({1})':
            raise CustomError('nope')
        return json.loads(line)

    handler = media.NDJSONHandler(loads=loads)
    receipt = handler.parse_lines([b'{"a": 1}', b'not json'])

    assert receipt.items == [{'a': 1}]
    assert receipt.errors == [media.NDJSONLineError(1, 'malformed')]


def test_parse_lines_reused_by_business_logic():
    handler = media.NDJSONHandler(max_line_length=16)

    receipt = handler.parse_lines(
        [b'{"a": 1}', b'{broken', b'{"b": "0123456789012345"}', b'{"c": 3}']
    )

    assert receipt.items == [{'a': 1}, {'c': 3}]
    assert receipt.indices == [0, 3]
    assert receipt.errors == [
        media.NDJSONLineError(1, media.NDJSONLineError.MALFORMED),
        media.NDJSONLineError(2, media.NDJSONLineError.TOO_LONG),
    ]
    assert not receipt.ok


def test_line_error_representation():
    error = media.NDJSONLineError(7, 'malformed')

    assert repr(error) == "NDJSONLineError(index=7, reason='malformed')"
    assert error == media.NDJSONLineError(7, 'malformed')
    assert error != media.NDJSONLineError(7, 'too_long')
    assert error != 'not a line error'


def test_media_container_protocol():
    receipt = media.NDJSONMedia()
    receipt.items.extend([1, 2])
    receipt.indices.extend([0, 2])

    assert len(receipt) == 2
    assert list(receipt) == [1, 2]
    assert receipt.ok

    receipt.truncated = True
    assert not receipt.ok
