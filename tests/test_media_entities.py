import json

import pytest

import falcon
from falcon import media
from falcon import testing
from falcon.app import _ClosingBodyIterable
from falcon.app import _EmptyClosingIterable


class TrackingHandler(media.JSONHandler):
    def __init__(self):
        self.serialized = []
        super().__init__(dumps=self._dumps)

    def _dumps(self, value):
        self.serialized.append(value)
        return json.dumps(value, sort_keys=True)


class MediaEntityResource:
    def __init__(self):
        self.closed = False
        self.entity = None

    def _create_entity(self, req, resp):
        document = {
            'id': 'room-1',
            'profile': {'name': 'Rebuild room', 'status': 'draft'},
            'receipt': {'token': 'initial'},
        }
        entity = media.MediaEntity(document)
        entity.capture(
            'receipt',
            fields=('id', 'receipt'),
            close=lambda: setattr(self, 'closed', True),
        )
        entity.value['profile']['status'] = 'ready'
        entity.value['receipt']['token'] = 'final'
        entity.select('receipt')
        resp.media = entity
        self.entity = entity

    def on_get(self, req, resp):
        self._create_entity(req, resp)

    async def on_get_async(self, req, resp):
        self._create_entity(req, resp)


class ConditionalResource(MediaEntityResource):
    def _create_entity(self, req, resp):
        super()._create_entity(req, resp)
        resp.media_entity.apply_conditional(req, resp, name='receipt')

    def on_get(self, req, resp):
        self._create_entity(req, resp)


class AsyncConditionalResource(ConditionalResource):
    def _create_entity(self, req, resp):
        document = {'id': 'room-1', 'receipt': {'token': 'final'}}
        entity = media.MediaEntity(document)
        entity.capture(
            'receipt',
            fields=('id', 'receipt'),
            close=lambda: setattr(self, 'closed', True),
        )
        resp.media = entity
        self.entity = entity

    async def on_get(self, req, resp):
        self._create_entity(req, resp)
        await resp.media_entity.apply_conditional_async(req, resp, name='receipt')


@pytest.fixture(params=[True, False], ids=['asgi', 'wsgi'])
def client(request):
    resource = MediaEntityResource()
    app = falcon.asgi.App() if request.param else falcon.App()
    app.add_route('/rooms', resource, suffix='async' if request.param else '')
    return testing.TestClient(app), resource


def test_representation_preserves_snapshot_and_current_value(client):
    test_client, resource = client

    result = test_client.simulate_get('/rooms')

    assert result.status_code == 200
    assert result.json == {
        'id': 'room-1',
        'receipt': {'token': 'initial'},
    }
    assert resource.entity.value['profile']['status'] == 'ready'
    assert resource.entity.get('receipt').media == {
        'id': 'room-1',
        'receipt': {'token': 'initial'},
    }
    assert resource.closed


def test_snapshot_is_deeply_independent_from_later_mutation(client):
    test_client, resource = client
    test_client.simulate_get('/rooms')

    resource.entity.value['receipt']['token'] = 'mutated'

    assert resource.entity.get('receipt').media['receipt']['token'] == 'initial'


def test_shallow_capture_shares_selected_nested_values():
    entity = media.MediaEntity({'id': 'room-1', 'profile': {'status': 'draft'}})
    representation = entity.capture('default', fields=('profile',), deep=False)

    entity.value['profile']['status'] = 'ready'

    assert representation.media['profile']['status'] == 'ready'


def test_field_selection_requires_mapping():
    entity = media.MediaEntity(['room-1'])

    with pytest.raises(TypeError, match='field selection requires a mapping'):
        entity.capture('invalid', fields=('id',))


def test_selector_and_non_deep_default_capture_are_supported():
    document = {'profile': {'status': 'draft'}}
    entity = media.MediaEntity(document)

    selected = entity.capture(
        'status', selector=lambda value: value['profile'], deep=False
    )
    default = entity.capture('default', deep=False)

    document['profile']['status'] = 'ready'
    assert selected.media['status'] == 'ready'
    assert default.media is document


def test_default_representation_uses_configured_handler_and_closes():
    closed = []
    entity = media.MediaEntity({'id': 'room-1'})
    representation = entity.selected
    representation.close = lambda: closed.append(True)

    resp = falcon.Response()
    resp.media = entity

    assert json.loads(resp.render_body().decode()) == {'id': 'room-1'}
    entity.close()
    assert closed == [True]


def test_representation_render_is_cached_for_sync_and_async():
    class TrackingHandler(media.BaseHandler):
        def __init__(self):
            self.calls = 0

        def serialize(self, media, content_type):
            self.calls += 1
            return b'body'

        async def serialize_async(self, media, content_type):
            self.calls += 1
            return b'body'

    handler = TrackingHandler()
    representation = media.MediaRepresentation({'id': 'room-1'})
    async_representation = media.MediaRepresentation({'id': 'room-1'})

    assert representation.render(handler, falcon.MEDIA_JSON) == b'body'
    assert representation.render(handler, falcon.MEDIA_JSON) == b'body'
    assert (
        falcon.async_to_sync(
            async_representation.render_async, handler, falcon.MEDIA_JSON
        )
        == b'body'
    )
    assert (
        falcon.async_to_sync(
            async_representation.render_async, handler, falcon.MEDIA_JSON
        )
        == b'body'
    )
    assert handler.calls == 2


def test_explicit_etag_and_unknown_representation_are_handled():
    handler = media.JSONHandler()
    entity = media.MediaEntity({'id': 'room-1'})
    representation = entity.capture('default', etag='explicit', deep=False)

    assert representation.get_etag(handler, falcon.MEDIA_JSON) == 'explicit'
    with pytest.raises(KeyError, match='unknown media representation'):
        entity.get('missing')


def test_conditional_helpers_accept_explicit_handler_and_content_type():
    class Request:
        if_match = None
        if_none_match = None

    handler = media.JSONHandler()
    response = falcon.Response()
    entity = media.MediaEntity({'id': 'room-1'})
    entity.capture('default')

    assert entity.apply_conditional(
        Request(),
        response,
        handler=handler,
        content_type=falcon.MEDIA_JSON,
    )
    assert response.content_type == falcon.MEDIA_JSON

    async_response = falcon.asgi.Response()
    async_entity = media.MediaEntity({'id': 'room-1'})
    async_entity.capture('default')
    assert falcon.async_to_sync(
        async_entity.apply_conditional_async,
        Request(),
        async_response,
        handler=handler,
        content_type=falcon.MEDIA_JSON,
    )
    assert async_response.content_type == falcon.MEDIA_JSON


def test_entity_render_helpers_use_selected_representation():
    handler = media.JSONHandler()
    entity = media.MediaEntity({'id': 'room-1'})

    assert json.loads(entity.render(handler, falcon.MEDIA_JSON)) == {'id': 'room-1'}
    assert json.loads(
        falcon.async_to_sync(entity.render_async, handler, falcon.MEDIA_JSON)
    ) == {'id': 'room-1'}


def test_response_without_entity_exposes_none_entity():
    response = falcon.Response()
    response.media = {'id': 'room-1'}

    assert response.media == {'id': 'room-1'}
    assert response.media_entity is None
    response._close_media()
    falcon.async_to_sync(response._close_media_async)


def test_response_media_unwraps_selected_entity_media():
    response = falcon.Response()
    response.media = media.MediaEntity({'id': 'room-1'})

    assert response.media == {'id': 'room-1'}


def test_wsgi_closing_iterables_invoke_media_and_body_close():
    closed = []

    class Body:
        def __iter__(self):
            return iter([b'one', b'two'])

        def close(self):
            closed.append('body')

    body = _ClosingBodyIterable(Body(), lambda: closed.append('media'))
    assert list(body) == [b'one', b'two']
    body.close()
    assert closed == ['media', 'body']

    empty = _EmptyClosingIterable(lambda: closed.append('empty'))
    assert list(empty) == []
    empty.close()
    assert closed == ['media', 'body', 'empty']


def test_configured_json_handler_serializes_selected_representation():
    resource = MediaEntityResource()
    handler = TrackingHandler()
    app = falcon.App()
    app.resp_options.media_handlers[falcon.MEDIA_JSON] = handler
    app.add_route('/rooms', resource)

    test_client = testing.TestClient(app)
    result = test_client.simulate_get('/rooms')

    assert result.json == {
        'id': 'room-1',
        'receipt': {'token': 'initial'},
    }
    assert handler.serialized[-1] == {
        'id': 'room-1',
        'receipt': {'token': 'initial'},
    }


def test_wsgi_serialization_error_closes_entity():
    def fail_on_entity(media):
        if 'id' in media:
            raise RuntimeError('boom')
        return json.dumps(media).encode()

    failing_handler = media.JSONHandler(dumps=fail_on_entity)

    resource = MediaEntityResource()
    app = falcon.App()
    app.resp_options.media_handlers[falcon.MEDIA_JSON] = failing_handler
    app.add_route('/rooms', resource)

    result = testing.TestClient(app).simulate_get('/rooms')

    assert result.status_code == 500
    assert resource.closed


def test_conditional_read_uses_representation_etag_and_closes_entity():
    resource = ConditionalResource()
    app = falcon.App()
    app.add_route('/rooms', resource)
    test_client = testing.TestClient(app)

    first = test_client.simulate_get('/rooms')
    etag = first.headers['ETag']
    assert resource.closed
    resource.closed = False

    second = test_client.simulate_get('/rooms', headers={'If-None-Match': etag})

    assert second.status_code == 304
    assert second.headers['ETag'] == etag
    assert second.content == b''
    assert resource.closed


def test_async_conditional_read_uses_representation_etag():
    resource = AsyncConditionalResource()
    app = falcon.asgi.App()
    app.add_route('/rooms', resource)
    test_client = testing.TestClient(app)

    first = test_client.simulate_get('/rooms')
    etag = first.headers['ETag']
    assert resource.closed
    resource.closed = False
    second = test_client.simulate_get('/rooms', headers={'If-None-Match': etag})

    assert second.status_code == 304
    assert second.headers['ETag'] == etag
    assert resource.closed


def test_async_conditional_read_accepts_explicit_etag():
    class ExplicitResource:
        async def on_get(self, req, resp):
            entity = media.MediaEntity({'id': 'room-1'})
            entity.capture('default', etag='explicit')
            resp.media = entity
            await resp.media_entity.apply_conditional_async(req, resp)

    app = falcon.asgi.App()
    app.add_route('/rooms', ExplicitResource())
    client = testing.TestClient(app)

    result = client.simulate_get('/rooms', headers={'If-None-Match': '"explicit"'})

    assert result.status_code == 304
    assert result.headers['ETag'] == '"explicit"'


def test_async_render_body_does_not_set_content_type_for_304():
    response = falcon.asgi.Response()
    response.media = {'id': 'room-1'}
    response.status = falcon.HTTP_304

    assert falcon.async_to_sync(response.render_body)
    assert response.content_type is None


def test_async_if_match_rejects_stale_etag_and_closes():
    resource = AsyncConditionalResource()
    app = falcon.asgi.App()
    app.add_route('/rooms', resource)

    result = testing.TestClient(app).simulate_get(
        '/rooms', headers={'If-Match': '"stale"'}
    )

    assert result.status_code == 412
    assert resource.closed


def test_async_representation_close_hook_can_be_awaitable():
    closed = []

    class AsyncResource:
        async def on_get(self, req, resp):
            entity = media.MediaEntity({'id': 'room-1'})

            async def close():
                closed.append('closed')

            entity.capture('default', close=close)
            resp.media = entity

    app = falcon.asgi.App()
    app.add_route('/rooms', AsyncResource())

    result = testing.TestClient(app).simulate_get('/rooms')

    assert result.status_code == 200
    assert closed == ['closed']


def test_close_is_idempotent_for_sync_and_async_hooks():
    closed = []
    entity = media.MediaEntity({'id': 'room-1'})
    entity.capture('default', close=lambda: closed.append(True))

    entity.close()
    entity.close()
    assert closed == [True]

    closed.clear()
    async_entity = media.MediaEntity({'id': 'room-1'})
    async_entity.capture('default', close=lambda: closed.append(True))
    falcon.async_to_sync(async_entity.close_async)
    falcon.async_to_sync(async_entity.close_async)
    assert closed == [True]


def test_asgi_serialization_error_closes_entity():
    def fail_on_entity(media):
        if 'id' in media:
            raise RuntimeError('boom')
        return json.dumps(media).encode()

    failing_handler = media.JSONHandler(dumps=fail_on_entity)

    class AsyncResource:
        async def on_get(self, req, resp):
            entity = media.MediaEntity({'id': 'room-1'})
            entity.capture('default', close=lambda: closed.append(True))
            resp.media = entity

    closed = []
    app = falcon.asgi.App()
    app.resp_options.media_handlers[falcon.MEDIA_JSON] = failing_handler
    app.add_route('/rooms', AsyncResource())

    result = testing.TestClient(app).simulate_get('/rooms')

    assert result.status_code == 500
    assert closed == [True]


def test_if_match_rejects_stale_etag():
    resource = ConditionalResource()
    app = falcon.App()
    app.add_route('/rooms', resource)

    result = testing.TestClient(app).simulate_get(
        '/rooms', headers={'If-Match': '"stale"'}
    )

    assert result.status_code == 412
    assert resource.closed


def test_if_match_wildcard_allows_representation():
    resource = ConditionalResource()
    app = falcon.App()
    app.add_route('/rooms', resource)

    result = testing.TestClient(app).simulate_get('/rooms', headers={'If-Match': '*'})

    assert result.status_code == 200


def test_weak_etag_does_not_match_weak_precondition():
    document = {'id': 'room-1', 'receipt': {'token': 'initial'}}
    app = falcon.App()

    class WeakResource(MediaEntityResource):
        def on_get(self, req, resp):
            entity = media.MediaEntity(document)
            entity.capture('receipt', weak=True)
            resp.media = entity
            entity.apply_conditional(req, resp, name='receipt')

    app.add_route('/weak', WeakResource())
    client = testing.TestClient(app)
    etag = client.simulate_get('/weak').headers['ETag']
    assert etag.startswith('W/"')

    result = client.simulate_get('/weak', headers={'If-None-Match': etag})

    assert result.status_code == 200
