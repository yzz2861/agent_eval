import pytest

import falcon
import falcon.testing as testing


class RecordingMiddleware:
    def __init__(self, name, order, on_request=None, on_response=None):
        self.name = name
        self.order = order
        self.on_request = on_request
        self.on_response = on_response
        self.contexts = []

    def process_request(self, req, resp, context):
        self.contexts.append(context)
        self.order.append(f'{self.name}.process_request')
        context.record(f'{self.name}.request', True)
        if self.on_request:
            self.on_request(req, resp, context)

    async def process_request_async(self, req, resp, context):
        self.process_request(req, resp, context)

    def process_resource(self, req, resp, resource, params, context):
        self.contexts.append(context)
        self.order.append(f'{self.name}.process_resource')
        context.record(f'{self.name}.resource', True)

    async def process_resource_async(self, req, resp, resource, params, context):
        self.process_resource(req, resp, resource, params, context)

    def process_response(self, req, resp, resource, req_succeeded, context):
        self.contexts.append(context)
        self.order.append(f'{self.name}.process_response')
        context.record(
            f'{self.name}.response_saw',
            (req_succeeded, context.responder_ran, context.responder_succeeded),
        )
        if self.on_response:
            self.on_response(req, resp, resource, req_succeeded, context)

    async def process_response_async(
        self, req, resp, resource, req_succeeded, context
    ):
        self.process_response(req, resp, resource, req_succeeded, context)


class StageResource:
    def __init__(self, order):
        self.order = order
        self.called = False

    def on_get(self, req, resp):
        self.called = True
        context = req.middleware_context
        assert req.stage_context is context
        assert req.context.stage_context is context
        assert context.data is context.records
        assert context.route == '/inspect'
        assert context.responder_invoked is context.responder_called
        context.record('responder', 'zone-17')
        self.order.append('responder')
        resp.media = {'zone': context.records['responder']}


class FailingResource:
    def on_get(self, req, resp):
        raise falcon.HTTPError(falcon.HTTP_422)


@pytest.mark.parametrize('independent_middleware', [True, False])
def test_preflight_short_circuit_stage_context(asgi, util, independent_middleware):
    order = []
    resource = StageResource(order)

    def reject(req, resp, context):
        context.record('preflight', True)
        resp.media = {'allowed': False}
        resp.complete = True

    outer = RecordingMiddleware('outer', order)
    gate = RecordingMiddleware('gate', order, on_request=reject)
    app = util.create_app(
        asgi,
        middleware=[outer, gate],
        independent_middleware=independent_middleware,
    )
    app.add_route('/inspect', resource)

    response = testing.TestClient(app).simulate_get('/inspect')

    assert response.status == falcon.HTTP_200
    assert response.json == {'allowed': False}
    assert not resource.called
    assert order == [
        'outer.process_request',
        'gate.process_request',
        'gate.process_response',
        'outer.process_response',
    ]

    for middleware in (outer, gate):
        context = middleware.contexts[0]
        assert context.routed is False
        assert context.resource is None
        assert context.uri_template is None
        assert context.responder_called is False
        assert context.responder_ran is False
        assert context.responder_succeeded is False
        assert context.records['outer.request'] is True
        assert context.records['gate.request'] is True
        assert context.records['preflight'] is True
        assert context.records['gate.response_saw'] == (True, False, False)
        assert context.records['outer.response_saw'] == (True, False, False)
        assert [event.stage for event in context.events] == [
            'process_request',
            'process_request',
            'process_response',
            'process_response',
        ]
        assert context.cleanup_completed is True


@pytest.mark.parametrize('independent_middleware', [True, False])
def test_full_processing_stage_context(asgi, util, independent_middleware):
    order = []
    resource = StageResource(order)

    outer = RecordingMiddleware('outer', order)
    inner = RecordingMiddleware('inner', order)
    app = util.create_app(
        asgi,
        middleware=[outer, inner],
        independent_middleware=independent_middleware,
    )
    app.add_route('/inspect', resource)

    response = testing.TestClient(app).simulate_get('/inspect')

    assert response.status == falcon.HTTP_200
    assert response.json == {'zone': 'zone-17'}
    assert resource.called
    assert order == [
        'outer.process_request',
        'inner.process_request',
        'outer.process_resource',
        'inner.process_resource',
        'responder',
        'inner.process_response',
        'outer.process_response',
    ]

    for middleware in (outer, inner):
        context = middleware.contexts[-1]
        assert context.routed is True
        assert context.resource is resource
        assert context.uri_template == '/inspect'
        assert context.responder_called is True
        assert context.responder_ran is True
        assert context.responder_succeeded is True
        assert context.records['outer.request'] is True
        assert context.records['inner.request'] is True
        assert context.records['outer.resource'] is True
        assert context.records['inner.resource'] is True
        assert context.records['responder'] == 'zone-17'
        assert context.records['inner.response_saw'] == (True, True, True)
        assert context.records['outer.response_saw'] == (True, True, True)
        assert [event.stage for event in context.events] == [
            'process_request',
            'process_request',
            'process_resource',
            'process_resource',
            'responder',
            'process_response',
            'process_response',
        ]


@pytest.mark.parametrize('independent_middleware', [True, False])
def test_cleanup_exception_continues_unwinding(asgi, util, independent_middleware):
    order = []
    resource = StageResource(order)

    def raise_cleanup_error(req, resp, resource, req_succeeded, context):
        raise falcon.HTTPError(falcon.HTTP_418)

    outer = RecordingMiddleware('outer', order)
    failing = RecordingMiddleware('failing', order, on_response=raise_cleanup_error)
    inner = RecordingMiddleware('inner', order)
    app = util.create_app(
        asgi,
        middleware=[outer, failing, inner],
        independent_middleware=independent_middleware,
    )
    app.add_route('/inspect', resource)

    response = testing.TestClient(app).simulate_get('/inspect')

    assert response.status == falcon.HTTP_418
    assert resource.called
    assert order == [
        'outer.process_request',
        'failing.process_request',
        'inner.process_request',
        'outer.process_resource',
        'failing.process_resource',
        'inner.process_resource',
        'responder',
        'inner.process_response',
        'failing.process_response',
        'outer.process_response',
    ]

    context = outer.contexts[-1]
    assert context.responder_called is True
    assert context.responder_ran is True
    assert context.responder_succeeded is True
    assert len(context.cleanup_errors) == 1
    assert isinstance(context.cleanup_errors[0], falcon.HTTPError)
    assert context.req_succeeded is False
    assert context.records['inner.response_saw'] == (True, True, True)
    assert context.records['failing.response_saw'] == (True, True, True)
    assert context.records['outer.response_saw'] == (False, True, True)
    assert context.events[-1].stage == 'process_response'
    assert context.events[-1].succeeded is True
    assert context.events[-2].succeeded is False
    assert context.events[-2].exception is context.cleanup_errors[0]


def test_context_requires_opt_in(asgi, util):
    order = []

    class PlainResource:
        def on_get(self, req, resp):
            order.append('responder')
            resp.text = 'plain'

    class LegacyMiddleware:
        def process_request(self, req, resp):
            order.append('legacy.process_request')

        def process_response(self, req, resp, resource, req_succeeded):
            order.append('legacy.process_response')

    app = util.create_app(asgi, middleware=[LegacyMiddleware()])
    app.add_route('/inspect', PlainResource())

    response = testing.TestClient(app).simulate_get('/inspect')

    assert response.status == falcon.HTTP_200
    assert app._middleware_context_enabled is False
    assert order == [
        'legacy.process_request',
        'responder',
        'legacy.process_response',
    ]


def test_responder_failure_is_distinct_from_short_circuit(asgi, util):
    order = []
    middleware = RecordingMiddleware('mw', order)
    app = util.create_app(asgi, middleware=[middleware])
    app.add_route('/inspect', FailingResource())

    response = testing.TestClient(app).simulate_get('/inspect')

    assert response.status == falcon.HTTP_422
    assert order == [
        'mw.process_request',
        'mw.process_resource',
        'mw.process_response',
    ]

    context = middleware.contexts[-1]
    assert context.responder_called is True
    assert context.responder_ran is True
    assert context.responder_succeeded is False
    assert context.responder_failed is True
    assert context.req_succeeded is False
    assert context.records['mw.response_saw'] == (False, True, False)
    assert [event.stage for event in context.events] == [
        'process_request',
        'process_resource',
        'responder',
        'process_response',
    ]
    assert context.events[2].succeeded is False


def test_keyword_only_context_parameter(asgi, util):
    order = []

    class KeywordOnlyMiddleware:
        def process_request(self, req, resp, *, context):
            context.record('keyword', context.stage)
            order.append('process_request')

        async def process_request_async(self, req, resp, *, context):
            self.process_request(req, resp, context=context)

        def process_response(self, req, resp, resource, req_succeeded, *, context):
            order.append(context.records['keyword'])

        async def process_response_async(
            self, req, resp, resource, req_succeeded, *, context
        ):
            self.process_response(
                req, resp, resource, req_succeeded, context=context
            )

    class PlainResource:
        def on_get(self, req, resp):
            resp.text = 'ok'

    app = util.create_app(asgi, middleware=[KeywordOnlyMiddleware()])
    app.add_route('/inspect', PlainResource())

    response = testing.TestClient(app).simulate_get('/inspect')

    assert response.status == falcon.HTTP_200
    assert order == ['process_request', 'process_request']


def test_legacy_and_context_middleware_can_be_mixed(asgi, util):
    order = []

    class LegacyMiddleware:
        def process_request(self, req, resp):
            order.append('legacy.process_request')

        def process_response(self, req, resp, resource, req_succeeded):
            order.append('legacy.process_response')

    context_middleware = RecordingMiddleware('context', order)
    app = util.create_app(asgi, middleware=[LegacyMiddleware(), context_middleware])
    app.add_route('/inspect', StageResource(order))

    response = testing.TestClient(app).simulate_get('/inspect')

    assert response.status == falcon.HTTP_200
    assert response.json == {'zone': 'zone-17'}
    assert order == [
        'legacy.process_request',
        'context.process_request',
        'context.process_resource',
        'responder',
        'context.process_response',
        'legacy.process_response',
    ]


def test_dict_context_gets_stage_context(asgi, util):
    RequestClass = falcon.asgi.Request if asgi else falcon.Request

    class DictRequest(RequestClass):
        context_type = dict

    class DictResource:
        def on_get(self, req, resp):
            assert req.context['middleware_context'] is req.middleware_context
            assert req.context['stage_context'] is req.middleware_context
            resp.text = 'ok'

    middleware = RecordingMiddleware('context', [])
    app = util.create_app(
        asgi, request_type=DictRequest, middleware=[middleware]
    )
    app.add_route('/inspect', DictResource())

    response = testing.TestClient(app).simulate_get('/inspect')

    assert response.status == falcon.HTTP_200
    assert middleware.contexts[-1].responder_called is True


def test_positional_only_context_parameter(asgi, util):
    order = []

    class PositionalOnlyMiddleware:
        def process_request(self, req, resp, context, /):
            order.append(context.stage)

        async def process_request_async(self, req, resp, context, /):
            self.process_request(req, resp, context)

    class PlainResource:
        def on_get(self, req, resp):
            resp.text = 'ok'

    app = util.create_app(asgi, middleware=[PositionalOnlyMiddleware()])
    app.add_route('/inspect', PlainResource())

    response = testing.TestClient(app).simulate_get('/inspect')

    assert response.status == falcon.HTTP_200
    assert order == ['process_request']
