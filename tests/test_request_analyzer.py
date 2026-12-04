import io
import wsgiref.validate

import pytest

import falcon
import falcon.testing as testing
from falcon.testing.helpers import closed_wsgi_iterable
from falcon.testing.srmock import StartResponseMock


class CountingStream(io.BytesIO):
    def __init__(self, body):
        super().__init__(body)
        self.read_count = 0

    def read(self, size=-1):
        self.read_count += 1
        return super().read(size)


class Resource:
    def __init__(self):
        self.analysis = None

    def _store_response(self, req, resp, resource_id):
        self.analysis = req.context.analysis
        resp.media = {'resource_id': resource_id, 'analysis': self.analysis}


class WsgiResource(Resource):
    def on_post(self, req, resp, resource_id):
        req.bounded_stream.read()
        self._store_response(req, resp, resource_id)


class AsgiResource(Resource):
    async def on_post(self, req, resp, resource_id):
        await req.bounded_stream.read()
        self._store_response(req, resp, resource_id)


class TrackingRouter:
    def __init__(self):
        self.find_count = 0
        self._router = falcon.routing.CompiledRouter()

    def add_route(self, uri_template, resource, **kwargs):
        self._router.add_route(uri_template, resource, **kwargs)

    def find(self, uri, req=None):
        self.find_count += 1
        return self._router.find(uri, req=req)


class TestRequestAnalyzer:
    def test_wsgi_rejects_async_analyzer(self, util):
        async def analyze(req, resp, routed_resource, params):
            pass

        with pytest.raises(falcon.CompatibilityError):
            util.create_app(False, request_analyzer=analyze)

    def test_asgi_rejects_sync_analyzer(self, util):
        def analyze(req, resp, routed_resource, params):
            pass

        with util.disable_asgi_non_coroutine_wrapping():
            with pytest.raises(falcon.CompatibilityError):
                util.create_app(True, request_analyzer=analyze)

    def test_asgi_wraps_sync_analyzer_when_enabled(self, util):
        def analyze(req, resp, routed_resource, params):
            req.context.analysis = {'allowed': True}

        app = util.create_app(True, request_analyzer=analyze)
        app.add_route('/resources/{resource_id}', AsgiResource())

        response = testing.TestClient(app).simulate_post('/resources/wrapped')

        assert response.status == falcon.HTTP_200
        assert response.json['analysis'] == {'allowed': True}

    @pytest.mark.parametrize('asgi', [False, True], ids=['wsgi', 'asgi'])
    def test_analyzer_is_skipped_when_route_is_not_found(self, asgi, util):
        analyzer_calls = 0

        def analyze(req, resp, routed_resource, params):
            nonlocal analyzer_calls
            analyzer_calls += 1

        async def analyze_async(req, resp, routed_resource, params):
            analyze(req, resp, routed_resource, params)

        app = util.create_app(
            asgi, request_analyzer=analyze_async if asgi else analyze
        )
        response = testing.TestClient(app).simulate_post('/missing')

        assert response.status == falcon.HTTP_404
        assert analyzer_calls == 0

    @pytest.mark.parametrize('asgi', [False, True], ids=['wsgi', 'asgi'])
    def test_analyzer_is_skipped_for_sinks(self, asgi, util):
        analyzer_calls = 0
        sink_calls = 0

        def analyze(req, resp, routed_resource, params):
            nonlocal analyzer_calls
            analyzer_calls += 1

        async def analyze_async(req, resp, routed_resource, params):
            analyze(req, resp, routed_resource, params)

        def sink(req, resp):
            nonlocal sink_calls
            sink_calls += 1
            resp.text = 'sink'

        async def sink_async(req, resp):
            sink(req, resp)

        app = util.create_app(
            asgi, request_analyzer=analyze_async if asgi else analyze
        )
        app.add_sink(sink_async if asgi else sink, '/sink')

        response = testing.TestClient(app).simulate_post('/sink')

        assert response.status == falcon.HTTP_200
        assert sink_calls == 1
        assert analyzer_calls == 0

    def test_analyzer_is_skipped_for_static_routes(self, util, tmp_path):
        analyzer_calls = 0
        payload = tmp_path / 'payload.txt'
        payload.write_text('static')

        def analyze(req, resp, routed_resource, params):
            nonlocal analyzer_calls
            analyzer_calls += 1

        app = util.create_app(False, request_analyzer=analyze)
        app.add_static_route('/static', tmp_path)

        response = testing.TestClient(app).simulate_get('/static/payload.txt')

        assert response.status == falcon.HTTP_200
        assert response.text == 'static'
        assert analyzer_calls == 0

    def test_wsgi_rejection_does_not_read_body_or_enter_responder(self, util):
        stream = CountingStream(b'x' * 1024)
        resource = WsgiResource()
        router = TrackingRouter()
        responder_calls = 0
        captured_req = None

        def analyze(request, resp, routed_resource, params):
            nonlocal captured_req
            captured_req = request
            assert routed_resource is resource
            assert params == {'resource_id': 'disabled'}
            assert request.get_header('x-resource-state') == 'disabled'
            assert request.get_param('tenant') == 'partner-a'
            request.context.analysis = {'allowed': False}
            raise falcon.HTTPServiceUnavailable()

        app = util.create_app(False, router=router, request_analyzer=analyze)
        app.add_route('/resources/{resource_id}', resource)

        original_responder = resource.on_post

        def count_responder(req, resp, **kwargs):
            nonlocal responder_calls
            responder_calls += 1
            return original_responder(req, resp, **kwargs)

        resource.on_post = count_responder
        env = testing.create_environ(
            path='/resources/disabled',
            query_string='tenant=partner-a',
            headers={'X-Resource-State': 'disabled'},
            body=stream.getvalue(),
            method='POST',
        )
        env['wsgi.input'] = stream
        start_response = StartResponseMock()
        validator = wsgiref.validate.validator(app)
        iterable = validator(env, start_response)
        response = testing.Result(
            closed_wsgi_iterable(iterable),
            start_response.status,
            start_response.headers,
        )

        assert response.status == falcon.HTTP_503
        assert router.find_count == 1
        assert responder_calls == 0
        assert resource.analysis is None
        assert stream.read_count == 0
        assert captured_req is not None

    def test_asgi_rejection_does_not_create_body_stream_or_enter_responder(
        self, util
    ):
        resource = AsgiResource()
        router = TrackingRouter()
        responder_calls = 0
        captured_req = None

        async def analyze(request, resp, routed_resource, params):
            nonlocal captured_req
            captured_req = request
            assert routed_resource is resource
            assert params == {'resource_id': 'disabled'}
            assert request.get_header('x-resource-state') == 'disabled'
            assert request.get_param('tenant') == 'partner-a'
            request.context.analysis = {'allowed': False}
            raise falcon.HTTPServiceUnavailable()

        app = util.create_app(True, router=router, request_analyzer=analyze)
        app.add_route('/resources/{resource_id}', resource)

        original_responder = resource.on_post

        async def count_responder(req, resp, **kwargs):
            nonlocal responder_calls
            responder_calls += 1
            return await original_responder(req, resp, **kwargs)

        resource.on_post = count_responder
        client = testing.TestClient(app)
        response = client.simulate_post(
            '/resources/disabled',
            query_string='tenant=partner-a',
            headers={'X-Resource-State': 'disabled'},
            body=b'x' * 1024,
        )

        assert response.status == falcon.HTTP_503
        assert router.find_count == 1
        assert responder_calls == 0
        assert resource.analysis is None
        assert captured_req is not None
        assert captured_req._stream is None

    async def test_asgi_rejection_finalizes_response_events(self):
        async def analyze(req, resp, routed_resource, params):
            raise falcon.HTTPServiceUnavailable()

        app = falcon.asgi.App(request_analyzer=analyze)
        app.add_route('/resources/{resource_id}', AsgiResource())
        scope = testing.create_scope(
            path='/resources/disabled',
            method='POST',
            query_string='tenant=partner-a',
            headers={'X-Resource-State': 'disabled'},
            content_length=1024,
        )
        emitter = testing.ASGIRequestEventEmitter(b'x' * 1024)
        collector = testing.ASGIResponseEventCollector()

        await app(scope, emitter, collector)

        assert [event['type'] for event in collector.events] == [
            'http.response.start',
            'http.response.body',
        ]
        assert collector.status == 503
        assert len(collector.body_chunks) == 1
        assert collector.events[1].get('more_body') is None

    @pytest.mark.parametrize('asgi', [False, True], ids=['wsgi', 'asgi'])
    def test_acceptance_shares_analysis_and_routes_once(self, asgi, util):
        resource = WsgiResource() if not asgi else AsgiResource()
        router = TrackingRouter()

        def analyze(req, resp, routed_resource, params):
            assert routed_resource is resource
            req.context.analysis = {
                'allowed': True,
                'tenant': req.get_param('tenant'),
            }

        async def analyze_async(req, resp, routed_resource, params):
            analyze(req, resp, routed_resource, params)

        analyzer = analyze_async if asgi else analyze
        app = util.create_app(asgi, router=router, request_analyzer=analyzer)
        app.add_route('/resources/{resource_id}', resource)
        client = testing.TestClient(app)

        response = client.simulate_post(
            '/resources/enabled',
            query_string='tenant=partner-a',
            body=b'payload',
        )

        assert response.status == falcon.HTTP_200
        assert response.json == {
            'resource_id': 'enabled',
            'analysis': {'allowed': True, 'tenant': 'partner-a'},
        }
        assert router.find_count == 1
        assert resource.analysis == {'allowed': True, 'tenant': 'partner-a'}

    @pytest.mark.parametrize('asgi', [False, True], ids=['wsgi', 'asgi'])
    @pytest.mark.parametrize('independent_middleware', [True, False])
    def test_analyzer_exception_uses_response_middleware_and_finalize(
        self, asgi, util, independent_middleware
    ):
        observed = {}

        class Middleware:
            def process_response(self, req, resp, routed_resource, req_succeeded):
                observed['resource'] = routed_resource
                observed['req_succeeded'] = req_succeeded
                resp.set_header('X-Finalized', 'yes')

            async def process_response_async(
                self, req, resp, routed_resource, req_succeeded
            ):
                self.process_response(req, resp, routed_resource, req_succeeded)

        def analyze(req, resp, routed_resource, params):
            observed['analyzer_resource'] = routed_resource
            raise falcon.HTTPForbidden()

        async def analyze_async(req, resp, routed_resource, params):
            analyze(req, resp, routed_resource, params)

        app = util.create_app(
            asgi,
            middleware=[Middleware()],
            independent_middleware=independent_middleware,
            request_analyzer=analyze_async if asgi else analyze,
        )
        resource = WsgiResource() if not asgi else AsgiResource()
        app.add_route('/resources/{resource_id}', resource)
        client = testing.TestClient(app)

        response = client.simulate_post('/resources/locked', body=b'payload')

        assert response.status == falcon.HTTP_403
        assert response.headers['x-finalized'] == 'yes'
        assert observed['resource'] is observed['analyzer_resource']
        assert observed['req_succeeded'] is False

    @pytest.mark.parametrize('asgi', [False, True], ids=['wsgi', 'asgi'])
    def test_analyzer_runs_before_resource_middleware_and_responder(
        self, asgi, util
    ):
        calls = []

        class Middleware:
            def process_resource(self, req, resp, routed_resource, params):
                calls.append('middleware')
                assert req.context.analysis == {'allowed': True}

            async def process_resource_async(
                self, req, resp, routed_resource, params
            ):
                self.process_resource(req, resp, routed_resource, params)

        class OrderedWsgiResource(WsgiResource):
            def on_post(self, req, resp, resource_id):
                calls.append('responder')
                super().on_post(req, resp, resource_id)

        class OrderedAsgiResource(AsgiResource):
            async def on_post(self, req, resp, resource_id):
                calls.append('responder')
                await super().on_post(req, resp, resource_id)

        def analyze(req, resp, routed_resource, params):
            calls.append('analyzer')
            req.context.analysis = {'allowed': True}

        async def analyze_async(req, resp, routed_resource, params):
            analyze(req, resp, routed_resource, params)

        app = util.create_app(
            asgi,
            middleware=[Middleware()],
            request_analyzer=analyze_async if asgi else analyze,
        )
        resource = OrderedWsgiResource() if not asgi else OrderedAsgiResource()
        app.add_route('/resources/{resource_id}', resource)

        response = testing.TestClient(app).simulate_post('/resources/order')

        assert response.status == falcon.HTTP_200
        assert calls == ['analyzer', 'middleware', 'responder']

    @pytest.mark.parametrize('asgi', [False, True], ids=['wsgi', 'asgi'])
    def test_analyzer_can_short_circuit_with_response_complete(self, asgi, util):
        responder_calls = 0

        def analyze(req, resp, routed_resource, params):
            req.context.analysis = {'allowed': False}
            resp.status = falcon.HTTP_503
            resp.text = 'disabled'
            resp.complete = True

        async def analyze_async(req, resp, routed_resource, params):
            analyze(req, resp, routed_resource, params)

        class CompleteWsgiResource(WsgiResource):
            def on_post(self, req, resp, resource_id):
                nonlocal responder_calls
                responder_calls += 1

        class CompleteAsgiResource(AsgiResource):
            async def on_post(self, req, resp, resource_id):  # type: ignore[no-redef]
                nonlocal responder_calls
                responder_calls += 1

        app = util.create_app(
            asgi, request_analyzer=analyze_async if asgi else analyze
        )
        resource = (
            CompleteWsgiResource() if not asgi else CompleteAsgiResource()
        )
        app.add_route('/resources/{resource_id}', resource)

        response = testing.TestClient(app).simulate_post('/resources/locked')

        assert response.status == falcon.HTTP_503
        assert response.text == 'disabled'
        assert responder_calls == 0
