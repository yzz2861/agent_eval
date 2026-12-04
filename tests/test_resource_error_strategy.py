import pytest

import falcon
from falcon import testing
import falcon.asgi
from falcon.error_strategy import is_media_exception


class WarehouseError(Exception):
    """Sample domain exception raised by a shipping supplier resource."""


class InventoryError(WarehouseError):
    """More specific domain exception."""


def make_strategy(reporter):
    return falcon.ResourceErrorStrategy(
        {
            WarehouseError: falcon.HTTPError(falcon.HTTP_740, code=4000),
            (
                WarehouseError,
                falcon.ErrorSource.MEDIA,
            ): falcon.HTTPBadRequest(title='domain media failure', code=4100),
            (
                InventoryError,
                falcon.ErrorSource.RESPONDER,
            ): falcon.HTTPConflict(code=4200),
            falcon.MediaMalformedError: falcon.HTTPError(falcon.HTTP_741, code=4300),
            (
                falcon.MediaMalformedError,
                falcon.ErrorSource.MEDIA,
            ): falcon.HTTPBadRequest(title='malformed media', code=4310),
            LookupError: falcon.HTTPServiceUnavailable(code=4400),
        },
        reporter=reporter,
    )


class _InventoryResource:
    def __init__(self, strategy):
        self.error_strategy = strategy

    def _raise_warehouse(self, req, resp):
        raise WarehouseError('raised by the responder')

    def _raise_subclass(self, req, resp):
        raise InventoryError('raised by the responder')

    def _raise_lookup(self, req, resp):
        raise LookupError('not covered by a more specific rule')


class InventoryResource(_InventoryResource):
    on_get = _InventoryResource._raise_warehouse
    on_get_subclass = _InventoryResource._raise_subclass
    on_put = _InventoryResource._raise_lookup

    def on_post(self, req, resp):
        req.media


class InventoryResourceAsync(_InventoryResource):
    on_get = _InventoryResource._raise_warehouse
    on_get_subclass = _InventoryResource._raise_subclass
    on_put = _InventoryResource._raise_lookup

    async def on_post(self, req, resp):
        await req.get_media()


class _PlainResource:
    def _raise(self, req, resp):
        raise WarehouseError('no resource strategy installed')


class PlainResource(_PlainResource):
    on_get = _PlainResource._raise


class PlainResourceAsync(_PlainResource):
    on_get = _PlainResource._raise


class GenericBackendMiddleware:
    def process_response(self, req, resp, resource, req_succeeded):
        if not req_succeeded and resp.status_code == 500:
            resp.set_header('X-Generic-Category', 'backend-default')


@pytest.fixture()
def client(asgi, util):
    records = []
    strategy = make_strategy(records.append)
    resource = InventoryResourceAsync(strategy) if asgi else InventoryResource(strategy)
    plain = PlainResourceAsync() if asgi else PlainResource()

    app = util.create_app(asgi, middleware=GenericBackendMiddleware())
    app.add_route('/inventory', resource)
    app.add_route('/inventory/subclass', resource, suffix='subclass')
    app.add_route('/plain', plain)

    test_client = testing.TestClient(app)
    test_client.records = records
    test_client.resource = resource
    return test_client


class TestResourceErrorStrategy:
    def test_responder_exception_uses_resource_rule(self, client):
        result = client.simulate_get(
            '/inventory', headers={'X-Request-ID': 'req-responder'}
        )

        assert result.status_code == 740
        assert result.json['code'] == 4000

        record = client.records[-1]
        assert record.source is falcon.ErrorSource.RESPONDER
        assert record.matched == (WarehouseError, falcon.ErrorSource.RESPONDER)
        assert not record.fell_back
        assert record.request_id == 'req-responder'
        assert record.resource is client.resource
        assert record.converted_to.status_code == 740

    def test_same_media_exception_differs_by_source(self, client):
        class DirectMediaResource:
            error_strategy = client.resource.error_strategy

            def on_get(self, req, resp):
                raise falcon.MediaMalformedError(falcon.MEDIA_JSON)

            def on_post(self, req, resp):
                req.media

        class DirectMediaResourceAsync(DirectMediaResource):
            async def on_post(self, req, resp):
                await req.get_media()

        direct_resource = (
            DirectMediaResourceAsync()
            if isinstance(client.app, falcon.asgi.App)
            else DirectMediaResource()
        )
        direct_app = type(client.app)()
        direct_app.add_route('/direct', direct_resource)
        direct_client = testing.TestClient(direct_app)

        direct_result = direct_client.simulate_get('/direct')
        media_result = direct_client.simulate_post('/direct', body='{bad-json')

        assert direct_result.status_code == 741
        assert direct_result.json['code'] == 4300
        assert media_result.status_code == 400
        assert media_result.json['code'] == 4310

    def test_same_domain_exception_differs_by_source(self, asgi, util):
        records = []
        strategy = make_strategy(records.append)

        class DomainJSONHandler(falcon.media.JSONHandler):
            def _deserialize(self, data):
                try:
                    return super()._deserialize(data)
                except Exception as ex:
                    raise WarehouseError('media handler rejected body') from ex

        class DomainResource:
            error_strategy = strategy

            def on_get(self, req, resp):
                raise WarehouseError('responder rejected request')

            def on_post(self, req, resp):
                req.media

        class DomainResourceAsync(DomainResource):
            async def on_post(self, req, resp):
                await req.get_media()

        app = util.create_app(asgi)
        app.req_options.media_handlers['application/json'] = DomainJSONHandler()
        resource = DomainResourceAsync() if asgi else DomainResource()
        app.add_route('/domain', resource)
        domain_client = testing.TestClient(app)

        responder_result = domain_client.simulate_get('/domain')
        media_result = domain_client.simulate_post('/domain', body='{not-json')

        assert responder_result.status_code == 740
        assert responder_result.json['code'] == 4000
        assert media_result.status_code == 400
        assert media_result.json['code'] == 4100

        responder_record, media_record = records
        assert responder_record.source is falcon.ErrorSource.RESPONDER
        assert media_record.source is falcon.ErrorSource.MEDIA
        assert isinstance(media_record.exception, WarehouseError)
        assert media_record.matched == (
            WarehouseError,
            falcon.ErrorSource.MEDIA,
        )

    def test_subclass_rule_is_most_specific(self, client):
        result = client.simulate_get('/inventory/subclass')

        assert result.status_code == 409
        assert result.json['code'] == 4200
        assert client.records[-1].matched == (
            InventoryError,
            falcon.ErrorSource.RESPONDER,
        )

    def test_unmapped_exception_falls_back_to_global_handler(self, client):
        result = client.simulate_put('/inventory')

        assert result.status_code == 503
        assert result.json['code'] == 4400

        record = client.records[-1]
        assert not record.fell_back
        assert record.matched == (LookupError, falcon.ErrorSource.RESPONDER)
        assert isinstance(record.exception, LookupError)

    def test_unmapped_type_falls_back_to_global_handler(self, asgi, util):
        records = []
        strategy = falcon.ResourceErrorStrategy(reporter=records.append)

        def handle_zero_division(req, resp, ex, params):
            resp.status = falcon.HTTP_503
            resp.text = 'global zero division handler'

        class UnmappedResource:
            error_strategy = strategy

            def on_get(self, req, resp):
                raise ZeroDivisionError()

        app = util.create_app(asgi)
        app.add_error_handler(ZeroDivisionError, handle_zero_division)
        app.add_route('/unmapped', UnmappedResource())
        unmapped_client = testing.TestClient(app)

        result = unmapped_client.simulate_get('/unmapped')

        assert result.status_code == 503
        assert result.text == 'global zero division handler'
        record = records[-1]
        assert record.fell_back
        assert record.matched is None
        assert record.converted_to is None
        assert record.source is falcon.ErrorSource.RESPONDER

    def test_resource_without_strategy_uses_global_handling(self, client):
        result = client.simulate_get('/plain')

        assert result.status_code == 500
        assert result.headers.get('X-Generic-Category') == 'backend-default'
        assert client.records == []

    def test_invalid_strategy_attribute_is_ignored(self, asgi, util):
        class BadStrategyResource:
            error_strategy = 'not-a-strategy'

            def on_get(self, req, resp):
                raise WarehouseError()

        app = util.create_app(asgi)
        app.add_route('/bad-strategy', BadStrategyResource())
        bad_client = testing.TestClient(app)

        result = bad_client.simulate_get('/bad-strategy')
        assert result.status_code == 500

    def test_http_semantics_and_correlation_are_preserved(self, client):
        result = client.simulate_post(
            '/inventory',
            body='{not-json',
            headers={'X-Request-ID': 'corr-xyz'},
        )

        assert result.status == falcon.HTTP_BAD_REQUEST
        assert result.headers['content-type'] == falcon.MEDIA_JSON
        assert result.json['title'] == 'malformed media'
        assert client.records[-1].request_id == 'corr-xyz'

    def test_custom_request_id_header(self, asgi, util):
        records = []
        strategy = falcon.ResourceErrorStrategy(
            {WarehouseError: falcon.HTTPBadRequest()},
            reporter=records.append,
            request_id_header='X-Correlation-ID',
        )

        class CorrelationResource:
            error_strategy = strategy

            def on_get(self, req, resp):
                raise WarehouseError()

        app = util.create_app(asgi)
        app.add_route('/corr', CorrelationResource())
        correlation_client = testing.TestClient(app)

        correlation_client.simulate_get(
            '/corr', headers={'X-Correlation-ID': 'abc-123'}
        )
        assert records[-1].request_id == 'abc-123'


class TestCallableRules:
    def test_callable_rule_receives_exception_and_source(self, asgi, util):
        observed = []

        def convert(ex, source):
            observed.append((ex, source))
            return falcon.HTTPUnprocessableEntity(description=str(ex), code=7777)

        strategy = falcon.ResourceErrorStrategy({WarehouseError: convert})

        class CallableResource:
            error_strategy = strategy

            def on_get(self, req, resp):
                raise WarehouseError('domain failure')

        app = util.create_app(asgi)
        app.add_route('/callable', CallableResource())
        callable_client = testing.TestClient(app)

        result = callable_client.simulate_get('/callable')

        assert result.status_code == 422
        assert result.json['code'] == 7777
        assert result.json['description'] == 'domain failure'
        assert observed[0][0].args == ('domain failure',)
        assert observed[0][1] is falcon.ErrorSource.RESPONDER

    def test_no_matching_rule_returns_none_and_falls_back(self, asgi, util):
        records = []
        strategy = falcon.ResourceErrorStrategy(reporter=records.append)

        class EmptyResource:
            error_strategy = strategy

            def on_get(self, req, resp):
                raise WarehouseError()

        app = util.create_app(asgi)
        app.add_route('/empty', EmptyResource())
        empty_client = testing.TestClient(app)

        result = empty_client.simulate_get('/empty')
        assert result.status_code == 500
        assert records[-1].fell_back


class TestStrategyValidation:
    def test_invalid_rule_key(self):
        strategy = falcon.ResourceErrorStrategy()
        with pytest.raises(TypeError, match='exception types'):
            strategy.add_rule(str, falcon.HTTPBadRequest())

    def test_invalid_source_in_tuple_key(self):
        strategy = falcon.ResourceErrorStrategy()
        with pytest.raises(TypeError, match='ErrorSource'):
            strategy.add_rule((WarehouseError, 'media'), falcon.HTTPBadRequest())

    def test_invalid_rule_value(self):
        strategy = falcon.ResourceErrorStrategy()
        with pytest.raises(TypeError, match='HTTPError instance or a callable'):
            strategy.add_rule(WarehouseError, object())

    def test_matching_respects_source_boundary(self):
        strategy = falcon.ResourceErrorStrategy(
            {
                (
                    WarehouseError,
                    falcon.ErrorSource.MEDIA,
                ): falcon.HTTPBadRequest()
            }
        )
        req = testing.create_req()

        media_result = strategy.convert(req, WarehouseError(), falcon.ErrorSource.MEDIA)
        responder_result = strategy.convert(
            req, WarehouseError(), falcon.ErrorSource.RESPONDER
        )

        assert media_result.status_code == 400
        assert responder_result is None


class TestMiddlewareInterception:
    def test_strategy_runs_before_response_middleware(self, asgi, util):
        records = []
        strategy = make_strategy(records.append)

        class FlaggingResource:
            error_strategy = strategy

            def on_get(self, req, resp):
                raise WarehouseError()

        class ObservingMiddleware:
            def process_response(self, req, resp, resource, req_succeeded):
                resp.set_header('X-Observed-Status', str(resp.status_code))

        app = util.create_app(asgi, middleware=ObservingMiddleware())
        app.add_route('/flag', FlaggingResource())
        flag_client = testing.TestClient(app)

        result = flag_client.simulate_get('/flag')

        assert result.status_code == 740
        assert result.headers['X-Observed-Status'] == '740'
        assert records[-1].source is falcon.ErrorSource.RESPONDER

    def test_response_middleware_exception_is_classified_by_source(self, asgi, util):
        records = []
        strategy = falcon.ResourceErrorStrategy(
            {
                (
                    WarehouseError,
                    falcon.ErrorSource.RESPONSE_MIDDLEWARE,
                ): falcon.HTTPBadGateway(code=5020)
            },
            reporter=records.append,
        )

        class FailingMiddleware:
            def process_response(self, req, resp, resource, req_succeeded):
                raise WarehouseError('from response middleware')

        class FlagResource:
            error_strategy = strategy

            def on_get(self, req, resp):
                resp.text = 'ok'

        app = util.create_app(asgi, middleware=FailingMiddleware())
        app.add_route('/flag', FlagResource())
        flag_client = testing.TestClient(app)

        result = flag_client.simulate_get('/flag')

        assert result.status_code == 502
        assert result.json['code'] == 5020
        assert records[-1].source is falcon.ErrorSource.RESPONSE_MIDDLEWARE


class TestMediaExceptionDetection:
    def test_no_cached_media_error(self):
        req = testing.create_req()
        assert not is_media_exception(req, ValueError())

    def test_matches_cached_media_error_identity(self):
        req = testing.create_req()
        media_error = falcon.MediaMalformedError(falcon.MEDIA_JSON)
        req._media_error = media_error

        assert is_media_exception(req, media_error)
        other = falcon.MediaMalformedError(falcon.MEDIA_JSON)
        assert not is_media_exception(req, other)
