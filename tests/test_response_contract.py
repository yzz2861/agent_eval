import pytest

import falcon
from falcon import testing


class ContractError(Exception):
    pass


def _layer_contract():
    return falcon.ResponseContract(
        version='2026.12',
        version_header='X-Layer-Version',
        headers={
            'Cache-Control': 'max-age=60',
            'X-Trace': 'contract',
        },
        overridable={'Cache-Control'},
        multiple={'X-Trace'},
        producer='layer-service',
    )


class ContractResource:
    response_contract = _layer_contract()

    def on_get(self, req, resp):
        resp.set_header('Cache-Control', 'no-store')
        resp.set_header('X-Trace', 'responder', producer='responder')

    def on_post(self, req, resp):
        raise ContractError()

    def on_delete(self, req, resp):
        raise falcon.HTTPBadRequest(headers={'X-Trace': 'error'})


class CaptureMiddleware:
    def __init__(self):
        self.captured = None

    def process_response(self, req, resp, resource, req_succeeded):
        self.captured = resp
        resp.set_header('X-Post', 'cleanup', producer='cleanup')


@pytest.fixture
def client(asgi, util):
    return testing.TestClient(util.create_app(asgi))


def test_contract_merges_values_and_tracks_producers(client):
    capture = CaptureMiddleware()
    client.app.add_middleware(capture)
    client.app.add_route('/layers', ContractResource())

    result = client.simulate_get('/layers')

    assert result.headers['X-Layer-Version'] == '2026.12'
    assert result.headers['Cache-Control'] == 'no-store'
    assert result.headers['X-Trace'] == 'contract, responder'
    assert result.headers['X-Post'] == 'cleanup'

    resp = capture.captured
    assert resp is not None
    assert resp.get_header_producer('X-Layer-Version') == 'layer-service'
    assert resp.get_header_producer('Cache-Control') == 'responder'
    assert resp.get_header_producers('X-Trace') == ('layer-service', 'responder')
    assert resp.get_header_producer('X-Post') == 'cleanup'


def test_auto_options_uses_resource_contract(client):
    client.app.add_route('/layers', ContractResource())

    result = client.simulate_options('/layers')

    assert result.status_code == 200
    assert result.headers['X-Layer-Version'] == '2026.12'
    assert result.headers['Cache-Control'] == 'max-age=60'
    assert result.headers['X-Trace'] == 'contract'
    assert result.headers['Allow'] == 'DELETE, GET, POST'


def test_custom_error_handler_uses_resource_contract(client):
    def handle_error(req, resp, ex, params):
        resp.status = falcon.HTTP_418
        resp.text = 'custom error'
        resp.set_header('X-Error-Handler', 'yes')

    capture = CaptureMiddleware()
    client.app.add_middleware(capture)
    client.app.add_error_handler(ContractError, handle_error)
    client.app.add_route('/layers', ContractResource())

    result = client.simulate_post('/layers')

    assert result.status_code == 418
    assert result.headers['X-Layer-Version'] == '2026.12'
    assert result.headers['Cache-Control'] == 'max-age=60'
    assert result.headers['X-Trace'] == 'contract'
    assert result.headers['X-Error-Handler'] == 'yes'
    assert capture.captured.get_header_producer('X-Error-Handler') == 'error'


def test_http_error_headers_merge_under_contract(client):
    client.app.add_route('/layers', ContractResource())

    result = client.simulate_delete('/layers')

    assert result.status_code == 400
    assert result.headers['X-Trace'] == 'contract, error'
    assert result.headers['X-Layer-Version'] == '2026.12'


def test_cors_preflight_uses_contract(asgi, util):
    client = testing.TestClient(
        util.create_app(asgi, cors_enable=True, response_contract=_layer_contract())
    )
    client.app.add_route('/layers', ContractResource())

    result = client.simulate_options(
        '/layers',
        headers=(
            ('Origin', 'localhost'),
            ('Access-Control-Request-Method', 'GET'),
            ('Access-Control-Request-Headers', 'X-Trace'),
        ),
    )

    assert result.status_code == 200
    assert result.headers['X-Layer-Version'] == '2026.12'
    assert result.headers['Cache-Control'] == 'max-age=60'
    assert result.headers['Access-Control-Allow-Methods'] == 'DELETE, GET, POST'
    assert result.headers['Access-Control-Allow-Origin'] == '*'


def test_route_contract_overrides_application_default(asgi, util):
    app_contract = {
        'version': 'app-default',
        'version_header': 'X-Layer-Version',
        'headers': {'Cache-Control': 'private'},
    }
    route_contract = {
        'version': 'route',
        'version_header': 'X-Layer-Version',
        'headers': {'Cache-Control': 'public'},
    }

    client = testing.TestClient(
        util.create_app(asgi, response_contract=app_contract)
    )
    client.app.add_response_contract('/route', route_contract)
    client.app.add_route('/route', ContractResource())

    route_result = client.simulate_get('/route')
    missing_result = client.simulate_get('/missing')

    assert route_result.headers['X-Layer-Version'] == 'route'
    assert route_result.headers['Cache-Control'] == 'public'
    assert missing_result.headers['X-Layer-Version'] == 'app-default'
    assert missing_result.headers['Cache-Control'] == 'private'


def test_route_keyword_argument_contract(asgi, util):
    route_contract = {
        'version': 'route',
        'version_header': 'X-Layer-Version',
        'headers': {'X-Route': 'yes'},
    }

    client = testing.TestClient(util.create_app(asgi))
    client.app.add_route(
        '/layers', ContractResource(), response_contract=route_contract
    )

    result = client.simulate_get('/layers')

    assert result.headers['X-Layer-Version'] == 'route'
    assert result.headers['X-Route'] == 'yes'


def test_contract_aliases_and_explicit_overwrite(util):
    resp = util.create_resp(False)
    resp.load_response_contract(
        {
            'version': '1',
            'version_header': 'X-Version',
            'headers': {'X-Things': 'one'},
            'overwrite_headers': ['X-Things'],
            'append_headers': ['X-Extra'],
        }
    )

    resp.set_header('X-Things', 'two', producer='responder')
    resp.set_header('X-Extra', 'a', producer='responder')
    resp.append_header('X-Extra', 'b', producer='responder')

    assert resp.headers_contract is resp.contract
    assert resp.get_header('X-Version') == '1'
    assert resp.get_header('X-Things') == 'two'
    assert resp.get_header('X-Extra') == 'a, b'
    assert resp.get_header_producers('X-Extra') == ('responder', 'responder')

    resp.set_header('X-Things', 'three', overwrite=False, producer='other')
    assert resp.get_header('X-Things') == 'two'
