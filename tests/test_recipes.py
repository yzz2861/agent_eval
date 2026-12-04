import importlib.util
import pathlib
import sys
import types
import unittest.mock

import pytest

import falcon
import falcon.testing


class TestMultipartMixed:
    """Test parsing example from the now-obsolete RFC 1867:

    --AaB03x
    Content-Disposition: form-data; name="field1"

    Joe Blow
    --AaB03x
    Content-Disposition: form-data; name="docs"
    Content-Type: multipart/mixed; boundary=BbC04y

    --BbC04y
    Content-Disposition: attachment; filename="file1.txt"

    This is file1.

    --BbC04y
    Content-Disposition: attachment; filename="file2.txt"

    Hello, World!

    --BbC04y--

    --AaB03x--
    """

    @classmethod
    def prepare_form(cls):
        lines = [line.strip() for line in cls.__doc__.splitlines()[2:]]

        # NOTE(vytas): On CPython 3.13-rc1, the last newline was missing.
        if lines[-1]:
            lines.append('')

        return '\r\n'.join(lines).encode()

    def test_parse(self, util):
        recipe = util.load_module('examples/recipes/multipart_mixed_main.py')

        result = falcon.testing.simulate_post(
            recipe.app,
            '/forms',
            body=self.prepare_form(),
            content_type='multipart/form-data; boundary=AaB03x',
        )
        assert result.status_code == 200
        assert result.json == {
            'file1.txt': 'This is file1.\r\n',
            'file2.txt': 'Hello, World!\r\n',
        }


class TestOutputCSV:
    @pytest.mark.parametrize(
        'recipe,expected_head',
        [
            ('output_csv_text', '"fruit","quantity"\r\n"apples",13\r\n'),
            ('output_csv_stream', '"n","Fibonacci Fn"\r\n0,0\r\n1,1\r\n'),
        ],
        ids=['simple', 'stream'],
    )
    def test_csv_output(self, asgi, app_kind, util, recipe, expected_head):
        module = util.load_module(
            recipe, parent_dir='examples/recipes', suffix=app_kind
        )
        app = util.create_app(asgi)
        app.add_route('/report', module.Report())

        result = falcon.testing.simulate_get(app, '/report')
        assert result.status_code == 200
        assert result.text.startswith(expected_head)


@pytest.mark.skipif(
    sys.version_info < (3, 10), reason='this recipe uses PEP 604 annotations'
)
class TestPrettyJSON:
    class QuoteResource:
        def on_get(self, req, resp):
            resp.media = {
                'author': 'Grace Hopper',
                'quote': (
                    "I've always been more interested in the future than in the past."
                ),
            }

    class NegotiationMiddleware:
        def process_request(self, req, resp):
            resp.content_type = req.accept

    def test_optional_indent(self, util):
        recipe = util.load_module('examples/recipes/pretty_json_main.py')

        app = falcon.App(middleware=[self.NegotiationMiddleware()])
        app.add_route('/quote', self.QuoteResource())
        app.resp_options.media_handlers.update(
            {falcon.MEDIA_JSON: recipe.CustomJSONHandler()}
        )

        result = falcon.testing.simulate_get(
            app, '/quote', headers={'Accept': 'application/json; indent=4'}
        )
        assert result.status_code == 200
        assert result.text == (
            '{\n'
            '    "author": "Grace Hopper",\n'
            '    "quote": "I\'ve always been more interested in the future '
            'than in the past."\n'
            '}'
        )


class TestRawURLPath:
    def test_raw_path(self, asgi, app_kind, util):
        recipe = util.load_module(
            'raw_url_path', parent_dir='examples/recipes', suffix=app_kind
        )

        url1 = '/cache/http%3A%2F%2Ffalconframework.org'
        result1 = falcon.testing.simulate_get(recipe.app, url1)
        assert result1.status_code == 200
        assert result1.json == {'url': 'http://falconframework.org'}

        scope1 = falcon.testing.create_scope(url1)
        assert scope1['raw_path'] == url1.encode()

        url2 = '/cache/http%3A%2F%2Ffalconframework.org/status'
        result2 = falcon.testing.simulate_get(recipe.app, url2)
        assert result2.status_code == 200
        assert result2.json == {'cached': True}

        scope2 = falcon.testing.create_scope(url2)
        assert scope2['raw_path'] == url2.encode()


class TestTextPlainHandler:
    class MediaEcho:
        def on_post(self, req, resp):
            resp.content_type = req.content_type
            resp.media = req.get_media()

    def test_text_plain_basic(self, util):
        recipe = util.load_module('examples/recipes/plain_text_main.py')

        app = falcon.App()
        app.req_options.media_handlers['text/plain'] = recipe.TextHandler()
        app.resp_options.media_handlers['text/plain'] = recipe.TextHandler()

        app.add_route('/media', self.MediaEcho())

        client = falcon.testing.TestClient(app)
        payload = 'Hello, Falcon!'
        headers = {'Content-Type': 'text/plain'}
        response = client.simulate_post('/media', body=payload, headers=headers)

        assert response.status_code == 200
        assert response.content_type == 'text/plain'
        assert response.text == payload


@pytest.mark.skipif(
    sys.version_info < (3, 10), reason='this recipe uses PEP 604 annotations'
)
class TestRequestIDContext:
    @pytest.fixture(params=['middleware', 'structlog'])
    def app(self, request, util, register_module):
        class RequestIDResource:
            def on_get(self, req, resp):
                # NOTE(vytas): Reference either ContextVar or req.context
                #   depending on the recipe being tested.
                context = getattr(recipe, 'ctx', req.context)
                resp.media = {'request_id': context.request_id}

        context = util.load_module(
            'examples/recipes/request_id_context.py', module_name='my_app.context'
        )
        # NOTE(vytas): Inject `context` into the importable system modules
        #   as it is referenced from other recipes.
        register_module('my_app.context', context)

        # NOTE(vytas): Inject a fake structlog module because we do not want to
        #   introduce a new test dependency for a single recipe.
        fake_structlog = types.ModuleType('structlog')
        fake_structlog.get_logger = unittest.mock.MagicMock()
        register_module('structlog', fake_structlog)

        recipe = util.load_module(f'examples/recipes/request_id_{request.param}.py')

        app = falcon.App(middleware=[recipe.RequestIDMiddleware()])
        app.add_route('/test', RequestIDResource())
        return app

    def test_request_id_persistence(self, app):
        client = falcon.testing.TestClient(app)

        resp1 = client.simulate_get('/test')
        request_id1 = resp1.json['request_id']

        resp2 = client.simulate_get('/test')
        request_id2 = resp2.json['request_id']

        assert request_id1 != request_id2

    def test_request_id_header(self, app):
        client = falcon.testing.TestClient(app)

        response = client.simulate_get('/test')
        assert 'X-Request-ID' in response.headers
        assert response.headers['X-Request-ID'] == response.json['request_id']


@pytest.mark.skipif(
    sys.version_info < (3, 10), reason='this recipe uses PEP 604 annotations'
)
class TestMsgspec:
    @pytest.fixture(autouse=True)
    # TODO(vytas): Make this @classmethod when we drop CPython 3.9 support.
    def msgspec(self):
        return pytest.importorskip(
            'msgspec', reason='this recipe requires msgspec [not found]'
        )

    def test_basic_media_handlers(self, asgi, util):
        class MediaResource:
            def on_post(self, req, resp):
                resp.content_type = falcon.MEDIA_TEXT
                resp.text = str(req.get_media())

            async def on_post_async(self, req, resp):
                resp.content_type = falcon.MEDIA_TEXT
                resp.text = str(await req.get_media())

        json_recipe = util.load_module('examples/recipes/msgspec_json_handler.py')
        msgpack_recipe = util.load_module('examples/recipes/msgspec_msgpack_handler.py')

        app = util.create_app(asgi)
        client = falcon.testing.TestClient(app)

        msgspec_handlers = {
            falcon.MEDIA_JSON: json_recipe.json_handler,
            falcon.MEDIA_MSGPACK: msgpack_recipe.msgpack_handler,
        }
        app.req_options.media_handlers.update(msgspec_handlers)
        app.resp_options.media_handlers.update(msgspec_handlers)

        suffix = 'async' if asgi else None
        app.add_route('/media', MediaResource(), suffix=suffix)

        resp0 = client.simulate_post(
            '/media', body=b'Hello: world', content_type=falcon.MEDIA_JSON
        )
        assert resp0.status_code == 400

        resp1 = client.simulate_post('/media', json=[1, 3, 3, 7])
        assert resp1.status_code == 200
        assert resp1.text == '[1, 3, 3, 7]'

        resp2 = client.simulate_post(
            '/media', body=b'\x94\x01\x03\x03\x07', content_type=falcon.MEDIA_MSGPACK
        )
        assert resp2.status_code == 200
        assert resp2.text == '[1, 3, 3, 7]'

        resp3 = client.simulate_get('/', headers={'Accept': falcon.MEDIA_JSON})
        assert resp3.status_code == 404
        assert resp3.json == {'title': '404 Not Found'}

        resp4 = client.simulate_get('/', headers={'Accept': falcon.MEDIA_MSGPACK})
        assert resp4.status_code == 404
        assert resp4.content == b'\x81\xa5title\xad404 Not Found'

    def test_validation_middleware(self, util, msgspec):
        mw_recipe = util.load_module('examples/recipes/msgspec_media_validation.py')

        class Metadata(msgspec.Struct):
            name: str  # type: ignore[annotation-unchecked]

        class Resource:
            POST_SCHEMA = Metadata

            def on_post(self, req, resp, metadata):
                resp.media = msgspec.to_builtins(metadata)

        app = falcon.App(middleware=[mw_recipe.MsgspecMiddleware()])
        app.add_route('/meta', Resource())

        resp = falcon.testing.simulate_post(app, '/meta', json={'name': 'falcon'})
        assert resp.json == {'name': 'falcon'}

    def test_main_app(self, util):
        main_recipe = util.load_module('examples/recipes/msgspec_main.py')
        client = falcon.testing.TestClient(main_recipe.application)

        resp1 = client.simulate_post('/notes', json={'text': 'Test note'})
        assert resp1.status_code == 201
        created = resp1.json
        noteid = created['noteid']
        assert resp1.headers.get('Location') == f'/notes/{noteid}'

        resp2 = client.simulate_post('/notes', json={'note': 'Another'})
        assert resp2.status_code == 422

        resp3 = client.simulate_get('/notes')
        assert resp3.status_code == 200
        assert resp3.json == {noteid: created}

        resp4 = client.simulate_get(f'/notes/{noteid}')
        assert resp4.status_code == 200
        assert resp4.json == created

        resp5 = client.simulate_delete(f'/notes/{noteid}')
        assert resp5.status_code == 204

        resp6 = client.simulate_get(f'/notes/{noteid}')
        assert resp6.status_code == 404

        resp7 = client.simulate_get('/notes')
        assert resp7.status_code == 200
        assert resp7.json == {}


class TestMultiCollectionPagination:
    """Test namespaced cursors for three independent review collections."""

    ROUTE = '/claims/CLM-2026-001/review'

    @pytest.fixture()
    def recipe(self):
        recipe_path = (
            pathlib.Path(__file__).resolve().parent.parent
            / 'examples'
            / 'recipes'
            / 'multi_collection_pagination.py'
        )
        module_name = 'examples.recipes.multi_collection_pagination'
        spec = importlib.util.spec_from_file_location(module_name, recipe_path)
        assert spec is not None and spec.loader is not None
        module = importlib.util.module_from_spec(spec)
        sys.modules[module_name] = module
        spec.loader.exec_module(module)
        return module

    @pytest.fixture()
    def app(self, recipe, asgi):
        return recipe.asgi_application if asgi else recipe.application

    @staticmethod
    def params(**overrides):
        query_params = {
            'settlements[limit]': '2',
            'issues[limit]': '2',
            'references[limit]': '2',
        }
        query_params.update(overrides)
        return query_params

    @staticmethod
    def item_ids(collection):
        return [item['id'] for item in collection['items']]

    def test_issue_page_keeps_other_collection_positions(self, app):
        first_response = falcon.testing.simulate_get(
            app,
            self.ROUTE,
            params=self.params(),
        )
        assert first_response.status_code == 200
        first_body = first_response.json
        first_collections = first_body['collections']

        assert first_body['protocol'] == 'namespaced-multi-collection-cursor/v1'
        assert set(first_collections) == {
            'settlements',
            'issues',
            'references',
        }

        expected_sorts = {
            'settlements': '-updated_at',
            'issues': 'id',
            'references': 'code',
        }
        for collection_name, expected_sort in expected_sorts.items():
            pagination = first_collections[collection_name]['pagination']
            assert pagination['collection'] == collection_name
            assert pagination['sort'] == expected_sort
            assert pagination['filter'] is None
            assert pagination['limit'] == 2
            assert pagination['returned'] == 2
            assert pagination['has_more'] is True
            assert pagination['anchor']
            assert pagination['next_anchor']

        settlement_ids = self.item_ids(first_collections['settlements'])
        reference_ids = self.item_ids(first_collections['references'])
        issue_pagination = first_collections['issues']['pagination']
        settlement_anchor = first_collections['settlements']['pagination']['anchor']
        reference_anchor = first_collections['references']['pagination']['anchor']

        second_response = falcon.testing.simulate_get(
            app,
            self.ROUTE,
            params=self.params(
                **{
                    'issues[cursor]': issue_pagination['next_anchor'],
                    'settlements[cursor]': settlement_anchor,
                    'references[cursor]': reference_anchor,
                }
            ),
        )
        assert second_response.status_code == 200
        second_collections = second_response.json['collections']

        assert self.item_ids(second_collections['settlements']) == settlement_ids
        assert self.item_ids(second_collections['references']) == reference_ids
        assert self.item_ids(second_collections['issues']) == [
            'ISS-03',
            'ISS-04',
        ]
        second_issue_pagination = second_collections['issues']['pagination']
        assert second_issue_pagination['sort'] == 'id'
        assert second_issue_pagination['filter'] is None
        assert second_issue_pagination['anchor'] != issue_pagination['anchor']
        assert second_issue_pagination['next_anchor']

    def test_reference_anchor_is_rejected_for_issues(self, app):
        first_response = falcon.testing.simulate_get(
            app,
            self.ROUTE,
            params=self.params(),
        )
        reference_next_anchor = first_response.json['collections']['references'][
            'pagination'
        ]['next_anchor']

        rejected_response = falcon.testing.simulate_get(
            app,
            self.ROUTE,
            params=self.params(**{'issues[cursor]': reference_next_anchor}),
        )
        assert rejected_response.status_code == 207
        rejected_body = rejected_response.json
        issue_result = rejected_body['collections']['issues']

        assert issue_result['status'] == 'error'
        assert issue_result['items'] == []
        assert issue_result['error']['code'] == 'anchor_collection_mismatch'
        assert issue_result['error']['param'] == 'issues[cursor]'
        assert issue_result['error']['details'] == {
            'expected': 'issues',
            'received': 'references',
        }
        assert rejected_body['errors'] == [issue_result['error']]
        assert rejected_body['collections']['settlements']['status'] == 'ok'
        assert rejected_body['collections']['references']['status'] == 'ok'

        accepted_response = falcon.testing.simulate_get(
            app,
            self.ROUTE,
            params=self.params(**{'references[cursor]': reference_next_anchor}),
        )
        assert accepted_response.status_code == 200
        assert self.item_ids(accepted_response.json['collections']['references']) == [
            'REF-03',
            'REF-04',
        ]

    @pytest.mark.parametrize(
        ('overrides', 'error_code', 'param_name'),
        [
            ({'issues[limit]': '0'}, 'invalid_limit', 'issues[limit]'),
            ({'issues[limit]': 'soon'}, 'invalid_limit', 'issues[limit]'),
            ({'issues[sort]': 'unknown'}, 'invalid_sort', 'issues[sort]'),
            (
                {'issues[filter]': 'severity=urgent'},
                'invalid_filter',
                'issues[filter]',
            ),
            (
                {'issues[cursor]': 'not-a-page-anchor'},
                'invalid_anchor',
                'issues[cursor]',
            ),
        ],
        ids=['limit-range', 'limit-type', 'sort', 'filter', 'anchor'],
    )
    def test_parameter_error_is_local_to_one_collection(
        self,
        app,
        overrides,
        error_code,
        param_name,
    ):
        response = falcon.testing.simulate_get(
            app,
            self.ROUTE,
            params=self.params(**overrides),
        )
        assert response.status_code == 207
        body = response.json
        issue_result = body['collections']['issues']

        assert issue_result['status'] == 'error'
        assert issue_result['error']['code'] == error_code
        assert issue_result['error']['param'] == param_name
        assert body['collections']['settlements']['status'] == 'ok'
        assert body['collections']['references']['status'] == 'ok'
        assert len(body['errors']) == 1

    def test_anchor_is_bound_to_sort_and_filter_summary(self, app):
        filtered_params = self.params(
            **{
                'issues[limit]': '2',
                'issues[sort]': '-id',
                'issues[filter]': 'severity=high',
            }
        )
        first_response = falcon.testing.simulate_get(
            app,
            self.ROUTE,
            params=filtered_params,
        )
        assert first_response.status_code == 200
        first_page = first_response.json['collections']['issues']['pagination']
        assert first_page['sort'] == '-id'
        assert first_page['filter'] == 'severity=high'
        assert self.item_ids(first_response.json['collections']['issues']) == [
            'ISS-07',
            'ISS-04',
        ]

        next_anchor = first_page['next_anchor']
        next_response = falcon.testing.simulate_get(
            app,
            self.ROUTE,
            params=self.params(
                **{
                    'issues[limit]': '2',
                    'issues[sort]': '-id',
                    'issues[filter]': 'severity=high',
                    'issues[cursor]': next_anchor,
                }
            ),
        )
        assert next_response.status_code == 200
        assert self.item_ids(next_response.json['collections']['issues']) == ['ISS-01']

        changed_filter_response = falcon.testing.simulate_get(
            app,
            self.ROUTE,
            params=self.params(
                **{
                    'issues[limit]': '2',
                    'issues[sort]': '-id',
                    'issues[filter]': 'severity=low',
                    'issues[cursor]': next_anchor,
                }
            ),
        )
        assert changed_filter_response.status_code == 207
        error = changed_filter_response.json['collections']['issues']['error']
        assert error['code'] == 'anchor_context_mismatch'
        assert error['param'] == 'issues[cursor]'

    def test_unknown_claim_returns_standard_not_found(self, app):
        response = falcon.testing.simulate_get(app, '/claims/UNKNOWN/review')
        assert response.status_code == 404
        assert response.json['title'] == 'Claim review not found'
