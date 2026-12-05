# -*- coding: utf-8 -*-
import functools
import json
import time

import bottle
from bottle import HTTPResponse, json_dumps
from .tools import ServerTestBase


class MarkerPlugin(object):
    def apply(self, callback, route):
        if not route.config.get('batch_marker'):
            return callback

        @functools.wraps(callback)
        def wrapper(*args, **kwargs):
            return callback(*args, **kwargs) + ':plugin'

        return wrapper


class TestBatchDispatcher(ServerTestBase):
    def setUp(self):
        super(TestBatchDispatcher, self).setUp()
        self.closed = []

        @self.app.route('/normal', method=['GET', 'POST'])
        def normal():
            return 'normal:%s:%s' % (
                bottle.request.method, bottle.request.get_header('X-Test'))

        @self.app.get('/short')
        def short():
            return 'ok'

        @self.app.get('/stream')
        def stream():
            def generate():
                for chunk in (b'a', b'b', b'c'):
                    yield chunk
            return generate()

        @self.app.get('/huge')
        def huge():
            def generate():
                try:
                    for _ in range(100):
                        yield b'x' * 10
                finally:
                    self.closed.append('huge')
            return generate()

        @self.app.get('/broken')
        def broken():
            def generate():
                try:
                    yield b'partial'
                    raise ValueError('read exploded')
                finally:
                    self.closed.append('broken')
            return generate()

        @self.app.get('/slow')
        def slow():
            def generate():
                try:
                    for _ in range(50):
                        time.sleep(0.01)
                        yield b's'
                finally:
                    self.closed.append('slow')
            return generate()

        @self.app.get('/redirect')
        def redirect():
            bottle.redirect('/target')

        @self.app.get('/response')
        def response():
            raise HTTPResponse('teapot', 418, {'X-From': 'response'})

        @self.app.get('/plugin', batch_marker=True)
        def plugin():
            return 'value'

        @self.app.get('/error')
        def error():
            raise RuntimeError('batch test error')

        @self.app.get('/manual')
        def manual():
            bottle.response.set_header('X-Outer', 'kept')
            bottle.response.status = 201
            bottle.BatchDispatcher(bottle.default_app()).dispatch([
                {'path': '/redirect'},
            ])
            return 'manual'

    def test_order_path_method_headers_stream_and_redirect(self):
        dispatcher = bottle.BatchDispatcher(self.app)
        results = dispatcher.dispatch([
            {'path': '/normal', 'method': 'POST',
             'headers': {'X-Test': 'forwarded'}},
            {'path': '/stream'},
            {'path': '/redirect'},
        ])

        self.assertEqual([result.index for result in results], [0, 1, 2])
        self.assertEqual(results[0].status, 200)
        self.assertEqual(results[0].text, 'normal:POST:forwarded')
        self.assertEqual(results[1].status, 200)
        self.assertEqual(results[1].body, b'abc')
        self.assertIn(results[2].status, (302, 303))
        self.assertTrue(results[2].get_header('Location').endswith('/target'))
        self.assertTrue(all(result.ok for result in results))

    def test_limit_closes_only_current_item_then_redirect_survives(self):
        dispatcher = bottle.BatchDispatcher(self.app, max_bytes=5)
        results = dispatcher.dispatch([
            {'path': '/short'},
            {'path': '/huge'},
            {'path': '/redirect'},
        ])

        self.assertEqual(len(results), 3)
        self.assertEqual(results[0].text, 'ok')
        self.assertTrue(results[1].truncated)
        self.assertEqual(results[1].limit_kind, 'bytes')
        self.assertEqual(results[1].body, b'xxxxx')
        self.assertEqual(self.closed, ['huge'])

        # Closing the over-limit item again is harmless and must not steal the
        # response context needed by the redirect that follows it.
        results[1].close()
        self.assertEqual(self.closed, ['huge'])
        self.assertIn(results[2].status, (302, 303))
        self.assertTrue(results[2].get_header('Location').endswith('/target'))

    def test_read_failure_is_ordered_and_later_item_continues(self):
        dispatcher = bottle.BatchDispatcher(self.app)
        results = dispatcher.dispatch([
            {'path': '/broken'},
            {'path': '/redirect'},
        ])

        self.assertEqual(len(results), 2)
        self.assertEqual(results[0].body, b'partial')
        self.assertIn('read failure', results[0].error)
        self.assertIn('ValueError', results[0].error)
        self.assertEqual(self.closed, ['broken'])
        self.assertIn(results[1].status, (302, 303))
        self.assertTrue(results[1].get_header('Location').endswith('/target'))

    def test_per_item_time_limit_closes_stream_and_continues(self):
        dispatcher = bottle.BatchDispatcher(self.app)
        results = dispatcher.dispatch([
            {'path': '/slow', 'timeout': 0.03},
            {'path': '/redirect'},
        ])

        self.assertTrue(results[0].truncated)
        self.assertEqual(results[0].limit_kind, 'time')
        self.assertEqual(self.closed, ['slow'])
        self.assertIn(results[1].status, (302, 303))
        self.assertTrue(results[1].get_header('Location').endswith('/target'))

    def test_http_response_error_handler_and_route_plugin(self):
        self.app.install(MarkerPlugin())
        dispatcher = bottle.BatchDispatcher(self.app)
        results = dispatcher.dispatch([
            {'path': '/response'},
            {'path': '/plugin'},
            {'path': '/error'},
        ])

        self.assertEqual(results[0].status, 418)
        self.assertEqual(results[0].text, 'teapot')
        self.assertEqual(results[0].get_header('X-From'), 'response')
        self.assertEqual(results[1].text, 'value:plugin')
        self.assertEqual(results[2].status, 500)
        self.assertIn('Error: 500 Internal Server Error', results[2].text)

    def test_outer_response_survives_child_dispatch(self):
        result = self.urlopen('/manual')
        self.assertEqual(result['code'], 201)
        self.assertEqual(result['body'], b'manual')
        self.assertEqual(result['header']['X-Outer'], 'kept')

    def test_batch_endpoint_json_and_uninstall(self):
        self.app.install(MarkerPlugin())
        plugin = bottle.BatchPlugin('/batch', app=self.app, max_bytes=5)
        self.app.install(plugin)

        envelope = {
            'requests': [
                {'path': '/short'},
                {'path': '/huge'},
                {'path': '/redirect'},
            ]
        }
        result = self.urlopen(
            '/batch', method='POST', post=json_dumps(envelope),
            env={'CONTENT_TYPE': 'application/json'})
        self.assertEqual(result['code'], 200)
        self.assertEqual(result['header']['X-Batch-Count'], '3')

        payload = json.loads(result['body'].decode('utf8'))
        self.assertEqual([item['index'] for item in payload], [0, 1, 2])
        self.assertEqual(payload[0]['body'], 'ok')
        self.assertTrue(payload[1]['truncated'])
        self.assertTrue(payload[1]['body'])
        self.assertIn('Location', payload[2]['headers'])

        # A bare JSON body is accepted as well (Content-Type is optional here).
        bare = self.urlopen('/batch', method='POST',
                            post=json_dumps([{'path': '/short'}]))
        self.assertEqual(bare['code'], 200)
        self.assertEqual(json.loads(bare['body'].decode('utf8'))[0]['body'], 'ok')

        # Routes outside the batch keep their normal plugin and error output.
        self.assertBody('value:plugin', '/plugin')
        self.assertStatus(500, '/error')

        self.app.uninstall(plugin)
        self.assertStatus(404, '/batch')
        self.assertBody('value:plugin', '/plugin')


class TestBatchPluginForms(ServerTestBase):
    def test_both_positional_constructor_orders_and_bottle_helper(self):
        self.app.route('/source', callback=lambda: 'source')

        plugin_a = bottle.BatchPlugin(self.app, '/a')
        self.app.install(plugin_a)
        plugin_b = bottle.BatchPlugin('/b', self.app)
        self.app.install(plugin_b)
        plugin_c = self.app.batch('/c')

        envelope = json_dumps([{'path': '/source'}])
        for path in ('/a', '/b', '/c'):
            result = self.urlopen(
                path, method='POST', post=envelope,
                env={'CONTENT_TYPE': 'application/json'})
            self.assertEqual(result['code'], 200)
            payload = json.loads(result['body'].decode('utf8'))
            self.assertEqual(payload[0]['body'], 'source')

        self.app.uninstall(plugin_a)
        self.app.uninstall(plugin_b)
        self.app.uninstall(plugin_c)
        for path in ('/a', '/b', '/c'):
            self.assertStatus(404, path)
