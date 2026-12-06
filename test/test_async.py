# -*- coding: utf-8 -*-
import asyncio
import io
import sys
import threading
import time
import unittest

import bottle


def async_environ(path, query=''):
    return {
        'PATH_INFO': path,
        'REQUEST_METHOD': 'GET',
        'QUERY_STRING': query,
        'SERVER_NAME': 'localhost',
        'SERVER_PORT': '80',
        'SERVER_PROTOCOL': 'HTTP/1.1',
        'wsgi.url_scheme': 'http',
        'wsgi.input': io.BytesIO(),
        'wsgi.errors': sys.stderr,
        'wsgi.version': (1, 0),
    }


def async_call(app, path, query='', consume=True):
    result = {}

    def start_response(status, headers, exc_info=None):
        result['status'] = status
        result['headers'] = dict(headers)
        result['headers_list'] = list(headers)

    body = app(async_environ(path, query), start_response)
    chunks = []
    try:
        if consume:
            chunks.extend(body)
    finally:
        bottle._try_close(body)
    result['body'] = b''.join(chunks)
    return result


class TestAsyncBridge(unittest.TestCase):

    def setUp(self):
        self.app = bottle.Bottle()
        self.app.config['async.timeout'] = 0.25

    def test_sync_and_async_routes_share_app(self):
        @self.app.route('/sync')
        def sync_route():
            return bottle.request.path

        @self.app.route('/async')
        async def async_route():
            await asyncio.sleep(0)
            bottle.response.headers['X-Async'] = bottle.request.path
            return {'path': bottle.request.path}

        self.assertEqual(async_call(self.app, '/sync')['body'], b'/sync')
        result = async_call(self.app, '/async')
        self.assertEqual(result['status'], '200 OK')
        self.assertEqual(result['body'], b'{"path": "/async"}')
        self.assertEqual(result['headers']['X-Async'], '/async')
        self.assertEqual(result['headers']['Content-Type'], 'application/json')

    def test_async_generator_headers_and_close(self):
        closed = []

        @self.app.route('/stream')
        async def stream():
            bottle.response.headers['X-Before'] = 'yes'
            try:
                yield 'first'
                bottle.response.headers['X-After'] = 'yes'
                yield 'second'
            finally:
                closed.append(True)

        # The first chunk is pulled before start_response() is called, so a
        # header set by that chunk is delivered, but a later one is not.
        result = async_call(self.app, '/stream', consume=False)
        self.assertEqual(result['headers']['X-Before'], 'yes')
        self.assertNotIn('X-After', result['headers'])
        self.assertTrue(closed)

        result = async_call(self.app, '/stream')
        self.assertEqual(result['body'], b'firstsecond')
        self.assertEqual(result['headers']['X-Before'], 'yes')
        self.assertNotIn('X-After', result['headers'])

    def test_timeout_cancels_and_closes_generator(self):
        events = []

        @self.app.route('/timeout')
        async def timeout_route():
            try:
                await asyncio.sleep(10)
            finally:
                events.append('cancelled')

        @self.app.route('/slow-stream')
        async def slow_stream():
            try:
                yield 'first'
                await asyncio.sleep(10)
                yield 'second'
            finally:
                events.append('closed')

        started = time.time()
        result = async_call(self.app, '/timeout')
        self.assertEqual(result['status'], '504 Gateway Timeout')
        self.assertLess(time.time() - started, 1.0)
        self.assertIn('cancelled', events)

        iterator = iter(self.app(async_environ('/slow-stream'),
                             lambda s, h, e=None: None))
        self.assertEqual(next(iterator), b'first')
        self.assertRaises(bottle.HTTPError, next, iterator)
        bottle._try_close(iterator)
        self.assertIn('closed', events)

    def test_concurrent_requests_keep_context_local_objects(self):
        @self.app.hook('before_request')
        def mark_request():
            bottle.local.marker = bottle.request.path

        @self.app.route('/slow')
        async def slow():
            await asyncio.sleep(10)

        @self.app.route('/fast')
        async def fast():
            await asyncio.sleep(0.05)
            return '%s:%s' % (bottle.request.path, bottle.local.marker)

        results = {}
        barrier = threading.Barrier(2)

        def call(name, path):
            barrier.wait()
            results[name] = async_call(self.app, path)

        threads = [threading.Thread(target=call, args=('slow', '/slow')),
                   threading.Thread(target=call, args=('fast', '/fast'))]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()

        self.assertEqual(results['slow']['status'], '504 Gateway Timeout')
        self.assertEqual(results['fast']['body'], b'/fast:/fast')

        # After the slow request was cancelled, the next request still sees its
        # own context-local state, not a value left behind by the timed-out task.
        result = async_call(self.app, '/fast')
        self.assertEqual(result['body'], b'/fast:/fast')


if __name__ == '__main__':
    unittest.main()
