# -*- coding: utf-8 -*-
import wsgiref.util

import bottle
from .tools import ServerTestBase, api
from bottle import HTTPError, response, tob


class CloseableBody:
    def __init__(self, body):
        self.body = body
        self.closed = False

    def __iter__(self):
        return iter(self.body)

    def close(self):
        self.closed = True


class PaymentError(Exception):
    def __init__(self, business_code):
        super().__init__(business_code)
        self.business_code = business_code


class NegotiatingService:
    def __init__(self):
        self.error_dictionary = None
        self.closeable_body = None

    def __call__(self, environ, start_response):
        self.error_dictionary = environ.get('bottle.mount.error_codes')
        mode = environ['PATH_INFO'].strip('/')

        if mode == 'exception':
            raise PaymentError('PAYMENT_FIELD_INVALID')

        if mode == 'committed':
            start_response('400 Bad Request', [
                ('Content-Type', 'text/plain'),
                ('X-Business-Code', 'PAYMENT_FIELD_INVALID'),
            ])
            def body():
                yield tob('child representation')
                raise PaymentError('PAYMENT_FIELD_INVALID')
            return body()

        if mode == 'replaced-stream':
            self.closeable_body = CloseableBody([tob('child representation')])
            start_response('400 Bad Request', [
                ('Content-Type', 'text/plain'),
                ('X-Business-Code', 'PAYMENT_FIELD_INVALID'),
            ])
            return self.closeable_body

        start_response('200 OK', [('Content-Type', 'text/plain')])
        return [tob('ok')]

class TestAppMounting(ServerTestBase):
    def setUp(self):
        ServerTestBase.setUp(self)
        self.subapp = bottle.Bottle()

        @self.subapp.route('/')
        @self.subapp.route('/test/<test>')
        def test(test='foo'):
            return test

    def test_mount_unicode_path_bug602(self):
        self.app.mount('/mount/', self.subapp)
        self.assertBody('äöü', '/mount/test/äöü')
        self.app.route('/route/<param>', callback=lambda param: param)
        self.assertBody('äöü', '/route/äöü')

    def test_mount_order_bug581(self):
        self.app.mount('/test/', self.subapp)

        # This should not match
        self.app.route('/<test:path>', callback=lambda test: test)

        self.assertStatus(200, '/test/')
        self.assertBody('foo', '/test/')

    def test_mount(self):
        self.app.mount('/test/', self.subapp)
        self.assertStatus(404, '/')
        self.assertStatus(404, '/test')
        self.assertStatus(200, '/test/')
        self.assertBody('foo', '/test/')
        self.assertStatus(200, '/test/test/bar')
        self.assertBody('bar', '/test/test/bar')

    def test_mount_meta(self):
        self.app.mount('/test/', self.subapp)
        self.assertEqual(
            self.subapp.config['_mount.prefix'], '/test/')
        self.assertEqual(
            self.subapp.config['_mount.app'], self.app)

    @api('0.9', '0.13')
    def test_no_slash_prefix(self):
        self.app.mount('/test', self.subapp)
        self.assertStatus(404, '/')
        self.assertStatus(200, '/test')
        self.assertBody('foo', '/test')
        self.assertStatus(200, '/test/')
        self.assertBody('foo', '/test/')
        self.assertStatus(200, '/test/test/bar')
        self.assertBody('bar', '/test/test/bar')

    def test_mount_no_plugins(self):
        def plugin(func):
            def wrapper(*a, **ka):
                return 'Plugin'
            return wrapper
        self.app.install(plugin)
        self.app.route('/foo', callback=lambda: 'baz')
        self.app.mount('/test/', self.subapp)
        self.assertBody('Plugin', '/foo')
        self.assertBody('foo', '/test/')

    def test_mount_wsgi(self):
        status = {}
        def app(environ, start_response):
            start_response('200 OK', [('X-Test', 'WSGI')])
            return 'WSGI ' + environ['PATH_INFO']
        self.app.mount('/test', app)
        self.assertStatus(200, '/test/')
        self.assertBody('WSGI /', '/test')
        self.assertBody('WSGI /', '/test/')
        self.assertHeader('X-Test', 'WSGI', '/test/')
        self.assertBody('WSGI /test/bar', '/test/test/bar')
            
    def test_mount_cookie(self):
        @self.subapp.route('/cookie')
        def test_cookie():
            response.set_cookie('a', 'a')
            response.set_cookie('b', 'b')
        self.app.mount('/test/', self.subapp)
        c = self.urlopen('/test/cookie')['header']['Set-Cookie']
        self.assertEqual(['a=a', 'b=b'], list(sorted(c.split(', '))))

    def test_mount_wsgi_ctype_bug(self):
        status = {}
        def app(environ, start_response):
            start_response('200 OK', [('Content-Type', 'test/test')])
            return 'WSGI ' + environ['PATH_INFO']
        self.app.mount('/test', app)
        self.assertHeader('Content-Type', 'test/test', '/test/')

    def test_mount_json_bug(self):
        @self.subapp.route('/json')
        def route():
            return {'a': 5}
        self.app.mount('/test/', self.subapp)
        self.assertHeader('Content-Type', 'application/json', '/test/json')

    def test_mount_get_url(self):
        @self.subapp.route('/test', name="test")
        def route():
            return bottle.url("test")

        self.app.mount('/test/', self.subapp)
        self.assertBody('/test/test', '/test/test')

    def test_mount_error_dictionary_keeps_child_body(self):
        service = NegotiatingService()
        self.app.mount('/service', service, error_codes={400: 422})

        result = self.urlopen('/service/replaced-stream')

        self.assertEqual(service.error_dictionary, {400: 422})
        self.assertEqual(422, result['code'])
        self.assertEqual(tob('child representation'), result['body'])
        self.assertEqual('PAYMENT_FIELD_INVALID',
                         result['header']['X-Business-Code'])

    def test_mount_error_dictionary_replaces_body_and_closes_stream(self):
        service = NegotiatingService()
        parent_error = HTTPError(422, 'parent representation')
        self.app.error(422, lambda error: error.body)
        self.app.mount('/service', service, error_codes={400: parent_error})

        result = self.urlopen('/service/replaced-stream')

        self.assertEqual(422, result['code'])
        self.assertIn(b'parent representation', result['body'])
        self.assertNotIn(b'child representation', result['body'])
        self.assertTrue(service.closeable_body.closed)

    def test_mount_error_dictionary_translates_uncommitted_exception(self):
        service = NegotiatingService()
        def translate_payment_error(error):
            return HTTPError(422, error.business_code)

        self.app.error(422, lambda error: error.body)
        self.app.mount('/service', service, error_codes={PaymentError: translate_payment_error})

        result = self.urlopen('/service/exception')

        self.assertEqual(422, result['code'])
        self.assertEqual(tob('PAYMENT_FIELD_INVALID'), result['body'])

    def test_mount_error_dictionary_keeps_committed_response(self):
        service = NegotiatingService()
        self.app.mount('/service', service, error_codes={
            PaymentError: HTTPError(500, 'must not replace committed response'),
        })

        result = self.urlopen('/service/committed')

        self.assertEqual(400, result['code'])
        self.assertEqual(tob('child representation'), result['body'])
        self.assertEqual('PAYMENT_FIELD_INVALID',
                         result['header']['X-Business-Code'])

    def test_mount_error_dictionary_parent_failure_sends_one_response(self):
        service = NegotiatingService()

        def translate_payment_error(error):
            raise HTTPError(500, error.business_code)

        self.app.mount('/service', service, error_codes={
            PaymentError: translate_payment_error,
        })
        self.app.error(500, lambda error: error.body)

        env = {}
        wsgiref.util.setup_testing_defaults(env)
        env['REQUEST_METHOD'] = 'GET'
        env['PATH_INFO'] = '/service/exception'
        statuses = []

        def start_response(status, headers, exc_info=None):
            statuses.append((status, headers, exc_info))

        body = self.app(env, start_response)
        list(body)
        bottle._try_close(body)

        self.assertEqual(1, len(statuses))
        self.assertEqual(500, int(statuses[0][0].split()[0]))
        self.assertEqual(tob('PAYMENT_FIELD_INVALID'), b''.join(body))

    def test_mount_error_dictionary_passes_exc_info_for_replaced_exception(self):
        service = NegotiatingService()
        self.app.mount('/service', service, error_codes={
            PaymentError: HTTPError(422, 'parent representation'),
        })

        env = {}
        wsgiref.util.setup_testing_defaults(env)
        env['REQUEST_METHOD'] = 'GET'
        env['PATH_INFO'] = '/service/exception'
        statuses = []

        def start_response(status, headers, exc_info=None):
            statuses.append((status, headers, exc_info))

        body = self.app(env, start_response)
        list(body)
        bottle._try_close(body)

        self.assertEqual(1, len(statuses))
        self.assertEqual(PaymentError, statuses[0][2][0])


class TestAppMerging(ServerTestBase):
    def setUp(self):
        ServerTestBase.setUp(self)
        self.subapp = bottle.Bottle()
        @self.subapp.route('/')
        @self.subapp.route('/test/<test>')
        def test(test='foo'):
            return test

    def test_merge(self):
        self.app.merge(self.subapp)
        self.assertStatus(200, '/')
        self.assertBody('foo', '/')
        self.assertStatus(200, '/test/bar')
        self.assertBody('bar', '/test/bar')
