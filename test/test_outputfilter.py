# -*- coding: utf-8 -*-
'''Everything returned by Bottle()._cast() MUST be WSGI compatiple.'''

import unittest
import bottle
from bottle import tob, touni
from .tools import ServerTestBase, tobs, warn

USING_UJSON = True

try:
    import ujson
except ImportError:
    USING_UJSON = False

class TestOutputFilter(ServerTestBase):
    ''' Tests for WSGI functionality, routing and output casting (decorators) '''

    def test_bytes(self):
        self.app.route('/')(lambda: tob('test'))
        self.assertBody('test')

    def test_bytearray(self):
        self.app.route('/')(lambda: map(tob, ['t', 'e', 'st']))
        self.assertBody('test')

    def test_tuple(self):
        self.app.route('/')(lambda: ('t', 'e', 'st'))
        self.assertBody('test')

    def test_emptylist(self):
        self.app.route('/')(lambda: [])
        self.assertBody('')

    def test_none(self):
        self.app.route('/')(lambda: None)
        self.assertBody('')

    def test_illegal(self):
        self.app.route('/')(lambda: 1234)
        self.assertStatus(500)
        self.assertInBody('Unhandled exception')

    def test_error(self):
        bottle.debug(True)
        self.app.route('/')(lambda: 1/0)
        self.assertStatus(500)
        self.assertInBody('ZeroDivisionError')

    def test_fatal_error(self):
        @self.app.route('/')
        def test(): raise KeyboardInterrupt()
        self.assertRaises(KeyboardInterrupt, self.assertStatus, 500)

    def test_file(self):
        self.app.route('/')(lambda: tobs('test'))
        self.assertBody('test')

    def test_unicode(self):
        self.app.route('/')(lambda: touni('äöüß'))
        self.assertBody(touni('äöüß').encode('utf8'))

        self.app.route('/')(lambda: [touni('äö'), touni('üß')])
        self.assertBody(touni('äöüß').encode('utf8'))

        @self.app.route('/')
        def test5():
            bottle.response.content_type='text/html; charset=iso-8859-15'
            return touni('äöüß')
        self.assertBody(touni('äöüß').encode('iso-8859-15'))

        @self.app.route('/')
        def test5():
            bottle.response.content_type='text/html'
            return touni('äöüß')
        self.assertBody(touni('äöüß').encode('utf8'))

    def test_json(self):
        self.app.route('/')(lambda: {'a': 1})

        self.assertBody(bottle.json_dumps({'a': 1}))
        self.assertHeader('Content-Type','application/json')

    @unittest.skipIf(USING_UJSON, 'ujson do not throw exception in serialize')
    def test_json_serialization_error(self):
        """
        Verify that 500 errors serializing dictionaries don't return
        content-type application/json
        """
        self.app.route('/')(lambda: {'a': set()})

        self.assertStatus(500)
        self.assertHeader('Content-Type','text/html; charset=UTF-8')


    def test_json_HTTPResponse(self):
        self.app.route('/')(lambda: bottle.HTTPResponse({'a': 1}, 500))

        self.assertBody(bottle.json_dumps({'a': 1}))
        self.assertHeader('Content-Type','application/json')

    def test_json_HTTPError(self):
        self.app.error(400)(lambda e: e.body)
        self.app.route('/')(lambda: bottle.HTTPError(400, {'a': 1}))

        self.assertBody(bottle.json_dumps({'a': 1}))
        self.assertHeader('Content-Type','application/json')

    def test_json_config_enable_false(self):
        self.app.config['json.enable'] = False
        self.app.route('/')(lambda: {'t': 1, 'e': 2, 'st': 3})

        self.assertBody('test')
        self.assertHeader('Content-Type','text/html; charset=UTF-8')

    def test_json_config_dump_func(self):
        self.app.config['json.dump_func'] = lambda x: bottle.json_dumps([*x])
        self.app.route('/')(lambda: {'a': 1})

        self.assertBody(bottle.json_dumps(['a']))
        self.assertHeader('Content-Type','application/json')

    def test_json_custom_plugin(self):
        self.app.uninstall(bottle.JSONPlugin)
        self.app.install(bottle.JSONPlugin(lambda x: bottle.json_dumps([*x])))
        self.app.route('/')(lambda: {'a': 1})

        self.assertBody(bottle.json_dumps(['a']))
        self.assertHeader('Content-Type','application/json')

    def test_representation_direct_and_httpresponse(self):
        data = {
            'reading': {'id': 1, 'value': 42.5},
            'marker': {'id': 2, 'depth': 12.0},
            'metadata': {'id': 3, 'name': 'core-sample'},
        }
        calls = []

        def serializer(payload, **kwargs):
            calls.append((payload['resource_kind'], payload, kwargs))
            return bottle.json_dumps(payload, **kwargs)

        self.app.representations.register(
            'core-catalog',
            media_type='application/vnd.core-catalog+json',
            serializer=serializer,
            serialization_kwargs={'sort_keys': True, 'separators': (',', ':')},
            error_class=bottle.RepresentationError,
        )

        def direct(resource_kind):
            result = dict(data[resource_kind])
            result['resource_kind'] = resource_kind
            return result

        def response(resource_kind):
            result = dict(data[resource_kind])
            result['resource_kind'] = resource_kind
            return bottle.HTTPResponse(result, 200)

        def raised_response(resource_kind):
            result = dict(data[resource_kind])
            result['resource_kind'] = resource_kind
            raise bottle.HTTPResponse(result, 200)

        self.app.get('/direct/<resource_kind>', representation='core-catalog',
                     callback=direct)
        self.app.get('/response/<resource_kind>', representation='core-catalog',
                     callback=response)
        self.app.get('/raised/<resource_kind>', representation='core-catalog',
                     callback=raised_response)

        for resource_kind in ('reading', 'marker', 'metadata'):
            direct_payload = dict(data[resource_kind])
            direct_payload['resource_kind'] = resource_kind
            expected = bottle.json_dumps(
                direct_payload, sort_keys=True, separators=(',', ':'))

            direct_result = self.urlopen('/direct/' + resource_kind)
            response_result = self.urlopen('/response/' + resource_kind)
            raised_result = self.urlopen('/raised/' + resource_kind)
            self.assertEqual(tob(expected), direct_result['body'])
            self.assertEqual('application/vnd.core-catalog+json',
                             direct_result['header']['Content-Type'])
            self.assertEqual(tob(expected), response_result['body'])
            self.assertEqual('application/vnd.core-catalog+json',
                             response_result['header']['Content-Type'])
            self.assertEqual(tob(expected), raised_result['body'])
            self.assertEqual('application/vnd.core-catalog+json',
                             raised_result['header']['Content-Type'])

        recorded_resources = [call[0] for call in calls]
        self.assertEqual(recorded_resources, [
            'reading', 'reading', 'reading',
            'marker', 'marker', 'marker',
            'metadata', 'metadata', 'metadata'
        ])
        self.assertTrue(all(call[2] == {
            'sort_keys': True,
            'separators': (',', ':'),
        } for call in calls))

    def test_representation_serialization_error_classification(self):
        class SerializationFailure(Exception):
            pass

        def broken_serializer(payload):
            raise SerializationFailure('unsupported payload')

        self.app.representations.register(
            'broken',
            serializer=broken_serializer,
            error_class=bottle.RepresentationError,
        )
        self.app.route('/', representation='broken')(lambda: {'ok': False})

        result = self.urlopen('/')
        self.assertEqual(400, result['code'])
        self.assertIn(b'Error serializing representation', result['body'])

    def test_unknown_representation_error_classification(self):
        with self.assertRaises(bottle.RepresentationError) as context:
            self.app.route('/', representation='missing') \
                (lambda: {'ok': False})

        self.assertEqual('missing', context.exception.representation)

    def test_representation_route_config_overrides_global_config(self):
        self.app.representations.register(
            'global', media_type='application/x-global',
            serializer=lambda payload, **kwargs: 'global')
        self.app.representations.register(
            'route', media_type='application/x-route',
            serializer=lambda payload, **kwargs: 'route')
        self.app.config['json.representation'] = 'global'

        self.app.route('/global')(lambda: {'id': 1})
        self.app.route('/route', json={'representation': 'route'}) \
            (lambda: {'id': 2})
        self.app.route('/flattened', representation={'name': 'route'}) \
            (lambda: {'id': 3})

        self.assertBody('global', '/global')
        self.assertHeader('Content-Type', 'application/x-global', '/global')
        self.assertBody('route', '/route')
        self.assertHeader('Content-Type', 'application/x-route', '/route')
        self.assertBody('route', '/flattened')
        self.assertHeader('Content-Type', 'application/x-route', '/flattened')

    def test_generator_callback(self):
        @self.app.route('/')
        def test():
            bottle.response.headers['Test-Header'] = 'test'
            yield 'foo'
        self.assertBody('foo')
        self.assertHeader('Test-Header', 'test')

    def test_empty_generator_callback(self):
        @self.app.route('/')
        def test():
            yield
            bottle.response.headers['Test-Header'] = 'test'
        self.assertBody('')
        self.assertHeader('Test-Header', 'test')

    def test_error_in_generator_callback(self):
        @self.app.route('/')
        def test():
            yield 1/0
        self.assertStatus(500)
        self.assertInBody('ZeroDivisionError')

    def test_fatal_error_in_generator_callback(self):
        @self.app.route('/')
        def test():
            yield
            raise KeyboardInterrupt()
        self.assertRaises(KeyboardInterrupt, self.assertStatus, 500)

    def test_httperror_in_generator_callback(self):
        @self.app.route('/')
        def test():
            yield
            bottle.abort(404, 'teststring')
        self.assertInBody('teststring')
        self.assertInBody('404 Not Found')
        self.assertStatus(404)

    def test_httpresponse_in_generator_callback(self):
        @self.app.route('/')
        def test():
            yield bottle.HTTPResponse('test')
        self.assertBody('test')

    def test_unicode_generator_callback(self):
        @self.app.route('/')
        def test():
            yield touni('äöüß')
        self.assertBody(touni('äöüß').encode('utf8'))

    def test_invalid_generator_callback(self):
        @self.app.route('/')
        def test():
            yield 1234
        self.assertStatus(500)
        self.assertInBody('Unsupported response type')

    def test_iterator_with_close(self):
        class MyIter(object):
            def __init__(self, data):
                self.data = data
                self.closed = False
            def close(self):    self.closed = True
            def __iter__(self): return iter(self.data)

        byte_iter = MyIter([tob('abc'), tob('def')])
        unicode_iter = MyIter([touni('abc'), touni('def')])

        for test_iter in (byte_iter, unicode_iter):
            @self.app.route('/')
            def test(): return test_iter
            self.assertInBody('abcdef')
            self.assertTrue(byte_iter.closed)

    def test_cookie(self):
        """ WSGI: Cookies """
        @bottle.route('/cookie')
        def test():
            bottle.response.set_cookie('b', 'b')
            bottle.response.set_cookie('c', 'c', path='/')
            return 'hello'
        try:
            c = self.urlopen('/cookie')['header'].get_all('Set-Cookie', '')
        except:
            c = self.urlopen('/cookie')['header'].get('Set-Cookie', '').split(',')
            c = [x.strip() for x in c]
        self.assertTrue('b=b' in c)
        self.assertTrue('c=c; Path=/' in c)
