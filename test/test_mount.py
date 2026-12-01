# -*- coding: utf-8 -*-
import bottle
from .tools import ServerTestBase, api
from bottle import response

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


class TestAppMountingUrls(ServerTestBase):
    def make_apps(self):
        self.child = bottle.Bottle()
        self.rooms = bottle.Bottle()

        @self.app.route('/detail', name='detail')
        def parent_detail():
            return self.app.get_url('detail')

        @self.child.route('/detail', name='detail')
        def child_detail():
            return self.child.get_url('detail')

        @self.rooms.route('/<room:int>', name='detail')
        def room_detail(room):
            return self.rooms.get_url('detail', room=room, page=2)

        self.child.mount('/rooms/', self.rooms)
        self.app.mount('/ops/', self.child, name='ops')
        self.app.mount('/field/', self.child, name='field')

    def body(self, path, script_name=''):
        env = {'SCRIPT_NAME': script_name} if script_name else None
        return self.urlopen(path, env=env)['body'].decode('utf8')

    def follow(self, link, script_name=''):
        from urllib.parse import urlsplit
        path = urlsplit(link).path
        if script_name and path.startswith(script_name):
            path = path[len(script_name):] or '/'
        return self.body(path, script_name)

    def test_two_entries_keep_their_own_links(self):
        self.make_apps()
        ops_link = self.body('/ops/rooms/3')
        field_link = self.body('/field/rooms/3')
        self.assertEqual('/ops/rooms/3?page=2', ops_link)
        self.assertEqual('/field/rooms/3?page=2', field_link)
        self.assertEqual(ops_link, self.follow(ops_link))
        self.assertEqual(field_link, self.follow(field_link))

    def test_two_entries_with_gateway_script_name(self):
        self.make_apps()
        ops_link = self.body('/ops/rooms/3', '/console')
        field_link = self.body('/field/rooms/3', '/console')
        self.assertEqual('/console/ops/rooms/3?page=2', ops_link)
        self.assertEqual('/console/field/rooms/3?page=2', field_link)
        self.assertEqual(ops_link, self.follow(ops_link, '/console'))
        self.assertEqual(field_link, self.follow(field_link, '/console'))

    def test_local_names_and_explicit_mountpoint(self):
        self.make_apps()
        self.assertEqual('/detail', self.body('/detail'))
        self.assertEqual('/ops/detail', self.body('/ops/detail'))
        self.assertEqual('/field/detail', self.body('/field/detail'))

        self.assertEqual('/ops/detail',
                         self.app.get_url('detail', mountpoint='/ops/'))
        self.assertEqual('/field/detail',
                         self.app.get_url('detail', mountpoint='field'))
        self.assertEqual('/ops/detail',
                         self.child.get_url('detail', mountpoint='/ops/'))
        self.assertEqual('/field/detail',
                         self.child.get_url('detail', mountpoint='/field/'))
        self.assertEqual('/ops/rooms/5',
                         self.rooms.get_url('detail', room=5,
                                            mountpoint='/ops/rooms/'))

    def test_explicit_mountpoint_errors(self):
        self.make_apps()
        with self.assertRaisesRegex(bottle.RouteMountError, r'/missing/'):
            self.app.get_url('detail', mountpoint='/missing/')
        with self.assertRaisesRegex(bottle.RouteMountError, r'missing-route'):
            self.app.get_url('missing-route', mountpoint='/ops/')

        other = bottle.Bottle()
        other.route('/detail', name='detail', callback=lambda: 'other')
        self.app.mount('/dup/', other)
        self.app.mount('/dup/', self.child)
        with self.assertRaisesRegex(bottle.RouteMountAmbiguousError, r'/dup/'):
            self.app.get_url('detail', mountpoint='/dup/')

    def test_exception_does_not_leak_path_context(self):
        self.child = bottle.Bottle()

        @self.child.route('/detail', name='detail')
        def child_detail():
            if bottle.request.query.get('crash'):
                raise RuntimeError('crash')
            return self.child.get_url('detail')

        self.app.catchall = False
        self.child.catchall = False
        self.app.mount('/ops/', self.child)
        self.app.mount('/field/', self.child)

        env = {'SCRIPT_NAME': '/console', 'PATH_INFO': '/field/detail',
               'QUERY_STRING': 'crash=1', 'REQUEST_METHOD': 'GET'}
        import wsgiref.util
        wsgiref.util.setup_testing_defaults(env)
        with self.assertRaises(RuntimeError):
            self.wsgiapp(env, lambda status, headers, exc_info=None: None)
        self.assertEqual(('/console', '/field/detail'),
                         (env['SCRIPT_NAME'], env['PATH_INFO']))

        self.assertEqual('/console/ops/detail',
                         self.body('/ops/detail', '/console'))
        self.assertEqual('/console/field/detail',
                         self.body('/field/detail', '/console'))

    def test_concurrent_requests_keep_their_mountpoint(self):
        import threading
        self.child = bottle.Bottle()
        handler_barrier = threading.Barrier(2, timeout=5)

        @self.child.route('/detail', name='detail')
        def child_detail():
            handler_barrier.wait()
            return self.child.get_url('detail')

        self.app.mount('/ops/', self.child)
        self.app.mount('/field/', self.child)

        results = {}
        errors = []
        start = threading.Barrier(2)

        def request(path):
            try:
                start.wait()
                results[path] = self.urlopen(path)['body'].decode('utf8')
            except Exception as error:
                errors.append(error)

        threads = [threading.Thread(target=request, args=(path,))
                   for path in ('/ops/detail', '/field/detail')]
        for thread in threads: thread.start()
        for thread in threads: thread.join()

        self.assertFalse(errors)
        self.assertEqual('/ops/detail', results['/ops/detail'])
        self.assertEqual('/field/detail', results['/field/detail'])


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
