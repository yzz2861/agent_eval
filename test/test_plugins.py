# -*- coding: utf-8 -*-
import unittest
import wsgiref.util
from . import tools

from bottle import HTTPResponse, HTTPError, json_dumps, tob


class MyPlugin(object):
    def __init__(self):
        self.app = None
        self.add_args = {}
        self.add_content = ''

    def setup(self, app):
        self.app = app

    def apply(self, func, config):
        def wrapper(*a, **ka):
            ka.update(self.add_args)
            self.lastcall = func, a, ka
            return ''.join(func(*a, **ka)) + self.add_content
        return wrapper


def my_decorator(func):
    def wrapper(*a, **ka):
        return list(func(*a, **ka))[-1]



class TestPluginManagement(tools.ServerTestBase):

    def verify_installed(self, plugin, otype, **config):
        self.assertEqual(type(plugin), otype)
        self.assertEqual(plugin.config, config)
        self.assertEqual(plugin.app, self.app)
        self.assertTrue(plugin in self.app.plugins)

    def test_install_plugin(self):
        plugin = MyPlugin()
        installed = self.app.install(plugin)
        self.assertEqual(plugin, installed)
        self.assertTrue(plugin in self.app.plugins)

    def test_install_decorator(self):
        installed = self.app.install(my_decorator)
        self.assertEqual(my_decorator, installed)
        self.assertTrue(my_decorator in self.app.plugins)

    def test_install_non_plugin(self):
        self.assertRaises(TypeError, self.app.install, 'I am not a plugin')

    def test_uninstall_by_instance(self):
        plugin  = self.app.install(MyPlugin())
        plugin2 = self.app.install(MyPlugin())
        self.app.uninstall(plugin)
        self.assertTrue(plugin not in self.app.plugins)
        self.assertTrue(plugin2 in self.app.plugins)

    def test_uninstall_by_type(self):
        plugin = self.app.install(MyPlugin())
        plugin2 = self.app.install(MyPlugin())
        self.app.uninstall(MyPlugin)
        self.assertTrue(plugin not in self.app.plugins)
        self.assertTrue(plugin2 not in self.app.plugins)

    def test_uninstall_by_name(self):
        plugin = self.app.install(MyPlugin())
        plugin2 = self.app.install(MyPlugin())
        plugin.name = 'myplugin'
        self.app.uninstall('myplugin')
        self.assertTrue(plugin not in self.app.plugins)
        self.assertTrue(plugin2 in self.app.plugins)

    def test_uninstall_all(self):
        plugin = self.app.install(MyPlugin())
        plugin2 = self.app.install(MyPlugin())
        self.app.uninstall(True)
        self.assertFalse(self.app.plugins)

    def test_route_plugin(self):
        plugin = MyPlugin()
        plugin.add_content = ';foo'
        @self.app.route('/a')
        @self.app.route('/b', apply=[plugin])
        def a(): return 'plugin'
        self.assertBody('plugin', '/a')
        self.assertBody('plugin;foo', '/b')

    def test_plugin_oder(self):
        self.app.install(MyPlugin()).add_content = ';global-1'
        self.app.install(MyPlugin()).add_content = ';global-2'
        l1 = MyPlugin()
        l1.add_content = ';local-1'
        l2 = MyPlugin()
        l2.add_content = ';local-2'
        @self.app.route('/a')
        @self.app.route('/b', apply=[l1, l2])
        def a(): return 'plugin'
        self.assertBody('plugin;global-2;global-1', '/a')
        self.assertBody('plugin;local-2;local-1;global-2;global-1', '/b')

    def test_skip_by_instance(self):
        g1 = self.app.install(MyPlugin())
        g1.add_content = ';global-1'
        g2 = self.app.install(MyPlugin())
        g2.add_content = ';global-2'
        l1 = MyPlugin()
        l1.add_content = ';local-1'
        l2 = MyPlugin()
        l2.add_content = ';local-2'
        @self.app.route('/a', skip=[g2, l2])
        @self.app.route('/b', apply=[l1, l2], skip=[g2, l2])
        def a(): return 'plugin'
        self.assertBody('plugin;global-1', '/a')
        self.assertBody('plugin;local-1;global-1', '/b')

    def test_skip_by_class(self):
        g1 = self.app.install(MyPlugin())
        g1.add_content = ';global-1'
        @self.app.route('/a')
        @self.app.route('/b', skip=[MyPlugin])
        def a(): return 'plugin'
        self.assertBody('plugin;global-1', '/a')
        self.assertBody('plugin', '/b')

    def test_skip_by_name(self):
        g1 = self.app.install(MyPlugin())
        g1.add_content = ';global-1'
        g1.name = 'test'
        @self.app.route('/a')
        @self.app.route('/b', skip=['test'])
        def a(): return 'plugin'
        self.assertBody('plugin;global-1', '/a')
        self.assertBody('plugin', '/b')

    def test_skip_all(self):
        g1 = self.app.install(MyPlugin())
        g1.add_content = ';global-1'
        @self.app.route('/a')
        @self.app.route('/b', skip=[True])
        def a(): return 'plugin'
        self.assertBody('plugin;global-1', '/a')
        self.assertBody('plugin', '/b')

    def test_skip_nonlist(self):
        g1 = self.app.install(MyPlugin())
        g1.add_content = ';global-1'
        @self.app.route('/a')
        @self.app.route('/b', skip=g1)
        def a(): return 'plugin'
        self.assertBody('plugin;global-1', '/a')
        self.assertBody('plugin', '/b')

    def test_json_plugin_catches_httpresponse(self):
        @self.app.get('/return')
        def _():
            return HTTPResponse({'test': 'ko'}, 402)
        @self.app.get('/raise')
        def _():
            raise HTTPResponse({'test': 'ko2'}, 402)

        self.assertBody(json_dumps({'test': 'ko'}), '/return')
        self.assertBody(json_dumps({'test': 'ko2'}), '/raise')


class TestPluginAPI(tools.ServerTestBase):

    def setUp(self):
        super(TestPluginAPI, self).setUp()
        @self.app.route('/', test='plugin.cfg')
        def test(**args):
            return ', '.join('%s:%s' % (k,v) for k,v in args.items())

    def test_callable(self):
        def plugin(func):
            def wrapper(*a, **ka):
                return func(test='me', *a, **ka) + '; tail'
            return wrapper
        self.app.install(plugin)
        self.assertBody('test:me; tail', '/')


    def test_apply(self):
        class Plugin(object):
            def apply(self, func, route):
                def wrapper(*a, **ka):
                    return func(test=route.config['test'], *a, **ka) + '; tail'
                return wrapper
            def __call__(self, func):
                raise AssertionError("Plugins must not be called "\
                                     "if they implement 'apply'")
        self.app.install(Plugin())
        self.assertBody('test:plugin.cfg; tail', '/')

    def test_instance_method_wrapper(self):
        class Plugin(object):
            api=2
            def apply(self, callback, route):
                return self.b
            def b(self): return "Hello"
        self.app.install(Plugin())
        self.assertBody('Hello', '/')

    def test_setup(self):
        class Plugin(object):
            def __call__(self, func): return func
            def setup(self, app): self.app = app
        plugin = self.app.install(Plugin())
        self.assertEqual(getattr(plugin, 'app', None), self.app)

    def test_close(self):
        class Plugin(object):
            def __call__(self, func): return func
            def close(self): self.closed = True
        plugin = self.app.install(Plugin())
        plugin2 = self.app.install(Plugin())
        self.app.uninstall(plugin)
        self.assertTrue(getattr(plugin, 'closed', False))
        self.app.close()
        self.assertTrue(getattr(plugin2, 'closed', False))


class TestPluginReplacement(tools.ServerTestBase):

    def environ(self, path='/'):
        env = {}
        wsgiref.util.setup_testing_defaults(env)
        env['REQUEST_METHOD'] = 'GET'
        env['PATH_INFO'] = path
        env['QUERY_STRING'] = ''
        return env

    def start_response(self, status, headers, exc_info=None):
        pass

    def test_streaming_response_keeps_old_plugins_until_closed(self):
        class VersionPlugin(object):
            def __init__(self, version):
                self.version = version
                self.closed = 0

            def apply(self, callback, route):
                def wrapper(*args, **kwargs):
                    result = callback(*args, **kwargs)
                    if hasattr(result, 'close'):
                        return ('%s:%s' % (self.version, part) for part in result)
                    return '%s:%s' % (self.version, result)
                return wrapper

            def close(self):
                self.closed += 1

        @self.app.route('/download')
        def download():
            yield 'first'
            yield 'second'
            yield 'third'

        @self.app.route('/ping')
        def ping():
            return 'pong'

        old_plugin = VersionPlugin('old')
        new_plugin = VersionPlugin('new')
        self.app.replace_plugins([old_plugin])

        response = self.app(self.environ('/download'), self.start_response)
        self.assertEqual(tob('old:first'), next(iter(response)))

        self.app.replace_plugins([new_plugin])
        self.assertFalse(old_plugin.closed)

        new_response = self.app(self.environ('/ping'), self.start_response)
        self.assertEqual([tob('new:pong')], list(new_response))
        self.assertFalse(old_plugin.closed)

        self.assertEqual(tob('old:second'), next(iter(response)))
        response.close()
        self.assertEqual(1, old_plugin.closed)

    def test_failed_route_build_keeps_old_plugin_set(self):
        class GoodPlugin(object):
            def apply(self, callback, route):
                return callback

        class BadPlugin(object):
            def apply(self, callback, route):
                raise RuntimeError('broken wrapper')

        @self.app.route('/download')
        def download():
            yield 'data'

        old_plugin = GoodPlugin()
        self.app.replace_plugins([old_plugin])
        route = self.app.router.match(self.environ('/download'))[0]
        old_generation = self.app._plugin_generation
        cached_callback = route.call

        with self.assertRaises(RuntimeError):
            self.app.replace_plugins([BadPlugin()])

        self.assertEqual([old_plugin], self.app.plugins)
        self.assertIs(old_generation, self.app._plugin_generation)
        self.assertIs(cached_callback, route.call)
        response = self.app(self.environ('/download'), self.start_response)
        self.assertEqual([tob('data')], list(response))

    def test_failed_setup_keeps_old_plugin_set(self):
        class GoodPlugin(object):
            def apply(self, callback, route):
                return callback

        class BadSetupPlugin(object):
            def setup(self, app):
                raise RuntimeError('broken setup')

            def apply(self, callback, route):
                return callback

        @self.app.route('/download')
        def download():
            yield 'data'

        old_plugin = GoodPlugin()
        self.app.replace_plugins([old_plugin])
        route = self.app.router.match(self.environ('/download'))[0]
        old_generation = self.app._plugin_generation
        cached_callback = route.call

        with self.assertRaises(RuntimeError):
            self.app.replace_plugins([BadSetupPlugin()])

        self.assertEqual([old_plugin], self.app.plugins)
        self.assertIs(old_generation, self.app._plugin_generation)
        self.assertIs(cached_callback, route.call)
        response = self.app(self.environ('/download'), self.start_response)
        self.assertEqual([tob('data')], list(response))

    def test_error_during_iteration_retires_old_plugins(self):
        class VersionPlugin(object):
            def __init__(self, version):
                self.version = version
                self.closed = 0

            def apply(self, callback, route):
                def wrapper(*args, **kwargs):
                    return ('%s:%s' % (self.version, part) for part in callback())
                return wrapper

            def close(self):
                self.closed += 1

        @self.app.route('/download')
        def download():
            yield 'first'
            raise RuntimeError('download failed')

        old_plugin = VersionPlugin('old')
        self.app.replace_plugins([old_plugin])
        response = self.app(self.environ('/download'), self.start_response)
        iterator = iter(response)
        self.assertEqual(tob('old:first'), next(iterator))
        self.app.replace_plugins([VersionPlugin('new')])

        with self.assertRaises(RuntimeError):
            next(iterator)

        response.close()
        self.assertEqual(1, old_plugin.closed)

    def test_application_close_waits_for_streaming_response(self):
        class VersionPlugin(object):
            def __init__(self):
                self.closed = 0

            def apply(self, callback, route):
                def wrapper(*args, **kwargs):
                    return ('plugin:%s' % part for part in callback())
                return wrapper

            def close(self):
                self.closed += 1

        @self.app.route('/download')
        def download():
            yield 'first'
            yield 'second'

        plugin = VersionPlugin()
        self.app.replace_plugins([plugin])
        response = self.app(self.environ('/download'), self.start_response)
        self.assertEqual(tob('plugin:first'), next(iter(response)))

        self.app.close()
        self.assertFalse(plugin.closed)

        response.close()
        self.assertEqual(1, plugin.closed)

    def test_replacement_keeps_skip_and_duplicate_name_priority(self):
        class NamedPlugin(object):
            def __init__(self, name, marker):
                self.name = name
                self.marker = marker

            def apply(self, callback, route):
                def wrapper(*args, **kwargs):
                    return callback(*args, **kwargs) + self.marker
                return wrapper

        skipped = NamedPlugin('skip', ':skipped')
        first = NamedPlugin('dup', ':first')
        second = NamedPlugin('dup', ':second')
        other = NamedPlugin('other', ':other')

        @self.app.route('/skipped', skip=['skip'])
        @self.app.route('/priority')
        def route():
            return 'body'

        self.app.replace_plugins([skipped, first, second, other])

        skipped_response = self.app(self.environ('/skipped'), self.start_response)
        priority_response = self.app(self.environ('/priority'), self.start_response)
        self.assertEqual([tob('body:other:second')], list(skipped_response))
        self.assertEqual([tob('body:other:second:skipped')],
                         list(priority_response))
