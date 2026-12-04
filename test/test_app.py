# -*- coding: utf-8 -*-
""" Tests for the functionality of the application object.

    TODO: Move other tests here.
""" 

import unittest
from bottle import Bottle
from bottle import request
from .tools import ServerTestBase

class TestApplicationObject(unittest.TestCase):
    
    def test_setattr(self):
        """ Attributed can be assigned, but only once. """
        app = Bottle()
        app.test = 5
        self.assertEqual(5, app.test)
        self.assertRaises(AttributeError, setattr, app, 'test', 6) 
        del app.test
        app.test = 6
        self.assertEqual(6, app.test)


class TestAutoOptions(ServerTestBase):
    """ Tests for the opt-in automatic OPTIONS handling (auto_options). """

    def setUp(self):
        ServerTestBase.setUp(self)
        self.app.config['auto_options'] = True

    def test_disabled_by_default(self):
        # The feature is opt-in and disabled by default.
        self.assertEqual(Bottle().config['auto_options'], False)
        # With the feature disabled, behavior is unchanged: 405 and an
        # Allow header that only lists explicitly routed methods.
        self.app.config['auto_options'] = False
        self.app.route('/x', method='GET', callback=lambda: 'get')
        self.assertStatus(405, '/x', method='OPTIONS')
        self.assertHeader('Allow', 'GET', '/x', method='OPTIONS')
        self.assertStatus(405, '/x', method='PUT')
        self.assertHeader('Allow', 'GET', '/x', method='PUT')

    def test_options_answers_with_allow(self):
        self.app.route('/x', method='GET', callback=lambda: 'get')
        self.app.route('/x', method='DELETE', callback=lambda: 'del')
        self.assertStatus(200, '/x', method='OPTIONS')
        self.assertHeader('Allow', 'DELETE,GET,HEAD,OPTIONS', '/x', method='OPTIONS')
        self.assertBody('', '/x', method='OPTIONS')

    def test_explicit_options_route_wins(self):
        self.app.route('/x', method='GET', callback=lambda: 'get')
        self.app.route('/x', method='OPTIONS', callback=lambda: 'custom')
        self.assertStatus(200, '/x', method='OPTIONS')
        self.assertBody('custom', '/x', method='OPTIONS')

    def test_any_route_handles_options(self):
        self.app.route('/x', method='ANY',
                       callback=lambda: 'any-' + request.method)
        self.assertStatus(200, '/x', method='OPTIONS')
        self.assertBody('any-OPTIONS', '/x', method='OPTIONS')

    def test_405_allow_includes_derivable_methods(self):
        self.app.route('/x', method='GET', callback=lambda: 'get')
        self.assertStatus(405, '/x', method='PUT')
        self.assertHeader('Allow', 'GET,HEAD,OPTIONS', '/x', method='PUT')

    def test_failing_converter_yields_404(self):
        self.app.route('/obj/<i:int>', method='GET', callback=lambda i: 'obj')
        self.assertStatus(404, '/obj/noint', method='OPTIONS')
        self.assertStatus(200, '/obj/5', method='OPTIONS')
        self.assertHeader('Allow', 'GET,HEAD,OPTIONS', '/obj/5', method='OPTIONS')

    def test_unknown_path_yields_404(self):
        self.app.route('/x', method='GET', callback=lambda: 'get')
        self.assertStatus(404, '/missing', method='OPTIONS')

    def test_head_still_served_by_get_route(self):
        self.app.route('/x', method='GET', callback=lambda: 'get')
        self.assertStatus(200, '/x', method='HEAD')

    def test_mounted_app_merged_routes(self):
        # Bottle child applications merge their routes into the parent
        # router, so both layers handle the URL (for different methods)
        # and both contribute to the Allow header.
        self.app.route('/api/device', method='GET', callback=lambda: 'parent')
        child = Bottle()

        @child.route('/device', method='DELETE')
        def delete_device():
            return 'child'

        self.app.mount('/api/', child)
        self.assertStatus(200, '/api/device', method='OPTIONS')
        self.assertHeader('Allow', 'DELETE,GET,HEAD,OPTIONS',
                          '/api/device', method='OPTIONS')

    def test_mounted_wsgi_app_allow_from_child_layer(self):
        # Same path declared in parent and child with different methods.
        # The child layer actually handles URLs below the mount point, so
        # the Allow header must only list methods of the child layer.
        self.app.route('/api/device', method='GET', callback=lambda: 'parent')
        child = Bottle()
        child.config['auto_options'] = True

        @child.route('/device', method='DELETE')
        def delete_device():
            return 'child'

        self.app.mount('/api/', child.wsgi)
        self.assertStatus(200, '/api/device', method='OPTIONS')
        self.assertHeader('Allow', 'DELETE,OPTIONS',
                          '/api/device', method='OPTIONS')

    def test_mounted_wsgi_app_child_not_enabled(self):
        # The child application did not opt in: Its behavior is unchanged,
        # even if the parent application enabled auto_options.
        self.app.route('/api/device', method='GET', callback=lambda: 'parent')
        child = Bottle()

        @child.route('/device', method='DELETE')
        def delete_device():
            return 'child'

        self.app.mount('/api/', child.wsgi)
        self.assertStatus(405, '/api/device', method='OPTIONS')
        self.assertHeader('Allow', 'DELETE', '/api/device', method='OPTIONS')
