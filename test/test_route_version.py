import unittest

import wsgiref.util

import bottle


def make_environ(path, method='GET'):
    environ = {}
    wsgiref.util.setup_testing_defaults(environ)
    environ['REQUEST_METHOD'] = method
    environ['PATH_INFO'] = path
    environ['QUERY_STRING'] = ''
    return environ


def call_app(app, path, method='GET'):
    environ = make_environ(path, method)
    captured = {}

    def start_response(status, headers, exc_info=None):
        captured['status'] = status
        captured['headers'] = list(headers)

    result = app(environ, start_response)
    chunks = []
    try:
        for chunk in result:
            chunks.append(chunk)
    finally:
        close = getattr(result, 'close', None)
        if callable(close):
            close()
    captured['body'] = b''.join(chunks)
    captured['environ'] = environ
    return captured


def header_values(response, name):
    wanted = name.lower()
    return [value for key, value in response['headers'] if key.lower() == wanted]


class RouteVersionSwitchTest(unittest.TestCase):

    def test_one_changeset_adds_replaces_and_removes_same_version(self):
        app = bottle.Bottle()

        @app.route('/resources/<resource_id>', name='resource')
        def resource(resource_id):
            return 'old resource %s' % resource_id

        @app.route('/keep', name='keep')
        def keep():
            return 'keep'

        @app.route('/retire', name='retire')
        def retire():
            return 'retire'

        manager = bottle.RouteTableManager(app)
        old_router = manager.router

        def new_resource(resource_id):
            return 'new resource %s' % resource_id

        def added_route():
            return 'added'

        result = manager.apply([
            {'op': 'add', 'rule': '/added', 'callback': added_route, 'name': 'added'},
            {'op': 'replace', 'name': 'resource',
             'rule': '/v2/resources/<resource_id>', 'callback': new_resource},
            {'op': 'remove', 'name': 'retire'},
        ], version='v2')
        new_router = result.new_router

        self.assertIsNot(old_router, new_router)
        self.assertEqual(old_router.build('resource', resource_id=42), '/resources/42')
        self.assertEqual(new_router.build('resource', resource_id=42), '/v2/resources/42')
        self.assertEqual(app.get_url('resource', resource_id=42), '/v2/resources/42')
        self.assertEqual(manager.router.build('added'), '/added')

        current = call_app(app, '/v2/resources/42')
        self.assertEqual(current['status'], '200 OK')
        self.assertEqual(current['body'], b'new resource 42')
        self.assertEqual(header_values(current, 'X-Route-Version'), ['v2'])

        self.assertEqual(call_app(app, '/added')['body'], b'added')
        self.assertEqual(call_app(app, '/keep')['body'], b'keep')
        self.assertEqual(call_app(app, '/retire')['status'], '404 Not Found')
        self.assertEqual(call_app(app, '/resources/42')['status'], '404 Not Found')

    def test_failed_changeset_keeps_last_complete_router(self):
        app = bottle.Bottle()

        @app.route('/stable/<item_id>', name='stable')
        def stable(item_id):
            return 'stable %s' % item_id

        manager = bottle.RouteTableManager(app)
        old_router = manager.router

        def temporary():
            return 'temporary'

        with self.assertRaises(bottle.RouteChangeError):
            manager.apply([
                {'op': 'add', 'rule': '/temporary', 'callback': temporary},
                {'op': 'replace', 'name': 'missing', 'callback': temporary},
            ])

        self.assertIs(manager.router, old_router)
        self.assertEqual(manager.version, 0)
        response = call_app(app, '/stable/3')
        self.assertEqual(response['status'], '200 OK')
        self.assertEqual(response['body'], b'stable 3')
        self.assertEqual(header_values(response, 'X-Route-Version'), ['0'])
        self.assertEqual(call_app(app, '/temporary')['status'], '404 Not Found')

    def test_old_stream_pins_authorized_urls_and_old_router(self):
        app = bottle.Bottle()

        def old_stream(resource_id, url_for=None, authorized_url=None):
            yield 'start:%s' % resource_id
            pinned_url = url_for('resource', resource_id=resource_id)
            granted_url = authorized_url('resource', resource_id=resource_id)
            yield 'urls:%s|%s' % (pinned_url, granted_url)

        app.route('/resources/<resource_id>', name='resource', callback=old_stream)
        manager = bottle.RouteTableManager(app)
        manager.baseline.policy.allowed_names.add('resource')
        old_router = manager.router

        environ = make_environ('/resources/7')
        captured = {}

        def start_response(status, headers, exc_info=None):
            captured['status'] = status
            captured['headers'] = list(headers)

        stream = app(environ, start_response)
        stream_iterator = iter(stream)
        self.assertEqual(next(stream_iterator), b'start:7')

        context = environ['bottle.route_context']
        self.assertEqual(context.version, 0)
        self.assertEqual(context.authorized_url('resource', resource_id=7), '/resources/7')
        with self.assertRaises(bottle.RouteAuthorizationError):
            context.authorized_url('secret', resource_id=1)

        def new_stream(resource_id):
            return 'new:%s' % resource_id

        result = manager.apply([
            {'op': 'replace', 'name': 'resource',
             'rule': '/v2/resources/<resource_id>', 'callback': new_stream},
        ], version='v2')
        new_router = result.new_router

        self.assertEqual(old_router.build('resource', resource_id=7), '/resources/7')
        self.assertEqual(new_router.build('resource', resource_id=7), '/v2/resources/7')

        middle = next(stream_iterator)
        self.assertIn(b'urls:/resources/7|/resources/7', middle)
        self.assertNotIn(b'/v2/resources', middle)
        self.assertEqual(list(stream_iterator), [])
        bottle._try_close(stream)

        self.assertEqual(captured['status'], '200 OK')
        self.assertEqual(header_values(captured, 'X-Route-Version'), ['0'])

        new_response = call_app(app, '/v2/resources/7')
        self.assertEqual(new_response['body'], b'new:7')
        self.assertEqual(header_values(new_response, 'X-Route-Version'), ['v2'])

    def test_successful_legacy_uninstall_restores_baseline_and_closes_once(self):
        app = bottle.Bottle()

        def production_report(report_id):
            return 'production:%s' % report_id

        def home():
            return 'home'

        def old_panel():
            return 'old-panel'

        app.route('/reports/<report_id>', name='report', callback=production_report)
        app.route('/home', name='home', callback=home)
        app.route('/old-panel', name='old_panel', callback=old_panel)

        manager = bottle.RouteTableManager(app)
        baseline = manager.baseline
        converter = bottle.LegacyRouteConverter()

        def legacy_report(report_id):
            return 'legacy:%s' % report_id

        def legacy_panel():
            return 'legacy-panel'

        changes = [
            {'op': 'add', 'rule': '/legacy/panel', 'callback': legacy_panel,
             'name': 'legacy_panel'},
            {'op': 'replace', 'name': 'report',
             'rule': '/legacy/reports/<report_id:legacy>', 'callback': legacy_report},
            {'op': 'remove', 'name': 'old_panel'},
        ]
        handle = manager.attach_temporary(
            changes, converter=converter, ttl=1200, version='legacy')

        self.assertEqual(handle.ttl, 1200)
        self.assertFalse(handle.expired)
        self.assertEqual(baseline.router.build('report', report_id=9), '/reports/9')
        self.assertEqual(
            handle.router.build('report', report_id=9), '/legacy/reports/L-9')

        legacy_response = call_app(app, '/legacy/reports/L-9')
        self.assertEqual(legacy_response['status'], '200 OK')
        self.assertEqual(legacy_response['body'], b'legacy:9')
        self.assertEqual(header_values(legacy_response, 'X-Route-Version'), ['legacy'])
        self.assertEqual(call_app(app, '/legacy/panel')['body'], b'legacy-panel')
        self.assertEqual(call_app(app, '/old-panel')['status'], '404 Not Found')
        self.assertEqual(call_app(app, '/reports/9')['status'], '404 Not Found')

        manager.uninstall_temporary(handle)

        self.assertTrue(converter.closed)
        self.assertEqual(converter.close_count, 1)
        self.assertIs(manager.current, baseline)
        self.assertIs(app.router, baseline.router)
        self.assertEqual(call_app(app, '/reports/9')['body'], b'production:9')
        self.assertEqual(call_app(app, '/old-panel')['body'], b'old-panel')
        self.assertEqual(call_app(app, '/home')['body'], b'home')
        self.assertEqual(call_app(app, '/legacy/reports/L-9')['status'], '404 Not Found')
        self.assertEqual(call_app(app, '/legacy/panel')['status'], '404 Not Found')

    def test_failing_legacy_uninstall_rolls_back_to_fallback_paths(self):
        app = bottle.Bottle()

        def production_report(report_id):
            return 'production:%s' % report_id

        def old_panel():
            return 'old-panel'

        app.route('/reports/<report_id>', name='report', callback=production_report)
        app.route('/old-panel', name='old_panel', callback=old_panel)

        manager = bottle.RouteTableManager(app)
        baseline = manager.baseline
        converter = bottle.LegacyRouteConverter(fail_on_close=True)

        def legacy_report(report_id):
            return 'legacy:%s' % report_id

        changes = [
            {'op': 'replace', 'name': 'report',
             'rule': '/legacy/reports/<report_id:legacy>', 'callback': legacy_report},
            {'op': 'remove', 'name': 'old_panel'},
        ]
        handle = manager.attach_temporary(
            changes, converter=converter, version='legacy')

        self.assertEqual(call_app(app, '/legacy/reports/L-9')['body'], b'legacy:9')
        self.assertEqual(call_app(app, '/old-panel')['status'], '404 Not Found')

        with self.assertRaises(RuntimeError):
            manager.uninstall_temporary(handle)

        self.assertEqual(converter.close_count, 1)
        self.assertTrue(handle.failed)
        self.assertIs(manager.current, baseline)
        self.assertIs(app.router, baseline.router)
        self.assertEqual(baseline.router.build('report', report_id=9), '/reports/9')

        restored = call_app(app, '/reports/9')
        self.assertEqual(restored['status'], '200 OK')
        self.assertEqual(restored['body'], b'production:9')
        self.assertEqual(header_values(restored, 'X-Route-Version'), ['0'])
        self.assertEqual(call_app(app, '/old-panel')['body'], b'old-panel')
        self.assertEqual(call_app(app, '/legacy/reports/L-9')['status'], '404 Not Found')

    def test_direct_failing_app_uninstall_also_rolls_back(self):
        app = bottle.Bottle()

        def production_report(report_id):
            return 'production:%s' % report_id

        app.route('/reports/<report_id>', name='report', callback=production_report)
        manager = bottle.RouteTableManager(app)
        baseline = manager.baseline
        converter = bottle.LegacyRouteConverter(fail_on_close=True)

        def legacy_report(report_id):
            return 'legacy:%s' % report_id

        manager.attach_temporary([
            {'op': 'replace', 'name': 'report',
             'rule': '/legacy/reports/<report_id:legacy>', 'callback': legacy_report},
        ], converter=converter, version='legacy')
        self.assertEqual(call_app(app, '/legacy/reports/L-9')['body'], b'legacy:9')

        with self.assertRaises(RuntimeError):
            app.uninstall(converter)

        self.assertEqual(converter.close_count, 1)
        self.assertIs(manager.current, baseline)
        self.assertIs(app.router, baseline.router)
        response = call_app(app, '/reports/9')
        self.assertEqual(response['status'], '200 OK')
        self.assertEqual(response['body'], b'production:9')
        self.assertEqual(call_app(app, '/legacy/reports/L-9')['status'], '404 Not Found')


if __name__ == '__main__':
    unittest.main()
