# -*- coding: utf-8 -*-
import unittest
import wsgiref.util

import bottle


class RecordingMeter(bottle.Meter):
    def __init__(self, estimate=1, complete=100):
        self.estimate_value = estimate
        self.complete_value = complete
        self.events = []

    def estimate(self, environ):
        self.events.append(('estimate', environ['PATH_INFO']))
        return self.estimate_value

    def complete(self, route, out):
        self.events.append(('complete', route.rule))
        return self.complete_value

    def consume(self, amount, chunk=None):
        self.events.append(('consume', amount))


def request(app, path, read_all=True, read_at_most=None):
    environ = {}
    wsgiref.util.setup_testing_defaults(environ)
    environ['PATH_INFO'] = path
    environ['REQUEST_METHOD'] = 'GET'
    status = {}

    def start_response(line, headers, exc_info=None):
        status['line'] = line
        status['headers'] = headers

    out = app(environ, start_response)
    body = b''
    try:
        if read_at_most is not None:
            for _ in range(read_at_most):
                try:
                    body += next(out)
                except StopIteration:
                    break
        elif read_all:
            body += b''.join(out)
    finally:
        bottle._try_close(out)
    return body, environ, status


class TestRouteQuota(unittest.TestCase):
    def test_estimate_complete_and_partial_delivery(self):
        meter = RecordingMeter()
        quota = bottle.RouteQuota(meter)
        app = bottle.Bottle(quota=quota)

        @app.get('/devices/validate/<device>')
        def validate(device):
            yield b'left-'
            yield b'right'

        body, environ, _ = request(app, '/devices/validate/a1', read_at_most=1)
        record = environ['bottle.quota.record']

        self.assertEqual(b'left-', body)
        self.assertEqual(5, record['delivered'])
        self.assertEqual(5, record['bill'])
        self.assertEqual(1, record['estimated'])
        self.assertEqual(100, record['completed'])
        self.assertTrue(record['closed'])
        self.assertTrue(record['partial'])
        self.assertEqual(95, record['unconsumed'])
        self.assertEqual(['estimate', 'complete', 'consume'],
                         [event[0] for event in meter.events])
        self.assertEqual([5], [event[1] for event in meter.events
                               if event[0] == 'consume'])

    def test_two_level_mount_inherits_shared_quota(self):
        meter = RecordingMeter()
        quota = bottle.RouteQuota(meter)
        root = bottle.Bottle(quota=quota)
        middle = bottle.Bottle()
        leaf = bottle.Bottle()

        @leaf.get('/devices/check/<device>')
        def check(device):
            return 'passed:' + device

        middle.mount('/v2/', leaf)
        root.mount('/api/', middle)

        body, environ, _ = request(root, '/api/v2/devices/check/d7')
        record = environ['bottle.quota.record']
        self.assertEqual(b'passed:d7', body)
        self.assertEqual(1, len(quota.records))
        self.assertIs(leaf, record['route'].app)
        self.assertEqual(len(body), record['bill'])
        self.assertEqual(len(body), record['delivered'])

    def test_mount_can_explicitly_use_another_quota(self):
        root_meter = RecordingMeter()
        alt_meter = RecordingMeter()
        root_quota = bottle.RouteQuota(root_meter)
        alt_quota = bottle.RouteQuota(alt_meter)
        root = bottle.Bottle(quota=root_quota)
        middle = bottle.Bottle()
        leaf = bottle.Bottle()

        @leaf.get('/devices/check/<device>')
        def check(device):
            return 'alt:' + device

        middle.mount('/leaf/', leaf, quota=alt_quota)
        root.mount('/api/', middle)

        body, environ, _ = request(root, '/api/leaf/devices/check/z3')
        record = environ['bottle.quota.record']
        self.assertEqual(b'alt:z3', body)
        self.assertEqual([], root_quota.records)
        self.assertEqual([], root_meter.events)
        self.assertEqual(1, len(alt_quota.records))
        self.assertIs(alt_quota, record['quota'])
        self.assertEqual(len(body), record['bill'])

    def test_reentrant_request_gets_independent_record(self):
        meter = RecordingMeter()
        quota = bottle.RouteQuota(meter)
        app = bottle.Bottle(quota=quota)

        @app.get('/outer')
        def outer():
            body, _, _ = request(app, '/inner')
            self.assertEqual(b'inner', body)
            return 'outer'

        @app.get('/inner')
        def inner():
            return 'inner'

        body, environ, _ = request(app, '/outer')
        self.assertEqual(b'outer', body)
        self.assertEqual(2, len(quota.records))
        records = quota.records
        self.assertNotEqual(records[0]['id'], records[1]['id'])
        self.assertEqual(['/outer', '/inner'],
                         [record['path'] for record in records])
        self.assertEqual(5, records[0]['bill'])
        self.assertEqual(5, records[1]['bill'])

    def test_route_specific_quota(self):
        meter = RecordingMeter()
        quota = bottle.RouteQuota(meter)
        app = bottle.Bottle()

        @app.get('/specific', quota=quota)
        def specific():
            return 'specific'

        body, environ, _ = request(app, '/specific')
        record = environ['bottle.quota.record']
        self.assertEqual(b'specific', body)
        self.assertEqual(1, len(quota.records))
        self.assertIs(quota, record['quota'])
        self.assertEqual(8, record['bill'])


if __name__ == '__main__':
    unittest.main()
