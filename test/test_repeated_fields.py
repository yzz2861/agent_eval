# -*- coding: utf-8 -*-
"""Acceptance tests for the opt-in repeated-field item-by-item driving rule.

The scenario mirrors the observatory demo in the task description: the same
WSGI query payload band=IR&band=visible&band=default is dispatched to two
routes of one Bottle application. The new driving route keeps the raw values,
the failed second item (index 1, visible), the inherited route-binding default
and the ordinary FormsDict view in separate channels; the legacy route reads
the old-style first item through MultiDict getall/index access. A mounted child
application keeps its own consumption counters, and a retry with the same
payload accumulates the application-level counts.

This test module is an original contribution dedicated to the public domain
(CC0 1.0 Universal).
"""
from __future__ import print_function

import io
import json
import os
import sys
import unittest
import wsgiref.util

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import bottle


PAYLOAD = 'band=IR&band=visible&band=default'
BINDING_DEFAULT = 'IR'


def convert_band(raw):
    """Station instrument converter: only the long-wave IR code is known."""
    catalog = {'IR': 'infrared-longwave'}
    try:
        return catalog[raw]
    except KeyError:
        raise ValueError('instrument does not know band %r' % raw)


def build_band_rule():
    return bottle.FieldRule(
        'band',
        convert=convert_band,
        reset_values=('default',),
        accumulate='list',
    )


def forms_from_pairs(pairs):
    form = bottle.FormsDict()
    for key, value in pairs:
        form[key] = value
    return form


def build_environ(path, query_string=PAYLOAD, method='GET'):
    env = {}
    wsgiref.util.setup_testing_defaults(env)
    env['REQUEST_METHOD'] = method
    env['PATH_INFO'] = path
    env['QUERY_STRING'] = query_string
    env['wsgi.input'] = io.BytesIO(b'')
    return env


def invoke(app, path, query_string=PAYLOAD, method='GET', env=None):
    """Call a Bottle/WSGI app in-process and return (code, headers, body, env)."""
    env = env if env is not None else build_environ(path, query_string, method)
    captured = {}

    def start_response(status_line, headers, exc_info=None):
        captured['status'] = status_line
        captured['headers'] = headers

    iterator = app(env, start_response)
    body = b''
    try:
        for chunk in iterator:
            if isinstance(chunk, bytes):
                body += chunk
            else:
                body += bottle.tob(chunk)
    finally:
        bottle._try_close(iterator)
    code = int(captured['status'].split(' ', 1)[0])
    return code, captured['headers'], body, env


def build_station():
    """Build the root app with the two demo routes and a mounted child app."""
    root = bottle.Bottle()
    shared_rule = build_band_rule()

    audit_plugin = bottle.RepeatedFieldPlugin(
        'band', rule=shared_rule, default=BINDING_DEFAULT,
        consumer='audit-log', count=None)
    metrics_plugin = bottle.RepeatedFieldPlugin(
        'band', rule=build_band_rule(), default=BINDING_DEFAULT,
        consumer='metrics', count=1)

    @root.route('/v2/bands', apply=[audit_plugin, metrics_plugin])
    def drive_bands(field_drive=None):
        drive = field_drive or bottle.request.drive_field('band')
        return drive.to_dict()

    @root.route('/v1/bands')
    def legacy_bands():
        query = bottle.request.query
        return {
            'first': query.getall('band')[0],
            'first_indexed': query.get('band', index=0),
            'newest': query.get('band'),
            'all': query.getall('band'),
            'item_access': query['band'],
        }

    child = bottle.Bottle()
    child.install(bottle.RepeatedFieldPlugin(
        'band', rule=build_band_rule(), default=BINDING_DEFAULT,
        consumer='sub-audit-log', count=None))

    @child.route('/bands')
    def sub_bands():
        drive = bottle.request.drive_field('band')
        return {'app': 'child', 'report': drive.to_dict()}

    root.mount('/sub/', child)
    return {'root': root, 'child': child}


class TestFieldDriveUnits(unittest.TestCase):
    def test_four_channels_are_separated(self):
        form = forms_from_pairs([
            ('band', 'IR'), ('band', 'visible'), ('band', 'default')])
        drive = build_band_rule().drive(form, default=BINDING_DEFAULT)

        self.assertEqual(drive.name, 'band')
        self.assertIs(drive.form, form)
        self.assertEqual(drive.raw, ('IR', 'visible', 'default'))
        self.assertEqual(drive.values, ('infrared-longwave',))
        self.assertEqual(len(drive.failures), 1)
        failure = drive.failures[0]
        self.assertEqual((failure.name, failure.index, failure.raw),
                         ('band', 1, 'visible'))
        self.assertIsInstance(failure.error, ValueError)
        self.assertEqual(failure.to_dict()['error'], 'ValueError')
        self.assertEqual(drive.inherited, 'IR')
        self.assertEqual(drive.reset_count, 1)
        self.assertEqual(drive.value, 'IR')
        self.assertTrue(drive.present)
        self.assertTrue(drive.has_failures)

        item_two = drive.items[1]
        self.assertFalse(item_two.ok)
        self.assertIs(item_two.failure, failure)
        self.assertTrue(drive.items[2].reset)

    def test_multi_dict_get_getall_keep_working(self):
        form = forms_from_pairs([
            ('band', 'IR'), ('band', 'visible'), ('band', 'default')])

        self.assertEqual(form.getall('band'),
                         ['IR', 'visible', 'default'])
        self.assertEqual(form.get('band'), 'default')
        self.assertEqual(form['band'], 'default')
        self.assertEqual(form.get('band', index=0), 'IR')
        self.assertEqual(form.get('band', index=1), 'visible')
        self.assertEqual(form.get('missing', 'fallback'), 'fallback')
        self.assertEqual(form.get('band', default='x', type=int), 'x')

        snapshot = list(form.allitems())
        drive = form.field_drive('band', build_band_rule(),
                                 default=BINDING_DEFAULT)
        self.assertEqual(list(form.allitems()), snapshot)
        self.assertEqual(drive.raw, ('IR', 'visible', 'default'))

    def test_ledger_gives_each_consumer_independent_cursor(self):
        form = forms_from_pairs([('band', 'a'), ('band', 'b'), ('band', 'c')])
        drive = bottle.FieldRule('band').drive(form)

        first_batch = drive.consume('audit', 2)
        self.assertEqual([item.raw for item in first_batch], ['a', 'b'])
        self.assertEqual(drive.ledger.position('audit'), 2)

        all_for_metrics = drive.consume('metrics')
        self.assertEqual([item.raw for item in all_for_metrics],
                         ['a', 'b', 'c'])
        self.assertEqual(drive.ledger.position('metrics'), 3)

        rest_for_audit = drive.consume('audit')
        self.assertEqual([item.raw for item in rest_for_audit], ['c'])

        snapshot = drive.consumer_snapshot()
        self.assertEqual(snapshot['audit'],
                         {'position': 3, 'consumed': 3, 'calls': 2})
        self.assertEqual(snapshot['metrics'],
                         {'position': 3, 'consumed': 3, 'calls': 1})

        drive.ledger.rewind('audit')
        self.assertNotIn('audit', drive.consumer_snapshot())
        self.assertEqual(drive.ledger.position('audit'), 0)

    def test_registry_accumulates_and_snapshots(self):
        registry = bottle.FieldRegistry()
        form = forms_from_pairs([('band', 'IR'), ('band', 'visible')])
        drive = bottle.FieldRule(
            'band', convert=convert_band).drive(form, default='IR')
        drive.registry = registry
        registry.record_drive(drive)
        drive.consume('audit-log')

        snapshot = registry.snapshot()
        self.assertEqual(snapshot['drives'], {'band': 1})
        self.assertEqual(snapshot['failures'], {'band': 1})
        self.assertEqual(snapshot['resets'], {'band': 0})
        self.assertEqual(snapshot['consumptions'],
                         {('band', 'audit-log'): 2})
        self.assertEqual(snapshot['calls'], {('band', 'audit-log'): 1})

        registry.reset()
        self.assertEqual(registry.snapshot()['drives'], {})

    def test_strict_rule_raises_and_keeps_failure_records(self):
        form = forms_from_pairs([('n', '1'), ('n', 'bad'), ('n', '3')])
        rule = bottle.FieldRule('n', convert=int, strict=True)
        with self.assertRaises(bottle.FieldDriveError) as context:
            rule.drive(form)
        drive = context.exception.drive
        self.assertEqual(len(drive.failures), 1)
        self.assertEqual((drive.failures[0].index, drive.failures[0].raw),
                         (1, 'bad'))
        self.assertEqual(drive.values, (1, 3))

    def test_absent_field_inherits_binding_default(self):
        drive = bottle.FieldRule('band').drive(bottle.FormsDict(),
                                               default='all-bands')
        self.assertFalse(drive.present)
        self.assertEqual(drive.raw, ())
        self.assertEqual(drive.failures, ())
        self.assertEqual(drive.inherited, 'all-bands')
        self.assertEqual(drive.value, 'all-bands')

    def test_last_strategy_and_reducer(self):
        form = forms_from_pairs([('x', '1'), ('x', '2'), ('x', '3')])
        last = bottle.FieldRule('x', convert=int, accumulate='last',
                                default=0).drive(form)
        self.assertEqual(last.value, 3)
        self.assertEqual(last.accumulated, 3)

        def join(state, item):
            return (state or '') + item.raw
        reduced = bottle.FieldRule('x', accumulate=join,
                                   initial='').drive(form)
        self.assertEqual(reduced.value, '123')

    def test_drive_repeated_field_accepts_raw_environ(self):
        env = build_environ('/any', PAYLOAD)
        drive = bottle.drive_repeated_field(
            env, 'band', rule=build_band_rule(), default=BINDING_DEFAULT)
        self.assertEqual(drive.raw, ('IR', 'visible', 'default'))
        self.assertEqual(drive.failures[0].index, 1)
        cached = bottle.drive_repeated_field(env, 'band')
        self.assertIs(cached, drive)


class TestStationDemo(unittest.TestCase):
    def setUp(self):
        self.station = build_station()
        self.root = self.station['root']
        self.child = self.station['child']

    def test_same_payload_two_routes_subapp_and_retry_counts(self):
        # Stage 1: the new item-by-item route reports the second item failure.
        code, _, body, _ = invoke(self.root, '/v2/bands')
        self.assertEqual(code, 200, body.decode('utf-8', 'replace'))
        report = json.loads(body.decode('utf-8'))

        self.assertEqual(report['raw'], ['IR', 'visible', 'default'])
        self.assertEqual(report['values'], ['infrared-longwave'])
        self.assertEqual(len(report['failures']), 1)
        failure = report['failures'][0]
        self.assertEqual(failure['index'], 1)
        self.assertEqual(failure['raw'], 'visible')
        self.assertEqual(failure['error'], 'ValueError')
        self.assertIn('visible', failure['message'])
        self.assertEqual(report['inherited'], 'IR')
        self.assertEqual(report['value'], 'IR')
        self.assertEqual(report['reset_count'], 1)

        consumers = report['consumers']
        self.assertEqual(consumers['audit-log'],
                         {'position': 3, 'consumed': 3, 'calls': 1})
        self.assertEqual(consumers['metrics'],
                         {'position': 1, 'consumed': 1, 'calls': 1})

        root_counts = self.root.field_registry.snapshot()
        self.assertEqual(root_counts['drives'], {'band': 1})
        self.assertEqual(root_counts['failures'], {'band': 1})
        self.assertEqual(root_counts['resets'], {'band': 1})
        self.assertEqual(root_counts['consumptions'],
                         {('band', 'audit-log'): 3,
                          ('band', 'metrics'): 1})
        self.assertEqual(root_counts['calls'],
                         {('band', 'audit-log'): 1,
                          ('band', 'metrics'): 1})

        # Stage 2: the identical WSGI payload hits the legacy first-item route.
        code, _, body, _ = invoke(self.root, '/v1/bands')
        self.assertEqual(code, 200, body.decode('utf-8', 'replace'))
        legacy = json.loads(body.decode('utf-8'))
        self.assertEqual(legacy['first'], 'IR')
        self.assertEqual(legacy['first_indexed'], 'IR')
        self.assertEqual(legacy['item_access'], 'default')
        self.assertEqual(legacy['newest'], 'default')
        self.assertEqual(legacy['all'], ['IR', 'visible', 'default'])

        # The legacy route only uses get/getall and adds no drive counters.
        self.assertEqual(self.root.field_registry.snapshot()['drives'],
                         {'band': 1})

        # Stage 3: the mounted child application counts its own consumption.
        code, _, body, _ = invoke(self.root, '/sub/bands')
        self.assertEqual(code, 200, body.decode('utf-8', 'replace'))
        sub_response = json.loads(body.decode('utf-8'))
        self.assertEqual(sub_response['app'], 'child')
        sub_report = sub_response['report']
        self.assertEqual(sub_report['raw'], ['IR', 'visible', 'default'])
        self.assertEqual(sub_report['failures'][0]['index'], 1)
        self.assertEqual(sub_report['failures'][0]['raw'], 'visible')
        self.assertEqual(sub_report['value'], 'IR')
        self.assertEqual(sub_report['consumers']['sub-audit-log'],
                         {'position': 3, 'consumed': 3, 'calls': 1})

        child_counts = self.child.field_registry.snapshot()
        self.assertEqual(child_counts['drives'], {'band': 1})
        self.assertEqual(child_counts['failures'], {'band': 1})
        self.assertEqual(child_counts['resets'], {'band': 1})
        self.assertEqual(child_counts['consumptions'],
                         {('band', 'sub-audit-log'): 3})
        self.assertEqual(child_counts['calls'],
                         {('band', 'sub-audit-log'): 1})

        root_counts = self.root.field_registry.snapshot()
        self.assertEqual(root_counts['drives'], {'band': 1})
        self.assertNotIn(('band', 'sub-audit-log'),
                         root_counts['consumptions'])

        # Stage 4: retry the same payload (fresh WSGI environ) and check counts.
        code, _, body, _ = invoke(self.root, '/v2/bands')
        self.assertEqual(code, 200, body.decode('utf-8', 'replace'))
        retry_report = json.loads(body.decode('utf-8'))
        self.assertEqual(retry_report['failures'][0]['index'], 1)
        self.assertEqual(retry_report['value'], 'IR')
        self.assertEqual(retry_report['consumers']['audit-log']['calls'], 1)

        root_counts = self.root.field_registry.snapshot()
        self.assertEqual(root_counts['drives'], {'band': 2})
        self.assertEqual(root_counts['failures'], {'band': 2})
        self.assertEqual(root_counts['resets'], {'band': 2})
        self.assertEqual(root_counts['consumptions'],
                         {('band', 'audit-log'): 6,
                          ('band', 'metrics'): 2})
        self.assertEqual(root_counts['calls'],
                         {('band', 'audit-log'): 2,
                          ('band', 'metrics'): 2})
        self.assertEqual(self.child.field_registry.snapshot()['drives'],
                         {'band': 1})

    def test_same_environ_retry_keeps_cached_observation(self):
        # A WSGI retry that reuses the exact environ shares the request cache;
        # the observation stays deterministic and the drive is counted once.
        env = build_environ('/v2/bands')
        code1, _, body1, _ = invoke(self.root, '/v2/bands', env=env)
        code2, _, body2, _ = invoke(self.root, '/v2/bands', env=env)
        self.assertEqual((code1, code2), (200, 200))
        self.assertEqual(json.loads(body1)['raw'],
                         json.loads(body2)['raw'])
        self.assertEqual(self.root.field_registry.snapshot()['drives'],
                         {'band': 1})


def demo():
    """Print a short transcript of the acceptance scenario."""
    station = build_station()
    root, child = station['root'], station['child']
    print('WSGI payload:', PAYLOAD)

    code, _, body, _ = invoke(root, '/v2/bands')
    report = json.loads(body.decode('utf-8'))
    print('GET /v2/bands ->', code)
    print('  raw      :', report['raw'])
    print('  values   :', report['values'])
    print('  failures :', report['failures'])
    print('  inherited:', report['inherited'], '-> value:', report['value'],
          'resets:', report['reset_count'])
    print('  consumers:', report['consumers'])

    code, _, body, _ = invoke(root, '/v1/bands')
    legacy = json.loads(body.decode('utf-8'))
    print('GET /v1/bands ->', code, 'legacy first item:', legacy['first'],
          '| getall:', legacy['all'])

    code, _, body, _ = invoke(root, '/sub/bands')
    sub = json.loads(body.decode('utf-8'))
    print('GET /sub/bands ->', code, 'child failure index:',
          sub['report']['failures'][0]['index'],
          '| child counts:', child.field_registry.snapshot())

    invoke(root, '/v2/bands')
    print('retry /v2/bands -> root counts:', root.field_registry.snapshot())


if __name__ == '__main__':
    if '--demo' in sys.argv:
        demo()
    else:
        unittest.main(verbosity=2)
