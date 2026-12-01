# -*- coding: utf-8 -*-

import unittest
import warnings
from unittest import mock

import bottle


class TestRouterComparison(unittest.TestCase):
    def add(self, router, rule, method, target):
        router.add(rule, method, target)

    def test_static_route_preempts_apparently_overlapping_regex(self):
        old = bottle.Router()
        new = bottle.Router()
        self.add(old, '/parts/<code:re:[a-z]{2}[0-9]{1,2}>', 'GET', 'old-regex')
        self.add(new, '/parts/<code:re:[a-z]{2}[0-9]{1,2}>', 'GET', 'new-regex')
        self.add(new, '/parts/ab1', 'GET', 'new-static')

        report = bottle.compare_routers(old, new)

        evidence = {(item.method, item.path): item for item in report.changes}
        change = evidence[('GET', '/parts/ab1')]
        self.assertEqual(change.old_route, '/parts/<code:re:[a-z]{2}[0-9]{1,2}>')
        self.assertEqual(change.new_route, '/parts/ab1')
        self.assertEqual(change.reason,
                         'static route checked before dynamic route')
        self.assertEqual(report.undetermined, ())

    def test_explicit_head_replaces_get_fallback_handler(self):
        old = bottle.Router()
        new = bottle.Router()
        self.add(old, '/reports/<id:int>', 'GET', 'get-handler')
        self.add(new, '/reports/<id:int>', 'GET', 'get-handler')
        self.add(new, '/reports/<id:int>', 'HEAD', 'head-handler')

        report = bottle.compare_routers(old, new)

        self.assertEqual(len(report.changes), 1)
        change = report.changes[0]
        self.assertEqual((change.method, change.path), ('HEAD', '/reports/0'))
        self.assertEqual(change.old_target, 'get-handler')
        self.assertEqual(change.new_target, 'head-handler')
        self.assertEqual(change.reason,
                         'explicit HEAD route preempts GET fallback')

    def test_supported_filters_and_quantifiers_generate_verified_samples(self):
        old = bottle.Router()
        new = bottle.Router()
        self.add(old, '/metrics/<name:re:alpha(-beta)*>/<value:float>',
                 'POST', 'old-float')
        self.add(old, '/files/<rest:path>', 'PUT', 'old-path')
        self.add(new, '/metrics/alpha/1.5', 'POST', 'new-float')
        self.add(new, '/files/a/b', 'PUT', 'new-path')

        report = bottle.compare_routers(old, new)

        evidence = {(item.method, item.path): item for item in report.changes}
        self.assertEqual(evidence[('POST', '/metrics/alpha/1.5')].new_target,
                         'new-float')
        self.assertEqual(evidence[('PUT', '/files/a/b')].new_target,
                         'new-path')

    def test_any_and_registration_order_are_observed(self):
        old = bottle.Router()
        new = bottle.Router()
        self.add(old, '/orders/<id:int>', 'ANY', 'old-any')
        self.add(new, '/orders/<id:int>', 'GET', 'new-get')
        self.add(new, '/orders/<id:int>', 'ANY', 'new-any')

        report = bottle.compare_routers(old, new)
        evidence = {(item.method, item.path): item for item in report.changes}

        self.assertEqual(evidence[('GET', '/orders/0')].new_target, 'new-get')
        self.assertEqual(evidence[('POST', '/orders/0')].new_target,
                         'new-any')

    def test_dynamic_registration_order_can_preempt(self):
        old = bottle.Router()
        new = bottle.Router()
        self.add(old, '/queue/<name:re:[a-z]+>', 'GET', 'old-later')
        self.add(new, '/warmup', 'GET', 'warmup')
        self.add(new, '/queue/<name:re:[a-z]{1,8}>', 'GET', 'new-earlier')
        self.add(new, '/queue/<name:re:[a-z]+>', 'GET', 'new-later')

        report = bottle.compare_routers(old, new)
        evidence = {(item.method, item.path): item for item in report.changes}

        self.assertEqual(evidence[('GET', '/queue/a')].new_target,
                         'new-earlier')
        self.assertEqual(evidence[('GET', '/queue/a')].reason,
                         'earlier registration order')

    def test_proxy_and_strict_order_are_observed(self):
        old = bottle.Router(strict=True)
        new = bottle.Router(strict=True)
        self.add(old, '/proxy/<id:int>', 'GET', 'old-get')
        self.add(new, '/proxy/<id:int>', 'PROXY', 'new-proxy')
        self.add(new, '/proxy/<id:int>', 'GET', 'new-get')

        report = bottle.compare_routers(old, new)
        evidence = {(item.method, item.path): item for item in report.changes}

        self.assertEqual(evidence[('GET', '/proxy/0')].new_target,
                         'new-proxy')
        self.assertEqual(evidence[('GET', '/proxy/0')].reason,
                         'PROXY route preempts method-specific route')

    def test_regex_alternation_and_quantifiers_remain_decided(self):
        old = bottle.Router()
        new = bottle.Router()
        rule = '/codes/<value:re:(ab)+|x?[0-9]{1,2}>'
        self.add(old, rule.strip(), 'GET', 'old-regex')
        self.add(new, '/codes/ab', 'GET', 'new-static')

        report = bottle.compare_routers(old, new)

        self.assertEqual(report.changes[0].path, '/codes/ab')
        self.assertEqual(report.undetermined, ())

    def test_custom_filter_and_unsupported_regex_are_undetermined(self):
        old = bottle.Router()
        new = bottle.Router()
        old.add_filter('custom', lambda config: (r'[a-z]+', None, None))
        self.add(old, '/custom/<value:custom>', 'GET', 'old-custom')
        self.add(old, '/lookahead/<value:re:x(?=y)>', 'GET', 'old-lookahead')
        self.add(new, '/custom/abc', 'GET', 'new-custom')
        self.add(new, '/lookahead/xy', 'GET', 'new-lookahead')

        report = bottle.compare_routers(old, new)

        self.assertEqual(report.changes, ())
        rules = {item.rule for item in report.undetermined}
        self.assertIn('/custom/<value:custom>', rules)
        self.assertIn('/lookahead/<value:re:x(?=y)>', rules)

    def test_legacy_route_syntax_is_undetermined(self):
        old = bottle.Router()
        new = bottle.Router()
        with warnings.catch_warnings():
            warnings.simplefilter('ignore')
            old.add('/legacy/:id', 'GET', 'old-legacy')
        new.add('/legacy/1', 'GET', 'new-static')

        report = bottle.compare_routers(old, new)

        self.assertEqual(report.changes, ())
        self.assertEqual(report.undetermined[0].rule, '/legacy/:id')

    def test_match_verification_does_not_call_targets_or_mutate_routers(self):
        old = bottle.Router()
        new = bottle.Router()
        old_target = mock.Mock(name='old-target')
        new_target = mock.Mock(name='new-target')
        self.add(old, '/safe/<id:int>', 'GET', old_target)
        self.add(new, '/safe/7', 'GET', new_target)
        old_state = (dict(old.static), dict(old.dyna_routes),
                     dict(old.dyna_regexes))
        new_state = (dict(new.static), dict(new.dyna_routes),
                     dict(new.dyna_regexes))

        report = bottle.compare_routers(old, new)

        self.assertEqual(report.changes[0].path, '/safe/7')
        old_target.assert_not_called()
        new_target.assert_not_called()
        self.assertEqual((old.static, old.dyna_routes, old.dyna_regexes),
                         old_state)
        self.assertEqual((new.static, new.dyna_routes, new.dyna_regexes),
                         new_state)


if __name__ == '__main__':
    unittest.main()
