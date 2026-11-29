# -*- coding: utf-8 -*-

from __future__ import absolute_import

import threading

import unittest
from importlib import import_module

import filetype
from filetype.classify import (
    INCONCLUSIVE,
    MATCHED,
    NO_MATCH,
    UNCHECKED,
    MatchReport,
    PluginCheck,
    plugin_manifest,
    safe_guess,
    safe_match,
)
from filetype.types import Type


class ExplodingMatcher(Type):
    """Deterministically failing plugin: raises on every check."""

    MIME = 'test/exploding'
    EXTENSION = 'boom'
    MESSAGE = 'deterministic boom'

    def __init__(self):
        super(ExplodingMatcher, self).__init__(
            mime=ExplodingMatcher.MIME,
            extension=ExplodingMatcher.EXTENSION
        )

    def match(self, buf):
        raise RuntimeError(ExplodingMatcher.MESSAGE)


class FlagMatcher(Type):
    """Normal plugin that matches a fixed signature and records calls."""

    def __init__(self, mime='test/flag', extension='flag',
                 signature=None, counter=None):
        super(FlagMatcher, self).__init__(mime=mime, extension=extension)
        self.signature = signature or bytearray([0xAA, 0xBB])
        self.counter = counter

    def match(self, buf):
        if self.counter is not None:
            self.counter['calls'] += 1
        return buf[:len(self.signature)] == self.signature


JPEG_BYTES = bytearray([0xFF, 0xD8, 0xFF, 0x00, 0x08])
UNKNOWN_BYTES = bytearray([0x01, 0x02, 0x03])


class TestSafeMatchClassification(unittest.TestCase):
    def test_short_unknown_bytes_are_definite_no_match(self):
        report = safe_match(UNKNOWN_BYTES)

        self.assertIsInstance(report, MatchReport)
        self.assertEqual(report.status, NO_MATCH)
        self.assertIsNone(report.match)
        self.assertTrue(report.complete)
        self.assertTrue(report.definite_no_match)
        self.assertFalse(report.can_release())
        self.assertEqual(report.unchecked, ())
        self.assertEqual(len(report.checks), len(plugin_manifest()))
        for check in report.checks:
            self.assertIsInstance(check, PluginCheck)
            self.assertEqual(check.status, NO_MATCH)
            self.assertIsNone(check.error)
            self.assertTrue(check.checked)

    def test_matched_report_releases(self):
        report = safe_match(JPEG_BYTES)

        self.assertEqual(report.status, MATCHED)
        self.assertEqual(report.match.mime, 'image/jpeg')
        self.assertTrue(report.complete)
        self.assertTrue(report.has_match)
        self.assertTrue(report.can_release())
        matched = [check for check in report.checks
                   if check.status == MATCHED]
        self.assertTrue(matched)
        self.assertEqual(matched[0].mime, 'image/jpeg')

    def test_failing_plugin_is_recorded_unchecked_not_negative(self):
        manifest = [ExplodingMatcher(), FlagMatcher()]
        report = safe_match(UNKNOWN_BYTES, manifest)

        self.assertEqual(report.status, INCONCLUSIVE)
        self.assertIsNone(report.match)
        self.assertFalse(report.complete)
        self.assertFalse(report.definite_no_match)
        self.assertFalse(report.can_release())

        failing = report.unchecked
        self.assertEqual(len(failing), 1)
        self.assertEqual(failing[0].mime, 'test/exploding')
        self.assertEqual(failing[0].status, UNCHECKED)
        self.assertIn('RuntimeError', failing[0].error)
        self.assertIn(ExplodingMatcher.MESSAGE, failing[0].error)

        healthy = report.checked
        self.assertEqual(len(healthy), 1)
        self.assertEqual(healthy[0].mime, 'test/flag')
        self.assertEqual(healthy[0].status, NO_MATCH)

    def test_normal_plugins_still_emit_evidence_after_failure(self):
        counter = {'calls': 0}
        manifest = [
            ExplodingMatcher(),
            FlagMatcher(counter=counter),
            ExplodingMatcher(),
            FlagMatcher(mime='test/flag2', extension='flag2',
                        counter=counter),
        ]

        report = safe_match(UNKNOWN_BYTES, manifest)

        self.assertEqual(counter['calls'], 2)
        self.assertEqual(len(report.checks), 4)
        self.assertEqual(
            [check.status for check in report.checks],
            [UNCHECKED, NO_MATCH, UNCHECKED, NO_MATCH]
        )

    def test_match_after_failure_still_requires_full_completeness(self):
        manifest = [ExplodingMatcher(),
                    FlagMatcher(signature=bytearray([0x01, 0x02]))]

        report = safe_match(UNKNOWN_BYTES, manifest)

        self.assertEqual(report.status, MATCHED)
        self.assertEqual(report.match.mime, 'test/flag')
        self.assertFalse(report.complete)
        # A hit does not override the policy: an unchecked responsibility
        # blocks release instead of being treated as a negative.
        self.assertFalse(report.can_release())

    def test_error_evidence_is_short_and_deterministic(self):
        class LongErrorMatcher(Type):
            def __init__(self):
                super(LongErrorMatcher, self).__init__(
                    mime='test/long', extension='long')

            def match(self, buf):
                raise RuntimeError('x' * 1000)

        report = safe_match(UNKNOWN_BYTES, [LongErrorMatcher()])
        error = report.unchecked[0].error

        self.assertLessEqual(len(error), 128)

        again = safe_match(UNKNOWN_BYTES, [LongErrorMatcher()])
        self.assertEqual(again.unchecked[0].error, error)
        self.assertEqual(again.as_dict(), report.as_dict())


class TestFrozenManifest(unittest.TestCase):
    def test_manifest_is_frozen_for_the_call(self):
        manifest = [FlagMatcher(), FlagMatcher(mime='test/other',
                                               extension='other')]
        report = safe_match(UNKNOWN_BYTES, manifest)

        manifest.append(ExplodingMatcher())
        manifest.pop(0)

        self.assertEqual(len(report.checks), 2)
        self.assertEqual([check.mime for check in report.checks],
                         ['test/flag', 'test/other'])

    def test_plugin_manifest_snapshots_responsibilities(self):
        flag = FlagMatcher()
        snapshot = plugin_manifest([flag])

        self.assertEqual(snapshot, ((flag, 'test/flag', 'flag'),))
        self.assertIsInstance(snapshot, tuple)

    def test_global_manifest_mutation_does_not_corrupt_concurrent_calls(self):
        first = FlagMatcher(mime='test/one', extension='one')
        second = FlagMatcher(mime='test/two', extension='two',
                             signature=bytearray([0xCC]))
        manifest = [first]
        barrier = threading.Event()

        def mutate_late():
            barrier.wait()
            manifest.append(second)

        thread = threading.Thread(target=mutate_late)
        thread.start()
        report = safe_match(UNKNOWN_BYTES, manifest)
        barrier.set()
        thread.join()

        self.assertEqual(len(report.checks), 1)
        self.assertEqual(report.checks[0].mime, 'test/one')


class TestConcurrentIsolation(unittest.TestCase):
    def test_local_failure_does_not_pollute_next_request(self):
        failing_manifest = [ExplodingMatcher()]
        healthy_manifest = [
            FlagMatcher(signature=bytearray([0x01, 0x02]))
        ]

        failed = safe_match(UNKNOWN_BYTES, failing_manifest)
        healthy = safe_match(UNKNOWN_BYTES, healthy_manifest)
        failed_again = safe_match(UNKNOWN_BYTES, failing_manifest)

        self.assertFalse(failed.complete)
        self.assertTrue(healthy.complete)
        self.assertTrue(healthy.can_release())
        self.assertEqual(healthy.match.mime, 'test/flag')
        self.assertEqual(failed_again.status, INCONCLUSIVE)
        self.assertEqual(
            failed_again.as_dict()['checks'],
            failed.as_dict()['checks']
        )

    def test_concurrent_calls_keep_independent_evidence(self):
        errors = []
        results = {}

        def worker(name, manifest, data):
            try:
                results[name] = safe_match(data, manifest)
            except Exception as exc:  # pragma: no cover - failure path
                errors.append(exc)

        bad_manifest = [ExplodingMatcher(), FlagMatcher()]
        good_manifest = [
            FlagMatcher(signature=bytearray([0x01, 0x02]))
        ]
        threads = [
            threading.Thread(target=worker,
                             args=('bad', bad_manifest, UNKNOWN_BYTES)),
            threading.Thread(target=worker,
                             args=('good', good_manifest, UNKNOWN_BYTES)),
            threading.Thread(target=worker,
                             args=('jpeg', None, JPEG_BYTES)),
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()

        self.assertEqual(errors, [])
        self.assertEqual(results['bad'].status, INCONCLUSIVE)
        self.assertEqual(len(results['bad'].checks), 2)
        self.assertTrue(results['good'].can_release())
        self.assertEqual(results['jpeg'].match.mime, 'image/jpeg')
        self.assertTrue(results['jpeg'].can_release())


class TestLegacyCompatibility(unittest.TestCase):
    def test_legacy_match_and_guess_keep_old_behavior(self):
        self.assertEqual(filetype.guess(JPEG_BYTES).mime, 'image/jpeg')
        self.assertIsNone(filetype.guess(UNKNOWN_BYTES))
        self.assertIsNone(filetype.guess(None))
        self.assertEqual(filetype.guess_mime(JPEG_BYTES), 'image/jpeg')
        self.assertEqual(filetype.guess_extension(JPEG_BYTES), 'jpg')
        self.assertIsNone(filetype.guess_mime(UNKNOWN_BYTES))

    def test_explicit_safe_entries_match_safe_guess(self):
        report = filetype.guess_safe(JPEG_BYTES)

        self.assertIsInstance(report, MatchReport)
        other = safe_guess(JPEG_BYTES)
        self.assertEqual(report.as_dict(), other.as_dict())
        self.assertTrue(report.can_release())
        self.assertEqual(safe_guess(None).status, NO_MATCH)
        self.assertEqual(safe_guess(b'').status, NO_MATCH)

    def test_scoped_safe_matchers(self):
        match_module = import_module('filetype.match')
        from filetype.types import IMAGE
        report = match_module.safe_image_match(JPEG_BYTES)

        self.assertEqual(report.match.mime, 'image/jpeg')
        self.assertTrue(report.can_release())
        self.assertEqual(
            [check.mime for check in report.checks],
            [matcher.mime for matcher in IMAGE]
        )

        unknown = match_module.safe_archive_match(JPEG_BYTES)
        self.assertEqual(unknown.status, NO_MATCH)
        self.assertTrue(unknown.complete)


if __name__ == '__main__':
    unittest.main()
