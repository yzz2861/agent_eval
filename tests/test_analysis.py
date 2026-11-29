# -*- coding: utf-8 -*-

from __future__ import absolute_import

import unittest

import filetype
from filetype.analysis import (
    ROUTE_AMBIGUOUS, ROUTE_MATCHED, ROUTE_NO_MATCH, STATUS_DISJOINT,
    STATUS_INTERSECTS, STATUS_UNPROVABLE, AmbiguousMatchError, _merge_witness,
    analyze_pair, audit, contains, manual_review_rules, route, route_strict,
)
from filetype.declarative import branch, byte, rule
from filetype.rules import register_rule, rule_for
from filetype.types import TYPES, archive, document, image
from filetype.types.base import Type


class TestPairAnalysis(unittest.TestCase):
    def test_masked_intersection_and_shortest_witness(self):
        left = rule('left', [branch(
            byte(0, 0x0A, mask=0x0F),
            byte(1, 0x01),
            min_length=2,
            max_length=4,
        )])
        right = rule('right', [branch(
            byte(0, 0x02, mask=0x03),
            byte(1, 0x01, mask=0x01),
            min_length=3,
            max_length=5,
        )])

        result = analyze_pair(left, right)
        self.assertEqual(result.status, STATUS_INTERSECTS)
        self.assertEqual(result.witness, b'\x0a\x01\x00')
        self.assertEqual(result.witness_length, 3)
        self.assertEqual(result.overlap_offsets, (0, 1))
        self.assertFalse(result.a_subset_b)
        self.assertFalse(result.b_subset_a)
        self.assertEqual(result.relation, 'overlapping')

    def test_containment(self):
        superset = rule('superset', [branch(
            byte(0, 0x01, mask=0x01),
            min_length=2,
            max_length=5,
        )])
        subset = rule('subset', [branch(
            byte(0, 0x01, mask=0x03),
            min_length=2,
            max_length=3,
        )])

        result = analyze_pair(superset, subset)
        self.assertEqual(result.status, STATUS_INTERSECTS)
        self.assertTrue(result.b_subset_a)
        self.assertFalse(result.a_subset_b)
        self.assertTrue(contains(superset, subset))
        self.assertFalse(contains(subset, superset))

    def test_union_alternatives_can_cover_one_masked_branch(self):
        masked = rule('masked', [branch(
            byte(0, 0x00, mask=0xFC),
            min_length=1,
            max_length=1,
        )])
        alternatives = rule('alternatives', [
            branch(byte(0, 0x00), min_length=1, max_length=1),
            branch(byte(0, 0x01), min_length=1, max_length=1),
        ])

        self.assertTrue(contains(masked, alternatives))
        self.assertFalse(contains(alternatives, masked))

    def test_disjoint(self):
        left = rule('left', [branch(byte(0, 0x00), min_length=1)])
        right = rule('right', [branch(byte(0, 0x01), min_length=1)])
        result = analyze_pair(left, right)
        self.assertEqual(result.status, STATUS_DISJOINT)
        self.assertIsNone(result.witness)
        self.assertEqual(result.relation, 'disjoint')

    def test_builtin_witness_is_shortest_and_verified(self):
        ar = archive.Ar()
        deb = archive.Deb()
        result = analyze_pair(ar, deb)

        self.assertEqual(result.status, STATUS_INTERSECTS)
        self.assertEqual(result.witness, b'!<arch>\ndebian-binary')
        self.assertEqual(result.witness_length, 21)
        self.assertEqual(result.overlap_offsets, tuple(range(7)))
        self.assertTrue(result.b_subset_a)
        self.assertFalse(result.a_subset_b)
        self.assertEqual(result.relation, 'b_subset_a')
        self.assertTrue(result.witness_verified)
        self.assertEqual([check.matched for check in result.verification],
                         [True, True])
        self.assertFalse(result.manual_review)
        self.assertTrue(contains(ar, deb))
        self.assertFalse(contains(deb, ar))

    def test_zip_contains_epub_and_open_document(self):
        zip_type = archive.Zip()
        for matcher in (archive.Epub(), document.Odt(), document.Ods(),
                        document.Odp()):
            result = analyze_pair(zip_type, matcher)
            self.assertEqual(result.status, STATUS_INTERSECTS)
            self.assertTrue(result.b_subset_a)
            self.assertTrue(result.witness_verified)

    def test_cr2_and_tiff_are_disjoint(self):
        result = analyze_pair(image.Cr2(), image.Tiff())
        self.assertEqual(result.status, STATUS_DISJOINT)
        self.assertIsNone(result.witness)

    def test_python_matcher_is_unprovable(self):
        result = analyze_pair(image.Apng(), image.Png())
        self.assertEqual(result.status, STATUS_UNPROVABLE)
        self.assertIsNone(result.witness)
        self.assertIsNone(result.a_subset_b)
        self.assertTrue(result.manual_review)
        self.assertIn('image.Apng', result.reason)
        self.assertIn('variable-length', result.reason)
        self.assertIsNone(contains(image.Apng(), image.Png()))

    def test_unknown_python_matcher_is_unprovable(self):
        class CustomMatcher(Type):
            MIME = 'application/x-custom'
            EXTENSION = 'custom'

            def __init__(self):
                super(CustomMatcher, self).__init__(
                    mime=CustomMatcher.MIME,
                    extension=CustomMatcher.EXTENSION,
                )

            def match(self, buf):
                return len(buf) == 42

        result = analyze_pair(CustomMatcher(), archive.Ar())
        self.assertEqual(result.status, STATUS_UNPROVABLE)
        self.assertIn('arbitrary Python matchers are unprovable',
                      result.reason)

    def test_every_declarative_branch_witness_matches_real_matcher(self):
        for matcher in TYPES:
            declarative_rule = rule_for(matcher)
            if declarative_rule is None:
                continue
            for index, alternative in enumerate(
                    declarative_rule.alternatives):
                merged = _merge_witness(alternative, alternative)
                self.assertIsNotNone(merged)
                self.assertTrue(
                    matcher.match(bytearray(merged[0])),
                    '{0} branch {1} witness {2!r}'.format(
                        declarative_rule.name, index, merged[0]),
                )

    def test_registered_rule_makes_custom_matcher_analysable(self):
        class CustomA(Type):
            def __init__(self):
                super(CustomA, self).__init__('application/x-a', 'a')

            def match(self, buf):
                return len(buf) >= 2 and buf[0] == 0x99 and buf[1] == 0x01

        class CustomB(Type):
            def __init__(self):
                super(CustomB, self).__init__('application/x-b', 'b')

            def match(self, buf):
                return len(buf) >= 2 and buf[0] == 0x99 and buf[1] == 0x01

        register_rule(CustomA, rule('custom-a', [branch(
            byte(0, 0x99), byte(1, 0x01), min_length=2,
        )]))
        register_rule(CustomB, rule('custom-b', [branch(
            byte(0, 0x99), byte(1, 0x01), min_length=2,
        )]))

        result = analyze_pair(CustomA(), CustomB())
        self.assertEqual(result.status, STATUS_INTERSECTS)
        self.assertEqual(result.witness, b'\x99\x01')
        self.assertTrue(result.a_subset_b)
        self.assertTrue(result.b_subset_a)
        self.assertTrue(result.witness_verified)


class TestAuditAndRouting(unittest.TestCase):
    def test_manual_review_rules_are_explicit(self):
        names = {item.qualname for item in manual_review_rules()}
        self.assertEqual(names, {
            'filetype.types.image.Apng',
            'filetype.types.image.Heic',
            'filetype.types.image.Avif',
            'filetype.types.video.Mp4',
            'filetype.types.video.Mov',
            'filetype.types.video.Mkv',
            'filetype.types.video.Webm',
            'filetype.types.document.Doc',
            'filetype.types.document.Xls',
            'filetype.types.document.Ppt',
            'filetype.types.document.Docx',
            'filetype.types.document.Xlsx',
            'filetype.types.document.Pptx',
            'filetype.types.archive.Zstd',
        })

    def test_audit_retains_verified_overlap_witnesses(self):
        report = audit()
        self.assertTrue(report.overlaps)
        self.assertTrue(report.unprovable)
        self.assertTrue(report.manual_review_rules)
        self.assertTrue(report.all_overlap_witnesses_verified)
        for pair in report.overlaps:
            self.assertTrue(pair.witness)
            self.assertEqual(pair.witness_verified, True)
            self.assertFalse(pair.manual_review)

    def test_route_preserves_multi_hit_ambiguity(self):
        buf = b'!<arch>\ndebian-binary'
        matches = filetype.match_all(buf)
        names = {type(item).__name__ for item in matches}
        self.assertIn('Deb', names)
        self.assertIn('Ar', names)
        self.assertEqual({type(item).__name__
                          for item in filetype.guess_all(buf)}, names)

        result = route(buf)
        self.assertEqual(result.status, ROUTE_AMBIGUOUS)
        self.assertTrue(result.ambiguous)
        self.assertIsNone(result.selected)
        self.assertTrue(result.order_independent)
        self.assertTrue(result.pairs)
        self.assertEqual(result.pairs[0].status, STATUS_INTERSECTS)
        self.assertTrue(result.pairs[0].witness_verified)

        reversed_result = route(buf, matchers=(archive.Deb(), archive.Ar()))
        self.assertEqual(reversed_result.status, ROUTE_AMBIGUOUS)
        self.assertIsNone(reversed_result.selected)

        with self.assertRaises(AmbiguousMatchError):
            route_strict(buf)

    def test_route_unique_and_no_match(self):
        jpeg = route(b'\xFF\xD8\xFF\x00')
        self.assertEqual(jpeg.status, ROUTE_MATCHED)
        self.assertIsNotNone(jpeg.selected)
        self.assertEqual(jpeg.selected.mime, 'image/jpeg')

        empty = route(b'not-a-known-file-type')
        self.assertEqual(empty.status, ROUTE_NO_MATCH)
        self.assertIsNone(empty.selected)
        self.assertIsNone(route_strict(b'not-a-known-file-type'))


if __name__ == '__main__':
    unittest.main()
