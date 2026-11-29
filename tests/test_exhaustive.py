# -*- coding: utf-8 -*-

from __future__ import absolute_import

import unittest

from filetype.analysis import STATUS_DISJOINT, exhaustive_verify
from filetype.declarative import branch, byte, not_byte, rule


class TestExhaustiveVerification(unittest.TestCase):
    def test_symbolic_masked_overlap_matches_small_universe(self):
        left = rule('left', [branch(
            byte(0, 0x01, mask=0x03),
            byte(1, 0x02, mask=0x03),
            min_length=2,
            max_length=2,
        )])
        right = rule('right', [branch(
            byte(0, 0x01, mask=0x01),
            byte(1, 0x02, mask=0x02),
            min_length=2,
            max_length=3,
        )])

        result = exhaustive_verify(left, right, max_length=3, bit_width=2)
        self.assertTrue(result.ok, result.errors)
        self.assertIsNotNone(result.common_witness)
        self.assertTrue(result.symbolic.a_subset_b)
        self.assertFalse(result.symbolic.b_subset_a)

    def test_symbolic_disjoint_matches_small_universe(self):
        left = rule('left', [branch(byte(0, 0x00), min_length=1,
                                    max_length=2)])
        right = rule('right', [branch(byte(0, 0x01), min_length=1,
                                     max_length=2)])

        result = exhaustive_verify(left, right, max_length=2, bit_width=1)
        self.assertTrue(result.ok, result.errors)
        self.assertEqual(result.symbolic.status, STATUS_DISJOINT)
        self.assertIsNone(result.common_witness)

    def test_symbolic_negation_matches_small_universe(self):
        left = rule('left', [branch(
            not_byte(0, 0x00),
            min_length=1,
            max_length=1,
        )])
        right = rule('right', [branch(
            byte(0, 0x00, mask=0x01),
            min_length=1,
            max_length=1,
        )])

        result = exhaustive_verify(left, right, max_length=1, bit_width=2)
        self.assertTrue(result.ok, result.errors)
        self.assertEqual(result.symbolic.witness, b'\x02')
        self.assertEqual(result.common_witness, b'\x02')


if __name__ == '__main__':
    unittest.main()
