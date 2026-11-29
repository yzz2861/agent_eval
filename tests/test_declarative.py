# -*- coding: utf-8 -*-

from __future__ import absolute_import

import unittest

from filetype.declarative import (
    ByteConstraint, Rule, branch, byte, literal, not_byte, rule,
)


class TestDeclarativeRules(unittest.TestCase):
    def test_masked_bytes_offsets_and_length(self):
        item = rule('sample', [branch(
            byte(0, 0x0A, mask=0x0F),
            byte(3, 0x42),
            min_length=5,
            max_length=7,
        )])

        self.assertTrue(item.matches(b'\x0a\x00\x00\x42\x00'))
        self.assertTrue(item.matches(b'\xfa\x00\x00\x42\x00\x00\x00'))
        self.assertFalse(item.matches(b'\x0b\x00\x00\x42\x00'))
        self.assertFalse(item.matches(b'\x0a\x00\x00\x42'))
        self.assertFalse(item.matches(
            b'\x0a\x00\x00\x42\x00\x00\x00\x00'))

    def test_literal_expands_offsets(self):
        item = rule('literal', [branch(*literal(4, b'ABCD'), min_length=8)])
        self.assertTrue(item.matches(b'\x00\x00\x00\x00ABCD\x00\x00'))
        self.assertFalse(item.matches(b'\x00\x00\x00\x00ABCE\x00\x00'))

    def test_negated_byte(self):
        item = rule('not', [branch(not_byte(1, 0x00), min_length=2)])
        self.assertTrue(item.matches(b'\x00\x01'))
        self.assertFalse(item.matches(b'\x00\x00'))

    def test_byte_validation(self):
        with self.assertRaises(ValueError):
            ByteConstraint(-1, 0)
        with self.assertRaises(ValueError):
            ByteConstraint(0, 256)
        with self.assertRaises(ValueError):
            ByteConstraint(0, 0, mask=256)
        with self.assertRaises(TypeError):
            Rule('bad', alternatives=[object()])


if __name__ == '__main__':
    unittest.main()
