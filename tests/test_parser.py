# coding: utf-8
from __future__ import unicode_literals, division, absolute_import, print_function

import unittest

from asn1crypto import core, parser

from ._unittest_compat import patch

patch()


def _scan_bounded(data, start=0, end=None):
    """
    Walks a concatenation of DER values using only the encoded outer size.

    :param data:
        A byte string containing one or more DER values

    :param start:
        The integer offset of the first value

    :param end:
        The integer offset one byte past the last allowed byte

    :return:
        A 2-element tuple:
         - 0: a list of per-value evidence dicts
         - 1: None, or a dict describing the interval that can not be
              advanced past because its outer size is not available
    """

    if end is None:
        end = len(data)

    evidence = []
    offset = start

    while offset < end:
        remaining = data[offset:end]
        try:
            size = parser.peek(remaining)
        except ValueError as e:
            return (evidence, {
                'start': offset,
                'end': end,
                'raw': remaining,
                'reason': 'no verifiable outer size: %s' % e,
            })

        if size < 1 or offset + size > end:
            return (evidence, {
                'start': offset,
                'end': end,
                'raw': remaining,
                'reason': 'outer size falls outside the supplied boundary',
            })

        encoded = remaining[:size]
        info = parser.parse(encoded, strict=True)
        item = {
            'start': offset,
            'end': offset + size,
            'raw': encoded,
            'class': info[0],
            'method': info[1],
            'tag': info[2],
            'header': info[3],
            'contents': info[4],
            'trailer': info[5],
        }

        item['kind'] = 'opaque'
        if info[0] == 0:
            try:
                value = core.load(encoded, strict=True)
                item['kind'] = 'decoded'
                item['native'] = value.native
            except ValueError as e:
                item['decode_error'] = str(e)
        else:
            item['decode_error'] = 'non-universal class has no generic type mapping'

        evidence.append(item)
        offset += size

    return (evidence, None)


class ParserTests(unittest.TestCase):

    def test_parser(self):
        result = parser.parse(b'\x02\x01\x00')
        self.assertIsInstance(result, tuple)
        self.assertEqual(0, result[0])
        self.assertEqual(0, result[1])
        self.assertEqual(2, result[2])
        self.assertEqual(b'\x02\x01', result[3])
        self.assertEqual(b'\x00', result[4])
        self.assertEqual(b'', result[5])

    def test_peek(self):
        self.assertEqual(3, parser.peek(b'\x02\x01\x00\x00'))

    def test_parse_indef_nested(self):
        data = b'\x24\x80\x24\x80\x24\x80\x04\x00\x00\x00\x00\x00\x00\x00'
        result = parser.parse(data)
        self.assertEqual(b'\x24\x80', result[3])
        self.assertEqual(b'\x24\x80\x24\x80\x04\x00\x00\x00\x00\x00', result[4])
        self.assertEqual(b'\x00\x00', result[5])

    def test_parser_strict(self):
        with self.assertRaises(ValueError):
            parser.parse(b'\x02\x01\x00\x00', strict=True)

    def test_emit(self):
        self.assertEqual(b'\x02\x01\x00', parser.emit(0, 0, 2, b'\x00'))

    def test_emit_type_errors(self):
        with self.assertRaises(TypeError):
            parser.emit('0', 0, 2, b'\x00')

        with self.assertRaises(ValueError):
            parser.emit(-1, 0, 2, b'\x00')

        with self.assertRaises(TypeError):
            parser.emit(0, '0', 2, b'\x00')

        with self.assertRaises(ValueError):
            parser.emit(0, 5, 2, b'\x00')

        with self.assertRaises(TypeError):
            parser.emit(0, 0, '2', b'\x00')

        with self.assertRaises(ValueError):
            parser.emit(0, 0, -1, b'\x00')

        with self.assertRaises(TypeError):
            parser.emit(0, 0, 2, '\x00')

    def test_parser_large_tag(self):
        # One extra byte
        result = parser.parse(b'\x7f\x49\x00')
        self.assertEqual(1, result[0])
        self.assertEqual(1, result[1])
        self.assertEqual(73, result[2])
        self.assertEqual(b'\x7f\x49\x00', result[3])
        self.assertEqual(b'', result[4])
        self.assertEqual(b'', result[5])

        # Two extra bytes
        result = parser.parse(b'\x7f\x81\x49\x00')
        self.assertEqual(1, result[0])
        self.assertEqual(1, result[1])
        self.assertEqual(201, result[2])
        self.assertEqual(b'\x7f\x81\x49\x00', result[3])
        self.assertEqual(b'', result[4])
        self.assertEqual(b'', result[5])

        # Three extra bytes
        result = parser.parse(b'\x7f\x81\x80\x00\x00')
        self.assertEqual(1, result[0])
        self.assertEqual(1, result[1])
        self.assertEqual(16384, result[2])
        self.assertEqual(b'\x7f\x81\x80\x00\x00', result[3])
        self.assertEqual(b'', result[4])
        self.assertEqual(b'', result[5])

    def test_parser_insufficient_data(self):
        # No tag
        with self.assertRaises(ValueError):
            parser.parse(b'')

        # Long-form tag is truncated
        with self.assertRaises(ValueError):
            parser.parse(b'\xbf')
        with self.assertRaises(ValueError):
            parser.parse(b'\xbf\x81')

        # No length
        with self.assertRaises(ValueError):
            parser.parse(b'\x04')
        with self.assertRaises(ValueError):
            parser.parse(b'\xbf\x1f')

        # Long-form length is truncated
        with self.assertRaises(ValueError):
            parser.parse(b'\x04\x81')
        with self.assertRaises(ValueError):
            parser.parse(b'\x04\x82\x01')

        # Contents are truncated
        with self.assertRaises(ValueError):
            parser.parse(b'\x04\x02\x00')
        with self.assertRaises(ValueError):
            parser.parse(b'\x04\x81\x80' + (b'\x00' * 127))

    def test_parser_bounded_recursion(self):
        with self.assertRaises(ValueError):
            parser.parse(b'\x30\x80' * 1000)

    def test_parser_indef_missing_eoc(self):
        with self.assertRaises(ValueError):
            parser.parse(b'\x30\x80')
        with self.assertRaises(ValueError):
            parser.parse(b'\x30\x80\x30\x80\x00\x00')

    def test_parser_indef_long_zero_length(self):
        # The parser should not confuse the long-form zero length for an EOC.
        result = parser.parse(b'\x30\x80\x30\x82\x00\x00\x00\x00')
        self.assertIsInstance(result, tuple)
        self.assertEqual(0, result[0])
        self.assertEqual(1, result[1])
        self.assertEqual(16, result[2])
        self.assertEqual(b'\x30\x80', result[3])
        self.assertEqual(b'\x30\x82\x00\x00', result[4])
        self.assertEqual(b'\x00\x00', result[5])

    def test_parser_indef_primitive(self):
        with self.assertRaises(ValueError):
            parser.parse(b'\x04\x80\x00\x00')

    def test_parse_nonminimal_tag(self):
        with self.assertRaises(ValueError):
            # Should be b'\x04\x00'
            parser.parse(b'\x1f\x04\x00')

        with self.assertRaises(ValueError):
            # Should be b'\xbf\x1f\x00'
            parser.parse(b'\xbf\x80\x1f\x00')

    def test_sequence_with_opaque_item(self):
        item_one = parser.emit(0, 0, 2, b'\x07')
        opaque_contents = parser.emit(0, 0, 2, b'\x07') + parser.emit(0, 0, 4, b'\x00\x01')
        opaque_item = parser.emit(2, 1, 3, opaque_contents)
        item_three = parser.emit(0, 0, 12, b'ok')
        archive = item_one + opaque_item + item_three
        prefix = parser.emit(0, 0, 2, b'\x01')
        suffix = parser.emit(0, 0, 2, b'\x02')
        container = prefix + archive + suffix
        start = len(prefix)
        end = start + len(archive)

        evidence, blocked = _scan_bounded(container, start, end)

        self.assertIsNone(blocked)
        self.assertEqual(3, len(evidence))

        self.assertEqual(start, evidence[0]['start'])
        self.assertEqual(start + len(item_one), evidence[0]['end'])
        self.assertEqual('decoded', evidence[0]['kind'])
        self.assertEqual(7, evidence[0]['native'])

        self.assertEqual(start + len(item_one), evidence[1]['start'])
        self.assertEqual(start + len(item_one) + len(opaque_item), evidence[1]['end'])
        self.assertEqual(2, evidence[1]['class'])
        self.assertEqual(1, evidence[1]['method'])
        self.assertEqual(3, evidence[1]['tag'])
        self.assertEqual(opaque_contents, evidence[1]['contents'])
        self.assertEqual('opaque', evidence[1]['kind'])
        self.assertEqual(
            'non-universal class has no generic type mapping',
            evidence[1]['decode_error']
        )
        self.assertEqual(opaque_item, evidence[1]['raw'])

        self.assertEqual(start + len(item_one) + len(opaque_item), evidence[2]['start'])
        self.assertEqual(end, evidence[2]['end'])
        self.assertEqual('decoded', evidence[2]['kind'])
        self.assertEqual('ok', evidence[2]['native'])
        self.assertEqual(item_three, evidence[2]['raw'])

        item_one_evidence = _scan_bounded(item_one)[0][0]
        item_three_evidence = _scan_bounded(item_three)[0][0]
        self.assertEqual(item_one_evidence['native'], evidence[0]['native'])
        self.assertEqual(item_one_evidence['raw'], evidence[0]['raw'])
        self.assertEqual(item_three_evidence['native'], evidence[2]['native'])
        self.assertEqual(item_three_evidence['raw'], evidence[2]['raw'])

    def test_opaque_item_without_outer_size_blocks_advance(self):
        item_one = parser.emit(0, 0, 2, b'\x07')

        for tail in (b'\xa3', b'\xa3\x81', b'\xa3\x05\x02\x01'):
            archive = item_one + tail
            evidence, blocked = _scan_bounded(archive)

            self.assertEqual(1, len(evidence))
            self.assertEqual(item_one, evidence[0]['raw'])
            self.assertIsNotNone(blocked)
            self.assertEqual(len(item_one), blocked['start'])
            self.assertEqual(len(archive), blocked['end'])
            self.assertEqual(tail, blocked['raw'])
            self.assertTrue(blocked['reason'].startswith('no verifiable outer size: '))
