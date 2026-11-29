"""Regression tests for fidelity property-stream parsing."""

from __future__ import print_function

import struct
import unittest

import olefile
from olefile import olefile as _impl


VT_I2 = _impl.VT_I2
VT_I4 = _impl.VT_I4
VT_LPSTR = _impl.VT_LPSTR
VT_VECTOR = _impl.VT_VECTOR
VT_VARIANT = _impl.VT_VARIANT


def _align4(value):
    return (value + 3) & ~3


def _lpstr(text, encoding='latin-1'):
    data = text.encode(encoding) + b'\x00'
    return struct.pack('<II', VT_LPSTR, len(data)) + data


def _vector_lpstr(items, encoding='latin-1'):
    data = struct.pack('<II', VT_VECTOR | VT_LPSTR, len(items))
    for index, text in enumerate(items):
        if index:
            data += b'\x00' * (_align4(len(data)) - len(data))
        encoded = text.encode(encoding) + b'\x00'
        data += struct.pack('<I', len(encoded)) + encoded
    return data


def _vector_variant(items):
    data = struct.pack('<II', VT_VECTOR | VT_VARIANT, len(items))
    for property_type, value in items:
        data += struct.pack('<I', property_type) + value
    return data


def _section(properties):
    count = len(properties)
    values_start = 8 + 8 * count
    offset = values_start
    entries = []
    body = b''
    for property_id, value in properties:
        offset = _align4(offset)
        entries.append((property_id, offset))
        body += b'\x00' * (offset - values_start - len(body))
        body += value
        offset += len(value)
    section = struct.pack('<II', values_start + len(body), count)
    for property_id, value_offset in entries:
        section += struct.pack('<II', property_id, value_offset)
    return section + body


def _property_stream(sections):
    header = (struct.pack('<HHI', 0xFFFE, 0, 0) + b'\x00' * 16 +
              struct.pack('<I', len(sections)))
    descriptors = b''
    payload = b''
    base = 28 + 20 * len(sections)
    for section in sections:
        offset = _align4(base + len(payload))
        descriptors += b'\x11' * 16 + struct.pack('<I', offset)
        payload += b'\x00' * (offset - base - len(payload))
        payload += section
    return header + descriptors + payload


def _build_stream():
    section_one = _section([
        (1, struct.pack('<IH', VT_I2, 1252)),
        (2, _lpstr(u'caf\xe9', 'cp1252')),
        (3, _vector_lpstr([u'', u'two'], 'cp1252')),
        (4, struct.pack('<II', VT_VECTOR | VT_LPSTR, 0)),
        (5, _vector_variant([
            (VT_I4, struct.pack('<i', 7)),
            (VT_LPSTR, struct.pack('<I', 2) + b'A\x00'),
            (VT_LPSTR, struct.pack('<I', 1) + b'\x00'),
            (0x9999, b'\xde\xad\xbe\xef'),
        ])),
    ])
    section_two = _section([
        (1, struct.pack('<IH', VT_I2, 65001)),
        (2, _lpstr(u'd\xe9', 'utf-8')),
        (3, _vector_lpstr([u'\u03b1', u'\u03b2'], 'utf-8')),
        (4, struct.pack('<II', VT_LPSTR, 999) + b'x'),
        (5, struct.pack('<Ii', VT_I4, 42)),
    ])
    return _property_stream([section_one, section_two])


class TestPropertyFidelity(unittest.TestCase):

    def setUp(self):
        self.data = _build_stream()
        self.audit = olefile.parse_property_stream(self.data)

    def test_section_codepages_and_text(self):
        self.assertEqual([s.codepage for s in self.audit.sections],
                         [1252, 65001])
        first, second = self.audit.sections
        self.assertEqual(first.get(2).value, u'caf\xe9')
        self.assertEqual([m.value for m in first.get(3).members],
                         [u'', u'two'])
        self.assertEqual(second.get(2).value, u'd\xe9')
        self.assertEqual([m.value for m in second.get(3).members],
                         [u'\u03b1', u'\u03b2'])

    def test_empty_vector_empty_member_and_missing_are_distinct(self):
        first = self.audit.sections[0]
        self.assertEqual(first.get(4).status,
                         olefile.PROPERTY_EMPTY_VECTOR)
        self.assertEqual(first.get(4).value, [])
        self.assertTrue(first.get(4).empty_vector)

        empty_member = first.get(3).members[0]
        self.assertEqual(empty_member.status,
                         olefile.PROPERTY_EMPTY_MEMBER)
        self.assertEqual(empty_member.value, u'')
        self.assertTrue(first.get(3).empty_member)

        truncated = self.audit.sections[1].get(4)
        self.assertTrue(truncated.is_missing)
        self.assertIs(truncated.value, olefile.MISSING)
        self.assertEqual(self.audit.sections[1].get(5).value, 42)

    def test_unknown_variant_keeps_raw_range(self):
        vector = self.audit.sections[0].get(5)
        self.assertTrue(vector.is_missing)
        unknown = vector.members[2]
        self.assertEqual(unknown.status, olefile.PROPERTY_EMPTY_MEMBER)
        unknown = vector.members[3]
        self.assertTrue(unknown.unsupported)
        self.assertEqual(unknown.raw, b'\x99\x99\x00\x00\xde\xad\xbe\xef')
        self.assertEqual(unknown.source_range,
                         (unknown.start, unknown.end))

    def test_successful_member_ranges_are_independent_and_in_bounds(self):
        for section in self.audit.sections:
            record_spans = []
            for record in section.records:
                if not record.is_missing:
                    self.assertGreaterEqual(record.start, section.start)
                    self.assertLessEqual(record.end, section.end)
                    record_spans.append((record.start, record.end))
                spans = []
                for member in record.members:
                    if member.is_missing:
                        continue
                    self.assertGreaterEqual(member.start, 0)
                    self.assertLessEqual(member.end, len(self.data))
                    self.assertLessEqual(member.start, member.end)
                    spans.append((member.start, member.end))
                for previous, current in zip(spans, spans[1:]):
                    self.assertLessEqual(previous[1], current[0])
            for previous, current in zip(record_spans, record_spans[1:]):
                self.assertLessEqual(previous[1], current[0])

    def test_legacy_interfaces_still_work(self):
        ole = olefile.OleFileIO('tests/images/test-ole-file.doc')
        try:
            props = ole.getproperties('\x05SummaryInformation')
            self.assertEqual(props[4], b'Laurence Ipsum')
            props = ole.getproperties('\x05DocumentSummaryInformation')
            self.assertEqual(props[12], [b'Title', 1])
            meta = ole.get_metadata()
            self.assertEqual(meta.author, b'Laurence Ipsum')
        finally:
            ole.close()


if __name__ == '__main__':
    unittest.main()
