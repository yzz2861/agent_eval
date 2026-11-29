#!/usr/bin/python
# -*- coding: utf-8 -*-
import json
import struct
import unittest

from Registry import Registry, RegistryParse


class HBINBlock(object):
    """Minimal parent used to place a synthetic VK record at offset zero."""

    def first_hbin(self):
        class FirstHBIN(object):
            def offset(self):
                return 0
        return FirstHBIN()


def make_vk_record(raw, declared_length=None, inline=False):
    """Create a VKRecord backed either by a small cell or inline bytes."""
    if declared_length is None:
        declared_length = len(raw)
    vk_offset = 0x100
    cell_offset = 0x200
    total = max(0x300, cell_offset + 4 + len(raw))
    buf = bytearray(total)
    buf[vk_offset:vk_offset + 2] = b"vk"
    struct.pack_into("<H", buf, vk_offset + 0x2, 0)
    struct.pack_into("<I", buf, vk_offset + 0xC, Registry.RegMultiSZ)
    if inline:
        struct.pack_into("<I", buf, vk_offset + 0x4,
                         0x80000000 | declared_length)
        buf[vk_offset + 0x8:vk_offset + 0x8 + len(raw)] = raw
    else:
        struct.pack_into("<I", buf, vk_offset + 0x4, declared_length)
        struct.pack_into("<I", buf, vk_offset + 0x8, cell_offset)
        struct.pack_into("<i", buf, cell_offset, -(4 + len(raw)))
        buf[cell_offset + 4:cell_offset + 4 + len(raw)] = raw
    return RegistryParse.VKRecord(bytes(buf), vk_offset, HBINBlock())


def utf16(text):
    return text.encode("utf-16le")


class TestMultiSzFidelity(unittest.TestCase):
    def assert_members(self, view, expected):
        self.assertEqual([str(m) for m in view.members], expected)
        self.assertEqual([m.empty for m in view.members],
                         [len(item) == 0 for item in expected])

    def test_double_termination(self):
        view = Registry.RegMultiSZView.from_bytes(utf16("a\0b\0\0"))
        self.assert_members(view, ["a", "b"])
        self.assertEqual(view.member_boundaries, [(0, 2), (4, 6)])
        self.assertEqual(view.terminator.kind, "double_null")
        self.assertEqual(view.terminator.start_unit, 3)
        self.assertEqual(view.terminator.end_unit, 5)
        self.assertEqual(view.end_marker, 3)
        self.assertEqual(view.trailing_bytes, b"")
        self.assertEqual(view.raw, utf16("a\0b\0\0"))

    def test_embedded_empty_member(self):
        raw = utf16("a\0\0b\0\0")
        view = Registry.RegMultiSZView.from_bytes(raw)
        self.assert_members(view, ["a", "", "b"])
        self.assertEqual(view.member_boundaries, [(0, 2), (4, 4), (6, 8)])
        self.assertTrue(view.members[1].empty)
        self.assertEqual(view.members[1].start, view.members[1].end)
        # The first double-NUL is visible as an anomaly, while the final
        # double-NUL is the canonical list terminator.
        self.assertEqual(view.first_double_null, 1)
        self.assertEqual(view.double_nulls, [1, 4])
        self.assertEqual(view.terminator.start_unit, 4)
        self.assertEqual(view.trailing_bytes, b"")

    def test_odd_trailing_byte(self):
        raw = utf16("a\0\0") + b"\xff"
        view = Registry.RegMultiSZView.from_bytes(raw)
        self.assert_members(view, ["a"])
        self.assertEqual(view.odd_byte, 0xFF)
        self.assertEqual(view.odd_byte_offset, 6)
        self.assertEqual(view.trailing_bytes, b"\xff")
        self.assertEqual(view.trailing_odd_byte, 0xFF)
        self.assertEqual(view.terminator.kind, "double_null")

    def test_non_null_bytes_after_double_terminator_are_trailing(self):
        raw = utf16("a\0b\0\0XX")
        view = Registry.RegMultiSZView.from_bytes(raw)
        self.assert_members(view, ["a", "b"])
        self.assertEqual(view.terminator.start_unit, 3)
        self.assertEqual(view.trailing_bytes, utf16("XX"))

    def test_short_utf16_bytes(self):
        view = Registry.RegMultiSZView.from_bytes(utf16("a\0"))
        self.assert_members(view, ["a"])
        self.assertEqual(view.terminator.kind, "single_null")
        self.assertEqual(view.end_marker_unit, None)
        self.assertEqual(view.raw, b"a\x00\x00\x00")

    def test_missing_bytes_are_not_empty_string(self):
        raw = utf16("a\0b\0\0")[:6]
        view = Registry.RegMultiSZView.from_bytes(raw, declared_length=10)
        self.assertEqual(view.available_length, 6)
        self.assertEqual(view.missing_bytes, 4)
        self.assertEqual(view.missing_ranges, [(6, 10)])
        self.assertFalse(view.complete)
        self.assertFalse(view.is_empty)
        self.assertTrue(view.is_missing)

        empty = Registry.RegMultiSZView.from_bytes(b"", declared_length=0)
        self.assertEqual(empty.missing_bytes, 0)
        self.assertTrue(empty.complete)
        self.assertTrue(empty.is_empty)
        self.assertFalse(empty.is_missing)
        self.assertEqual(empty.members, [])

        beyond = view.read(8, 4)
        self.assertEqual(beyond.raw, b"")
        self.assertEqual(beyond.missing_bytes, 4)
        self.assertEqual(beyond.missing_ranges, [(8, 12)])
        self.assertFalse(beyond.complete)

    def test_partial_read(self):
        view = Registry.RegMultiSZView.from_bytes(
            utf16("a\0b\0\0"), base_offset=0x1000)
        part = view.read(2, 4)
        self.assertEqual(part.raw, b"\x00\x00b\x00")
        self.assertEqual(part.base_offset, 0x1002)
        self.assertEqual(part.declared_length, 4)
        self.assertEqual(part.missing_bytes, 0)

    def test_small_cell_truncation_and_provenance(self):
        raw = utf16("a\0b")
        vk = make_vk_record(raw, declared_length=16)
        read = vk.raw_data_slice()
        self.assertEqual(read.data, raw)
        self.assertEqual(read.missing_bytes, 10)
        self.assertEqual(read.missing_ranges, [(6, 16)])
        self.assertEqual(read.base_offset, 0x204)

        view = vk.multi_sz_view()
        self.assert_members(view, ["a", "b"])
        self.assertFalse(view.members[1].terminated)
        self.assertEqual(view.missing_bytes, 10)
        self.assertEqual(view.members[0].absolute_start, 0x204)
        self.assertEqual(view.members[1].absolute_start, 0x208)
        self.assertEqual(view.members[0].source_ranges,
                         [{"offset": 0, "length": 2,
                           "absolute_offset": 0x204}])

    def test_inline_short_value(self):
        raw = utf16("a\0")
        vk = make_vk_record(raw, declared_length=len(raw), inline=True)
        self.assertEqual(vk.raw_data(), raw)
        self.assertEqual(vk.raw_data_slice().missing_bytes, 0)
        view = vk.multi_sz_view()
        self.assert_members(view, ["a"])
        self.assertEqual(view.available_length, 4)

    def test_odd_value_can_still_be_looked_up_and_viewed(self):
        raw = utf16("a\0") + b"\xff"
        vk = make_vk_record(raw, declared_length=len(raw))
        value = Registry.RegistryValue(vk)
        view = value.multi_sz_view()
        self.assert_members(view, ["a"])
        self.assertEqual(view.odd_byte, 0xFF)
        # The legacy API may fail to decode the odd byte, but that is a
        # decoding error, not RegistryValueNotFoundException.
        with self.assertRaises(UnicodeDecodeError):
            value.value()
        self.assertFalse(issubclass(Registry.RegistryValueNotFoundException,
                                    UnicodeDecodeError))

    def test_export_import_round_trip(self):
        cases = [
            utf16("a\0b\0\0"),
            utf16("a\0\0b\0\0"),
            utf16("a\0\0") + b"\xff",
            utf16("\0\0"),
        ]
        for raw in cases:
            view = Registry.RegMultiSZView.from_bytes(raw, base_offset=0x300)
            exported = view.to_dict()
            restored = Registry.RegMultiSZView.from_json(json.dumps(exported))
            self.assertEqual(restored.raw, view.raw)
            self.assertEqual(restored.to_dict(), exported)
            self.assertEqual([str(m) for m in restored.members],
                             [str(m) for m in view.members])
            self.assertEqual([m.start for m in restored.members],
                             [m.start for m in view.members])
            self.assertEqual([m.absolute_start for m in restored.members],
                             [m.absolute_start for m in view.members])
            self.assertEqual(restored.terminator.kind, view.terminator.kind)
            self.assertEqual(restored.trailing_bytes, view.trailing_bytes)
            self.assertEqual(restored.odd_byte, view.odd_byte)

    def test_legacy_value_api_remains_a_list(self):
        vk = make_vk_record(utf16("a\0b\0\0"))
        self.assertEqual(vk.data(), ["a", "b", "", ""])
        self.assertEqual(vk.multi_sz_view().value(), ["a", "b"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
