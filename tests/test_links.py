"""Tests for restricted OLE2 external-link inspection."""

from __future__ import print_function

import binascii
import struct
import unittest

import olefile
from olefile.links import (
    CLSID_OLE2LINK, CLSID_FILE_MONIKER, CLSID_COMPOSITE_MONIKER,
    CLSID_URL_MONIKER,
)


ENDOFCHAIN = 0xFFFFFFFE
FREESECT = 0xFFFFFFFF
NOSTREAM = 0xFFFFFFFF
FATSECT = 0xFFFFFFFD


def _guid(value):
    value = value.replace("{", "").replace("}", "")
    first, second, third, fourth, fifth = value.split("-")
    tail = binascii.unhexlify((fourth + fifth).encode("ascii"))
    return struct.pack("<IHH", int(first, 16), int(second, 16),
                       int(third, 16)) + tail


def _u32(value):
    return struct.pack("<I", value)


def _file_moniker(path):
    ansi = path.encode("cp1252") + b"\x00"
    wide = path.encode("utf-16le") + b"\x00\x00"
    body = (_guid(CLSID_FILE_MONIKER) + struct.pack("<II", 0, len(ansi)) +
            ansi + _u32(len(wide) // 2) + wide)
    return _u32(len(body)) + body


def _composite_moniker(children):
    body = (_guid(CLSID_COMPOSITE_MONIKER) + _u32(len(children)) +
            b"".join(children))
    return _u32(len(body)) + body


def _url_moniker(url):
    wide = url.encode("utf-16le") + b"\x00\x00"
    body = _guid(CLSID_URL_MONIKER) + _u32(len(wide) // 2) + wide
    return _u32(len(body)) + body


def _unknown_moniker(guid, payload=b"opaque"):
    body = _guid(guid) + payload
    return _u32(len(body)) + body


def _link_entry(monikers, link_clsid=CLSID_OLE2LINK):
    body = _guid(link_clsid) + _u32(len(monikers)) + b"".join(monikers)
    return _u32(len(body)) + body


def _file_moniker_inclusive_size(path):
    packet = _file_moniker(path)
    return _u32(len(packet)) + packet[4:]


def _link_entry_inclusive_size(monikers, link_clsid=CLSID_OLE2LINK):
    packet = _link_entry(monikers, link_clsid=link_clsid)
    return _u32(len(packet)) + packet[4:]


def _ole2link(entries, header_size=24, declared_count=None):
    if declared_count is None:
        declared_count = len(entries)
    header = _u32(header_size) + _guid(CLSID_OLE2LINK) + _u32(declared_count)
    if header_size > len(header):
        header += b"\x00" * (header_size - len(header))
    return header + b"".join(entries)


def _direntry(name, entry_type, child=NOSTREAM, left=NOSTREAM,
              right=NOSTREAM, start=ENDOFCHAIN, size=0):
    encoded = name.encode("utf-16le") + b"\x00\x00"
    entry = bytearray(128)
    entry[0:len(encoded)] = encoded
    struct.pack_into("<H", entry, 64, len(encoded))
    entry[66] = entry_type
    entry[67] = 1
    struct.pack_into("<III", entry, 68, left, right, child)
    struct.pack_into("<I", entry, 116, start)
    struct.pack_into("<Q", entry, 120, size)
    return bytes(entry)


def _cfb_with_link_stream(data):
    """Build a small CFB with ObjectPool/\x01Ole in the regular FAT.

    The stream is padded to 4096 bytes so it stays in the FAT rather than the
    mini stream; only the declared structures inside it are parsed by the
    auditor.
    """
    stream_size = 4096
    payload = data + b"\x00" * (stream_size - len(data))
    assert len(payload) == stream_size
    sectors = [payload[i:i + 512] for i in range(0, len(payload), 512)]
    first_data_sector = 2

    header = bytearray(512)
    header[0:8] = olefile.MAGIC
    struct.pack_into("<HHHHH", header, 24, 0x003E, 3, 0xFFFE, 9, 6)
    struct.pack_into("<IIIIIIIII", header, 40,
                     0, 1, 1, 0, 4096, ENDOFCHAIN, 0, ENDOFCHAIN, 0)
    struct.pack_into("<I", header, 76, 0)
    for offset in range(80, 512, 4):
        struct.pack_into("<I", header, offset, FREESECT)

    fat = [FREESECT] * 128
    fat[0] = FATSECT
    fat[1] = ENDOFCHAIN
    for index in range(len(sectors)):
        sector = first_data_sector + index
        fat[sector] = (sector + 1 if index < len(sectors) - 1
                       else ENDOFCHAIN)
    fat_sector = b"".join(_u32(value) for value in fat)

    directory = b"".join((
        _direntry("Root Entry", 5, child=1),
        _direntry("ObjectPool", 1, child=2),
        _direntry("\x01Ole", 2, start=first_data_sector, size=stream_size),
    ))
    directory += b"\x00" * (512 - len(directory))
    return bytes(header) + fat_sector + directory + b"".join(sectors)


class TestLinkAudit(unittest.TestCase):

    def test_file_composite_order_relative_base_and_provenance(self):
        base = "C:\\incoming\\"
        relative = "..\\payload.xlsx"
        first = _file_moniker(base)
        second = _file_moniker(relative)
        composite = _composite_moniker((first, second))
        entry = _link_entry((composite,))
        audit = olefile.inspect_links(_cfb_with_link_stream(
            _ole2link((entry,))))

        self.assertTrue(audit.complete)
        self.assertEqual(audit.status, "linked")
        self.assertEqual(len(audit.links), 1)
        link = audit.links[0]
        self.assertEqual(link.kind, "file")
        self.assertEqual(link.target, "C:\\incoming\\..\\payload.xlsx")
        self.assertEqual(link.relative_base, base)
        self.assertTrue(link.is_relative)
        self.assertEqual([m.target for m in link.monikers[0].components],
                         [base, relative])
        # The exact serialized target bytes are retained, without the outer
        # OLE2Link size prefix.
        self.assertEqual(link.raw_target, composite[4:])
        self.assertEqual(link.source.offset, 24)
        self.assertEqual(link.source.length, len(entry))
        self.assertEqual(link.storage_path, "ObjectPool")
        self.assertEqual(link.stream_path, ("ObjectPool", "\x01Ole"))
        self.assertEqual(link.stream_paths, (("ObjectPool", "\x01Ole"),))
        self.assertEqual(link.provenance[0].offset, 24)
        self.assertTrue(all(span.stream_path == "ObjectPool/\x01Ole"
                            for span in link.provenance))

    def test_url_moniker_is_network_target(self):
        url = "https://example.invalid/dep.xlsx"
        audit = olefile.inspect_links(_cfb_with_link_stream(
            _ole2link((_link_entry((_url_moniker(url),)),))))
        self.assertEqual(audit.status, "linked")
        self.assertEqual(audit.links[0].kind, "network")
        self.assertEqual(audit.links[0].target, url)
        self.assertFalse(audit.links[0].is_relative)

    def test_unknown_moniker_remains_an_external_dependency(self):
        raw_unknown = _unknown_moniker(
            "11111111-2222-3333-4444-555555555555", b"not-a-known-class")
        audit = olefile.inspect_links(_cfb_with_link_stream(
            _ole2link((_link_entry((raw_unknown,)),))))
        self.assertTrue(audit.has_external_links)
        self.assertTrue(audit.needs_review)
        link = audit.links[0]
        self.assertEqual(link.kind, "unknown")
        self.assertTrue(link.monikers[0].payload_unparsed)
        self.assertEqual(link.raw_target, raw_unknown[4:])
        self.assertEqual(link.monikers[0].issues[0].code,
                         "unknown_moniker_class")
        self.assertEqual(link.source.offset, 24)
        self.assertTrue(any(issue.code == "unknown_moniker_class"
                            for issue in audit.issues))

    def test_unknown_composite_component_is_not_discarded(self):
        unknown = _unknown_moniker(
            "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE", b"opaque-component")
        composite = _composite_moniker((
            _file_moniker("C:\\base\\"), unknown))
        audit = olefile.inspect_links(_cfb_with_link_stream(
            _ole2link((_link_entry((composite,)),))))
        self.assertFalse(audit.complete)
        self.assertEqual(audit.status, "incomplete")
        self.assertTrue(audit.needs_review)
        self.assertEqual(audit.links[0].kind, "file")
        self.assertEqual(len(audit.links[0].monikers[0].components), 2)
        self.assertEqual(audit.links[0].monikers[0].components[1].kind,
                         "unknown")
        self.assertTrue(any(issue.code == "unknown_moniker_class"
                            for issue in audit.issues))

    def test_corrupt_moniker_size_is_not_clean(self):
        entry = _link_entry((_file_moniker("C:\\dep.xlsx"),))
        stream = bytearray(_ole2link((entry,)))
        moniker_size_offset = 24 + 4 + 16 + 4
        struct.pack_into("<I", stream, moniker_size_offset, 0xFFFFFF00)
        audit = olefile.inspect_links(_cfb_with_link_stream(bytes(stream)))

        self.assertFalse(audit.complete)
        self.assertTrue(audit.has_unresolved)
        self.assertEqual(audit.status, "incomplete")
        self.assertTrue(audit.has_external_links)
        self.assertTrue(any(issue.code in ("truncated_moniker",
                                           "invalid_moniker")
                            for issue in audit.issues))
        self.assertTrue(audit.links[0].raw_target)

    def test_inclusive_size_fields_and_padded_header(self):
        target = _file_moniker_inclusive_size("C:\\dep.xlsx")
        entry = _link_entry_inclusive_size((target,))
        audit = olefile.inspect_links(_cfb_with_link_stream(
            _ole2link((entry,), header_size=28)))
        self.assertTrue(audit.complete)
        self.assertEqual(audit.links[0].kind, "file")
        self.assertEqual(audit.links[0].target, "C:\\dep.xlsx")

    def test_top_level_moniker_order_is_preserved(self):
        first = _file_moniker("C:\\first.xlsx")
        second = _file_moniker("C:\\second.xlsx")
        audit = olefile.inspect_links(_cfb_with_link_stream(
            _ole2link((_link_entry((first, second)),))))
        link = audit.links[0]
        self.assertEqual([m.target for m in link.monikers],
                         ["C:\\first.xlsx", "C:\\second.xlsx"])
        self.assertEqual(link.target, "C:\\first.xlsx!C:\\second.xlsx")

    def test_missing_declared_link_is_incomplete(self):
        entry = _link_entry((_file_moniker("C:\\dep.xlsx"),))
        audit = olefile.inspect_links(_cfb_with_link_stream(
            _ole2link((entry,), declared_count=2)))
        self.assertFalse(audit.complete)
        self.assertEqual(audit.status, "incomplete")
        self.assertTrue(any(issue.code == "truncated_link"
                            for issue in audit.issues))

    def test_invalid_header_is_incomplete(self):
        stream = bytearray(_ole2link(()))
        struct.pack_into("<I", stream, 0, 0x7FFFFFFF)
        audit = olefile.inspect_links(_cfb_with_link_stream(bytes(stream)))
        self.assertFalse(audit.complete)
        self.assertTrue(audit.has_unresolved)
        self.assertTrue(any(issue.code == "invalid_ole_link_header"
                            for issue in audit.issues))

    def test_document_without_link_stream_is_clean(self):
        audit = olefile.inspect_links("tests/images/test-ole-file.doc")
        self.assertTrue(audit.complete)
        self.assertFalse(audit.has_external_links)
        self.assertEqual(audit.status, "clean")

    def test_link_is_reported_without_any_macro_stream(self):
        compound = _cfb_with_link_stream(_ole2link((
            _link_entry((_file_moniker("C:\\dep.xlsx"),)),)))
        with olefile.OleFileIO(compound) as ole:
            self.assertFalse(ole.exists("macros/vba"))
            audit = ole.inspect_links()
        self.assertEqual(audit.status, "linked")
        self.assertEqual(audit.links[0].target, "C:\\dep.xlsx")


if __name__ == "__main__":
    unittest.main()
