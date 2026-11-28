import os
import struct
import sys
import tempfile

from macholib import mach_o, ranges
from macholib.MachO import MachO

if sys.version_info[:2] <= (2, 6):
    import unittest2 as unittest
else:
    import unittest


MH_EXECUTE = 0x2
CPU_TYPE_ARM64 = 0x0100000C

VM_TEXT = 0x100000000
VM_DATA = 0x100001000


def _cstring(value, length=16):
    if not isinstance(value, bytes):
        value = value.encode("ascii")
    return value[:length].ljust(length, b"\x00")


def _pack_section(
    sectname,
    segname,
    addr,
    size,
    offset,
    flags=mach_o.S_REGULAR,
):
    return struct.pack(
        ">16s16sQQIIIIIIII",
        _cstring(sectname),
        _cstring(segname),
        addr,
        size,
        offset,
        0,
        0,
        0,
        flags,
        0,
        0,
        0,
    )


def _pack_segment(
    segname,
    vmaddr,
    vmsize,
    fileoff,
    filesize,
    sections=(),
):
    sections = list(sections)
    command_size = 8 + 64 + (80 * len(sections))
    load_command = struct.pack(">II", mach_o.LC_SEGMENT_64, command_size)
    segment = struct.pack(
        ">16sQQQQiiII",
        _cstring(segname),
        vmaddr,
        vmsize,
        fileoff,
        filesize,
        7,
        5,
        len(sections),
        0,
    )
    return load_command + segment + b"".join(sections)


def _macho_blob(load_commands, size):
    header = struct.pack(
        ">IIIIIIII",
        mach_o.MH_MAGIC_64,
        CPU_TYPE_ARM64,
        0,
        MH_EXECUTE,
        len(load_commands),
        sum(len(item) for item in load_commands),
        0,
        0,
    )
    blob = header + b"".join(load_commands)
    if len(blob) > size:
        raise ValueError("test Mach-O header is larger than its slice")
    return blob + (b"\xab" * (size - len(blob)))


def _fat_blob(slices):
    count = len(slices)
    header = struct.pack(">II", mach_o.FAT_MAGIC, count)
    archs = []
    for slice_offset, slice_blob in slices:
        archs.append(
            struct.pack(">iiIII", CPU_TYPE_ARM64, 0, slice_offset, len(slice_blob), 12)
        )
    data = header + b"".join(archs)
    for slice_offset, slice_blob in slices:
        if len(data) < slice_offset:
            data += b"\x00" * (slice_offset - len(data))
        data = data[:slice_offset] + slice_blob + data[slice_offset + len(slice_blob) :]
    return data


class RangeAccountingTest(unittest.TestCase):
    def _write(self, data):
        fd, path = tempfile.mkstemp(prefix="macholib-ranges-", suffix=".bin")
        with os.fdopen(fd, "wb") as fp:
            fp.write(data)
        self.addCleanup(os.unlink, path)
        return path

    def _standard_blob(
        self,
        extra_data_sections=(),
        size=0x1800,
        bss_size=0x800,
        data_filesize=0x800,
    ):
        text_section = _pack_section("__text", "__TEXT", VM_TEXT + 0x200, 0x100, 0x200)
        data_sections = [
            _pack_section("__data", "__DATA", VM_DATA, 0x400, 0x1000)
        ] + list(extra_data_sections)
        if bss_size:
            data_sections.append(
                _pack_section(
                    "__bss",
                    "__DATA",
                    VM_DATA + 0x800,
                    bss_size,
                    0,
                    mach_o.S_ZEROFILL,
                )
            )
        commands = [
            _pack_segment("__TEXT", VM_TEXT, 0x1000, 0, 0x1000, [text_section]),
            _pack_segment(
                "__DATA", VM_DATA, 0x1000, 0x1000, data_filesize, data_sections
            ),
        ]
        return _macho_blob(commands, size)

    def test_readable_and_zero_fill_are_separated(self):
        path = self._write(self._standard_blob())
        ledger = ranges.account_file(path)

        readable = ledger.lookup(0x1200, ranges.FILE_SPACE)
        self.assertTrue(readable)
        self.assertTrue(all(item.kind == ranges.READABLE for item in readable))
        self.assertIn(
            "__data", [ev.sectname for item in readable for ev in item.evidence]
        )

        zero = ledger.lookup(VM_DATA + 0x900, ranges.VM_SPACE)
        self.assertTrue(zero)
        self.assertTrue(all(item.kind == ranges.ZERO_FILL for item in zero))
        self.assertIn("__bss", [ev.sectname for item in zero for ev in item.evidence])

        report = ledger.report(0x1A00, ranges.FILE_SPACE)
        self.assertEqual(report["conclusion"], ranges.ZERO_FILL)
        self.assertTrue(report["matches"])
        self.assertTrue(any(item["synthetic"] for item in report["matches"]))
        self.assertIn(
            "__bss",
            [
                evidence.get("sectname")
                for item in report["matches"]
                for evidence in item["evidence"]
            ],
        )

    def test_section_crossing_into_zero_fill_is_contradictory(self):
        bad = _pack_section("__bad", "__DATA", VM_DATA + 0x800, 0x400, 0x1400)
        path = self._write(self._standard_blob(extra_data_sections=[bad], bss_size=0))
        ledger = ranges.account_file(path)

        vm_report = ledger.report(VM_DATA + 0x900, ranges.VM_SPACE)
        self.assertEqual(vm_report["conclusion"], ranges.CONTRADICTION)
        self.assertTrue(
            any(
                evidence["role"] == "conflict"
                for item in vm_report["matches"]
                for evidence in item["evidence"]
            )
        )

        file_report = ledger.report(0x1500, ranges.FILE_SPACE)
        self.assertEqual(file_report["conclusion"], ranges.CONTRADICTION)

    def test_truncated_section_keeps_loader_evidence(self):
        out = _pack_section("__out", "__DATA", VM_DATA + 0x1000, 0x100, 0x1800)
        path = self._write(self._standard_blob(extra_data_sections=[out]))
        ledger = ranges.account_file(path)

        report = ledger.report(0x1850, ranges.FILE_SPACE)
        self.assertEqual(report["conclusion"], ranges.CONTRADICTION)
        declared = [
            evidence.get("declared", {})
            for item in report["matches"]
            for evidence in item["evidence"]
        ]
        self.assertTrue(any(item.get("loaded_bytes") == 0 for item in declared))
        self.assertTrue(any(item.get("truncated") is True for item in declared))

    def test_fat_slices_keep_their_source(self):
        slice_blob = self._standard_blob()
        fat = _fat_blob([(0x1000, slice_blob), (0x3000, slice_blob)])
        path = self._write(fat)
        ledger = ranges.account_file(path)

        self.assertEqual(len(ledger.slices), 2)
        vm_report = ledger.report(VM_DATA + 0x100, ranges.VM_SPACE)
        self.assertEqual(len(vm_report["matches"]), 2)
        self.assertEqual(
            sorted(
                evidence["slice_index"]
                for item in vm_report["matches"]
                for evidence in item["evidence"]
                if evidence["role"].startswith("segment")
            ),
            [0, 1],
        )
        self.assertEqual(
            ledger.report(VM_DATA + 0x100, ranges.VM_SPACE, slice_index=0)[
                "conclusion"
            ],
            ranges.READABLE,
        )
        self.assertEqual(
            ledger.report(VM_DATA + 0x100, ranges.VM_SPACE, slice_index=1)[
                "conclusion"
            ],
            ranges.READABLE,
        )

        file_report = ledger.report(0x4200, ranges.FILE_SPACE)
        self.assertTrue(file_report["matches"])
        self.assertEqual(
            sorted(
                set(
                    evidence["slice_index"]
                    for item in file_report["matches"]
                    for evidence in item["evidence"]
                )
            ),
            [1],
        )

        macho = MachO(path)
        combined = ranges.RangeLedger.combine(
            [
                ranges.account_header(macho.headers[0], index=0),
                ranges.account_header(macho.headers[1], index=1),
            ]
        )
        self.assertEqual(len(combined.slices), 2)
        self.assertEqual(len(combined.lookup(VM_DATA + 0x100, ranges.VM_SPACE)), 2)

    def test_zero_fill_section_variants_are_not_read_from_file(self):
        gb_zero = _pack_section(
            "__gb", "__DATA", VM_DATA + 0xC00, 0x100, 0, mach_o.S_GB_ZEROFILL
        )
        literal = _pack_section(
            "__lit", "__DATA", VM_DATA + 0x400, 0x10, 0x1400, mach_o.S_4BYTE_LITERALS
        )
        path = self._write(
            self._standard_blob(extra_data_sections=[gb_zero, literal], bss_size=0x400)
        )
        ledger = ranges.account_file(path)

        macho = MachO(path)
        loaded = {}
        for _lc, _cmd, data in macho.headers[0].commands:
            if isinstance(data, list):
                for section in data:
                    loaded[section.sectname.rstrip(b"\x00")] = section.section_data
        self.assertEqual(len(loaded[b"__lit"]), 0x10)
        self.assertEqual(loaded[b"__gb"], b"")

        zero_hits = ledger.lookup(VM_DATA + 0xC50, ranges.VM_SPACE)
        self.assertTrue(any(item.kind == ranges.ZERO_FILL for item in zero_hits))
        self.assertIn(
            "__gb", [ev.sectname for item in zero_hits for ev in item.evidence]
        )

        literal_hits = ledger.lookup(0x1400, ranges.FILE_SPACE)
        self.assertTrue(any(item.kind == ranges.READABLE for item in literal_hits))
        self.assertIn(
            "__lit", [ev.sectname for item in literal_hits for ev in item.evidence]
        )

    def test_zero_fill_section_can_override_file_backed_padding(self):
        path = self._write(
            self._standard_blob(size=0x2000, bss_size=0x10, data_filesize=0x1000)
        )
        ledger = ranges.account_file(path)

        vm_hits = ledger.lookup(VM_DATA + 0x808, ranges.VM_SPACE)
        self.assertTrue(vm_hits)
        self.assertTrue(all(item.kind == ranges.ZERO_FILL for item in vm_hits))

        file_hits = ledger.lookup(0x1808, ranges.FILE_SPACE)
        self.assertTrue(file_hits)
        self.assertTrue(all(item.kind == ranges.READABLE for item in file_hits))

    def test_unclaimed_offset_still_has_nearby_evidence(self):
        path = self._write(self._standard_blob())
        ledger = ranges.account_file(path)
        report = ledger.report(VM_DATA + 0xFFF, ranges.VM_SPACE)
        self.assertEqual(report["conclusion"], ranges.ZERO_FILL)

        report = ledger.report(0x800000000, ranges.FILE_SPACE)
        self.assertEqual(report["conclusion"], "unclaimed")
        self.assertTrue(report["nearby"])
        self.assertTrue(report["evidence"])


if __name__ == "__main__":
    unittest.main()
