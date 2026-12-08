import io
import json
import os
import struct
import tempfile
import tracemalloc
import unittest
import zlib
from pathlib import Path

from elftools.elf.elffile import ELFFile
from elftools.elf.partial_archive import (
    STATUS_ERROR,
    STATUS_UNSUPPORTED,
    inspect_symbol_archive,
)


UNITTEST_DIR = Path(__file__).resolve().parent / "testfiles_for_unittests"
LARGE_DEBUG_SIZE = 8 * 1024 * 1024
MEMORY_LIMIT = 2 * 1024 * 1024


class HoleStream(io.BytesIO):
    """Bytes stream with deterministic tail gaps and read-span accounting."""

    def __init__(self, data: bytes, holes: tuple[tuple[int, int], ...] = ()) -> None:
        super().__init__(data)
        self.holes = holes
        self.spans: list[tuple[int, int]] = []

    def read(self, size: int = -1) -> bytes:  # type: ignore[override]
        start = self.tell()
        if size is None or size < 0:
            size = len(self.getvalue()) - start
        end = start + size
        for hole_start, hole_end in self.holes:
            if hole_start <= start < hole_end:
                end = start
                break
            if start < hole_start < end:
                end = hole_start
                break
        data = super().read(max(0, end - start))
        self.spans.append((start, len(data)))
        return data


def build_large_debug_elf() -> tuple[bytes, dict[str, int]]:
    """Build a minimal ELF with an 8 MiB declared zlib .debug_info CU."""
    debug_header = (
        struct.pack("<I", LARGE_DEBUG_SIZE - 4)
        + struct.pack("<H", 4)
        + struct.pack("<I", 0)
        + struct.pack("<B", 8)
    )
    decompressed = debug_header + b"\0" * (LARGE_DEBUG_SIZE - len(debug_header))
    compressed = zlib.compress(decompressed, level=6)
    compression_header = struct.pack("<IIQQ", 1, 0, LARGE_DEBUG_SIZE, 1)
    debug_data = compression_header + compressed

    shstrtab = b"\0"
    text_name = len(shstrtab)
    shstrtab += b".text\0"
    debug_name = len(shstrtab)
    shstrtab += b".debug_info\0"
    shstr_name = len(shstrtab)
    shstrtab += b".shstrtab\0"

    text_offset = 64
    debug_offset = (text_offset + 1 + 7) // 8 * 8
    shstr_offset = debug_offset + len(debug_data)
    shoff = (shstr_offset + len(shstrtab) + 7) // 8 * 8

    elf_header = struct.pack(
        "<16sHHIQQQIHHHHHH",
        b"\x7fELF" + bytes((2, 1, 1, 0)) + b"\0" * 8,
        1,
        62,
        1,
        0,
        0,
        shoff,
        0,
        64,
        0,
        0,
        64,
        4,
        3,
    )

    def section_header(
        name: int,
        section_type: int,
        flags: int,
        offset: int,
        size: int,
        link: int = 0,
        info: int = 0,
        alignment: int = 1,
    ) -> bytes:
        return struct.pack(
            "<IIQQQQIIQQ",
            name,
            section_type,
            flags,
            0,
            offset,
            size,
            link,
            info,
            alignment,
            0,
        )

    headers = b"".join(
        (
            bytes(64),
            section_header(text_name, 1, 0x4, text_offset, 1),
            section_header(debug_name, 1, 0x800, debug_offset, len(debug_data)),
            section_header(shstr_name, 3, 0, shstr_offset, len(shstrtab)),
        )
    )

    blob = bytearray(shoff + len(headers))
    blob[0:len(elf_header)] = elf_header
    blob[text_offset] = 0xC3
    blob[debug_offset : debug_offset + len(debug_data)] = debug_data
    blob[shstr_offset : shstr_offset + len(shstrtab)] = shstrtab
    blob[shoff : shoff + len(headers)] = headers

    payload_offset = debug_offset + len(compression_header)
    payload_size = len(compressed)
    layout = {
        "debug_offset": debug_offset,
        "debug_size": len(debug_data),
        "payload_offset": payload_offset,
        "payload_size": payload_size,
        "payload_end": payload_offset + payload_size,
        "hole_start": payload_offset + payload_size - 9,
        "hole_end": payload_offset + payload_size,
    }
    return bytes(blob), layout


class TestPartialSymbolArchive(unittest.TestCase):
    def test_official_compressed_tail_is_localized_and_other_parts_remain(self) -> None:
        bits = (UNITTEST_DIR / "compressed_64.o").read_bytes()
        with ELFFile(io.BytesIO(bits)) as reference:
            debug_section = reference.get_section_by_name(".debug_info")
            section_offset = int(debug_section["sh_offset"])
            section_size = int(debug_section["sh_size"])

        hole = (section_offset + section_size - 9, section_offset + section_size)
        stream = HoleStream(bits, (hole,))
        report = inspect_symbol_archive(stream, include_full_dwarf=False)

        self.assertEqual(report.status, "partial")
        self.assertFalse(report.complete)

        debug = report.section(".debug_info")
        self.assertIsNotNone(debug)
        assert debug is not None
        self.assertEqual(debug.status, "partial")
        self.assertEqual(debug.kind, "elf-zlib")
        self.assertEqual(
            debug.missing_ranges,
            [{"offset": hole[0], "size": 9, "end": hole[1]}],
        )
        self.assertEqual(debug.observed_bytes, debug.payload_range["size"] - 9)
        self.assertEqual(debug.verified_decompressed_bytes, 802)
        self.assertEqual(len(debug.compile_units), 1)
        cu = debug.compile_units[0]
        self.assertEqual(cu.offset, 0)
        self.assertEqual(cu.declared_size, 807)
        self.assertEqual(cu.available_end, 802)
        self.assertEqual(cu.missing_bytes, 5)
        self.assertEqual(cu.status, "partial")

        text = report.section(".text")
        self.assertIsNotNone(text)
        assert text is not None
        self.assertEqual(text.status, "complete")
        self.assertEqual(text.observed_bytes, 40)
        self.assertIsNotNone(text.sha256)

        for name in (".debug_abbrev", ".debug_line", ".debug_str", ".symtab"):
            section = report.section(name)
            self.assertIsNotNone(section, name)
            assert section is not None
            self.assertEqual(section.status, "complete", name)
            self.assertEqual(section.missing_ranges, [], name)

        self.assertIn(
            {"name": "foo", "value": 0, "size": 40, "section": "1", "table": ".symtab"},
            report.symbol_functions,
        )
        codes = {issue.code for issue in report.issues}
        self.assertIn("SECTION_PARTIAL_DATA", codes)
        self.assertIn("COMPILE_UNIT_PARTIAL", codes)
        json.dumps(report.to_dict(), ensure_ascii=False)

        payload_start = section_offset + 24
        payload_end = section_offset + section_size
        intervals = []
        for start, size in stream.spans:
            if size <= 0 or start >= payload_end or start + size <= payload_start:
                continue
            intervals.append((max(start, payload_start), min(start + size, payload_end)))
        intervals.sort()
        for previous, current in zip(intervals, intervals[1:]):
            self.assertLessEqual(previous[1], current[0])
        self.assertEqual(sum(end - start for start, end in intervals), debug.observed_bytes)

    def test_complete_source_recovers_original_compilation_unit(self) -> None:
        report = inspect_symbol_archive(
            str(UNITTEST_DIR / "compressed_64.o"),
            include_full_dwarf=True,
        )
        self.assertEqual(report.status, "complete")
        self.assertTrue(report.complete)
        self.assertEqual(len(report.compilation_units), 1)
        cu = report.compilation_units[0]
        self.assertEqual(cu.offset, 0)
        self.assertEqual(cu.name, "compressed.c")
        self.assertIn("compressed.c", cu.source_files)
        self.assertIn("stdio.h", cu.source_files)
        self.assertTrue(any(item["name"] == "foo" for item in report.symbol_functions))

    def test_compression_metadata_failures_remain_section_scoped(self) -> None:
        cases = (
            ("compressed_bad_size.o", "SECTION_INSPECTION_FAILED", STATUS_ERROR),
            ("compressed_unknown_type.o", "SECTION_COMPRESSION_UNSUPPORTED", STATUS_UNSUPPORTED),
        )
        for filename, issue_code, section_status in cases:
            with self.subTest(filename=filename):
                report = inspect_symbol_archive(
                    str(UNITTEST_DIR / filename),
                    include_full_dwarf=False,
                )
                debug = report.section(".debug_info")
                self.assertIsNotNone(debug)
                assert debug is not None
                self.assertEqual(debug.status, section_status)
                self.assertFalse(report.complete)
                self.assertTrue(
                    any(
                        issue.code == issue_code and issue.section == ".debug_info"
                        for issue in report.issues
                    )
                )

    def test_large_compressed_tail_has_bounded_memory_and_single_pass(self) -> None:
        blob, layout = build_large_debug_elf()
        stream = HoleStream(
            blob,
            ((layout["hole_start"], layout["hole_end"]),),
        )

        tracemalloc.start(25)
        try:
            report = inspect_symbol_archive(
                stream,
                chunk_size=32 * 1024,
                include_full_dwarf=False,
            )
            _, peak_memory = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()

        self.assertLessEqual(peak_memory, MEMORY_LIMIT, peak_memory)
        self.assertEqual(report.status, "partial")
        debug = report.section(".debug_info")
        self.assertIsNotNone(debug)
        assert debug is not None
        self.assertEqual(debug.status, "partial")
        self.assertEqual(
            debug.missing_ranges,
            [
                {
                    "offset": layout["hole_start"],
                    "size": 9,
                    "end": layout["hole_end"],
                }
            ],
        )
        self.assertEqual(debug.decompressed_size, LARGE_DEBUG_SIZE)
        self.assertLess(debug.verified_decompressed_bytes, LARGE_DEBUG_SIZE)
        self.assertEqual(debug.observed_bytes, layout["payload_size"] - 9)
        self.assertEqual(len(debug.compile_units), 1)
        self.assertEqual(debug.compile_units[0].declared_size, LARGE_DEBUG_SIZE)
        self.assertEqual(debug.compile_units[0].status, "partial")

        text = report.section(".text")
        self.assertIsNotNone(text)
        assert text is not None
        self.assertEqual(text.status, "complete")

        intervals = []
        for start, size in stream.spans:
            if size <= 0:
                continue
            end = start + size
            if start >= layout["payload_end"] or end <= layout["payload_offset"]:
                continue
            intervals.append(
                (
                    max(start, layout["payload_offset"]),
                    min(end, layout["payload_end"]),
                )
            )
        intervals.sort()
        for previous, current in zip(intervals, intervals[1:]):
            self.assertLessEqual(previous[1], current[0])
        self.assertEqual(
            sum(end - start for start, end in intervals),
            layout["payload_size"] - 9,
        )

        with tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR")) as temporary_directory:
            repaired_path = Path(temporary_directory) / "repaired.elf"
            repaired_path.write_bytes(blob)
            repaired = inspect_symbol_archive(str(repaired_path), include_full_dwarf=True)

        self.assertEqual(repaired.status, "complete")
        self.assertTrue(repaired.complete)
        self.assertEqual(len(repaired.compilation_units), 1)
        self.assertEqual(repaired.compilation_units[0].offset, 0)
        self.assertEqual(repaired.compilation_units[0].declared_size, LARGE_DEBUG_SIZE)
        self.assertEqual(repaired.compilation_units[0].status, "complete")


if __name__ == "__main__":
    unittest.main()
