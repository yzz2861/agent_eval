"""Itemized inspection for symbol archives with incomplete sections.

The ordinary DWARF reader needs a complete, seekable decompressed section.
This module keeps the useful evidence from an ELF archive separate: code
sections and load ranges are reported independently, each debug section has
its own status and file interval, and a truncated compressed section is
scanned in bounded chunks instead of retaining its decompressed payload.
"""

from __future__ import annotations

import hashlib
import struct
import zlib
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any, NamedTuple

from ..common.utils import struct_parse
from .constants import SH_FLAGS
from .elffile import ELFFile

if TYPE_CHECKING:
    from collections.abc import IO


DEFAULT_CHUNK_SIZE = 32 * 1024

STATUS_COMPLETE = "complete"
STATUS_PARTIAL = "partial"
STATUS_MISSING = "missing"
STATUS_ERROR = "error"
STATUS_HEADER = "header_verified"
STATUS_UNSUPPORTED = "unsupported"

DEBUG_NAME_PREFIXES = (".debug_", ".zdebug_")
EXTRA_VERIFY_NAMES = {".eh_frame"}


class FileRange(NamedTuple):
    offset: int
    size: int

    @property
    def end(self) -> int:
        return self.offset + self.size

    def to_dict(self) -> dict[str, int]:
        return {"offset": self.offset, "size": self.size, "end": self.end}


@dataclass
class Issue:
    code: str
    message: str
    severity: str = "error"
    section: str | None = None
    file_range: dict[str, int] | None = None
    expected: int | None = None
    actual: int | None = None
    reason: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class CompilationUnitReport:
    offset: int
    declared_size: int
    end: int
    status: str
    version: int | None = None
    dwarf_format: int | None = None
    address_size: int | None = None
    abbrev_offset: int | None = None
    available_end: int | None = None
    missing_bytes: int = 0
    name: str | None = None
    source_files: list[str] = field(default_factory=list)
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class SectionReport:
    name: str
    index: int | None
    sh_type: str | int
    offset: int | None
    size: int
    address: int = 0
    flags: int = 0
    status: str = STATUS_HEADER
    kind: str = "section"
    file_range: dict[str, int] | None = None
    payload_range: dict[str, int] | None = None
    expected_bytes: int | None = None
    observed_bytes: int = 0
    missing_ranges: list[dict[str, int]] = field(default_factory=list)
    decompressed_size: int | None = None
    verified_decompressed_bytes: int = 0
    compression_type: str | int | None = None
    compression_header_size: int | None = None
    sha256: str | None = None
    symbol_count: int | None = None
    read_calls: int = 0
    bytes_read: int = 0
    read_spans: list[dict[str, int]] = field(default_factory=list)
    error: dict[str, str] | None = None
    compile_units: list[CompilationUnitReport] = field(default_factory=list)
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class SegmentReport:
    index: int
    p_type: str | int
    offset: int
    filesz: int
    memsz: int
    vaddr: int
    flags: int
    status: str
    file_range: dict[str, int]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ArchiveReport:
    source: str | None
    file_size: int | None
    status: str
    complete: bool
    sections: list[SectionReport]
    segments: list[SegmentReport]
    compilation_units: list[CompilationUnitReport]
    symbol_functions: list[dict[str, Any]]
    issues: list[Issue]
    metrics: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    def section(self, name: str) -> SectionReport | None:
        return next((section for section in self.sections if section.name == name), None)


class CompressionInfo(NamedTuple):
    kind: str
    compression_type: str | int
    header_size: int
    payload_offset: int
    payload_size: int
    expected_size: int | None


class _SequentialReader:
    """Chunked source reader with contiguous-span accounting."""

    def __init__(
        self,
        stream: IO[bytes],
        chunk_size: int,
        expected_size: int | None = None,
        base_offset: int = 0,
    ) -> None:
        self.stream = stream
        self.chunk_size = chunk_size
        self.expected_size = expected_size
        self.base_offset = base_offset
        self.position = 0
        self.bytes_read = 0
        self.read_calls = 0
        self.spans: list[tuple[int, int]] = []
        self.hasher = hashlib.sha256()

    def read(self, size: int | None = -1) -> bytes:
        if size is None or size < 0:
            size = self.chunk_size
        if self.expected_size is not None:
            size = min(size, max(0, self.expected_size - self.bytes_read))
        if size == 0:
            return b""
        chunk = self.stream.read(size)
        if chunk is None:
            chunk = b""
        self.read_calls += 1
        before = self.position
        self.bytes_read += len(chunk)
        self.position += len(chunk)
        self.spans.append((self.base_offset + before, len(chunk)))
        if chunk:
            self.hasher.update(chunk)
        return chunk

    def read_exact(self, size: int) -> bytes:
        parts: list[bytes] = []
        remaining = size
        while remaining > 0:
            chunk = self.read(remaining)
            if not chunk:
                break
            parts.append(chunk)
            remaining -= len(chunk)
        return b"".join(parts)

    def skip(self, size: int) -> int:
        remaining = size
        while remaining > 0:
            chunk = self.read(min(self.chunk_size, remaining))
            if not chunk:
                break
            remaining -= len(chunk)
        return size - remaining

    def tell(self) -> int:
        return self.position

    def digest(self) -> str:
        return self.hasher.hexdigest()


class _BoundedZlibReader:
    """Forward-only zlib reader that never retains the decompressed stream."""

    def __init__(self, source: _SequentialReader, chunk_size: int) -> None:
        self.source = source
        self.chunk_size = chunk_size
        self.decompressor = zlib.decompressobj()
        self._buffer = bytearray()
        self._pending = b""
        self.consumed = 0
        self.produced = 0
        self.eof = False
        self.error: str | None = None

    def read(self, size: int | None = -1) -> bytes:
        if size is None or size < 0:
            size = self.chunk_size
        while len(self._buffer) < size and not self.eof:
            self._pump()
        data = bytes(self._buffer[:size])
        del self._buffer[: len(data)]
        self.consumed += len(data)
        return data

    def read_exact(self, size: int) -> bytes:
        parts: list[bytes] = []
        remaining = size
        while remaining > 0:
            chunk = self.read(remaining)
            if not chunk:
                break
            parts.append(chunk)
            remaining -= len(chunk)
        return b"".join(parts)

    def skip(self, size: int) -> int:
        remaining = size
        while remaining > 0:
            chunk = self.read(min(self.chunk_size, remaining))
            if not chunk:
                break
            remaining -= len(chunk)
        return size - remaining

    def tell(self) -> int:
        return self.consumed

    def _pump(self) -> None:
        if self._pending:
            self._decompress(self._pending)
            return
        chunk = self.source.read(self.chunk_size)
        if not chunk:
            self.eof = True
            return
        self._decompress(chunk)

    def _decompress(self, chunk: bytes) -> None:
        try:
            output = self.decompressor.decompress(chunk, self.chunk_size)
        except zlib.error as exc:
            self.error = f"{type(exc).__name__}: {exc}"
            self.eof = True
            return
        self._pending = self.decompressor.unconsumed_tail or b""
        if output:
            self._buffer.extend(output)
            self.produced += len(output)


def _range_dict(offset: int, size: int) -> dict[str, int]:
    return FileRange(offset, size).to_dict()


def _decode_text(value: bytes | str | None) -> str | None:
    if value is None:
        return None
    if isinstance(value, str):
        return value
    return value.decode("utf-8", errors="replace")


def _short_unit(offset: int, available_end: int, message: str) -> CompilationUnitReport:
    return CompilationUnitReport(
        offset=offset,
        declared_size=0,
        end=available_end,
        status=STATUS_PARTIAL,
        available_end=available_end,
        error=message,
    )


def _scan_compile_units(
    reader: _SequentialReader | _BoundedZlibReader,
    little_endian: bool,
) -> list[CompilationUnitReport]:
    endian = "<" if little_endian else ">"
    units: list[CompilationUnitReport] = []
    offset = 0

    while True:
        first = reader.read_exact(4)
        if not first:
            break
        if len(first) < 4:
            units.append(
                CompilationUnitReport(
                    offset=offset,
                    declared_size=0,
                    end=offset + len(first),
                    status=STATUS_PARTIAL,
                    available_end=reader.tell(),
                    missing_bytes=4 - len(first),
                    error="Short initial length field",
                )
            )
            break

        initial_length = struct.unpack(endian + "I", first)[0]
        header_start = offset
        dwarf_format = 32
        length_field_size = 4

        if initial_length == 0xFFFFFFFF:
            length_raw = reader.read_exact(8)
            if len(length_raw) < 8:
                units.append(_short_unit(offset, reader.tell(), "Short 64-bit unit length"))
                break
            unit_length = struct.unpack(endian + "Q", length_raw)[0]
            dwarf_format = 64
            length_field_size = 12
        else:
            unit_length = initial_length

        version_raw = reader.read_exact(2)
        if len(version_raw) < 2:
            units.append(_short_unit(offset, reader.tell(), "Short DWARF version"))
            break
        version = struct.unpack(endian + "H", version_raw)[0]

        address_size: int | None = None
        abbrev_offset: int | None = None
        offset_width = 8 if dwarf_format == 64 else 4

        if version >= 5:
            unit_type_raw = reader.read_exact(1)
            address_raw = reader.read_exact(1)
            if len(unit_type_raw) < 1 or len(address_raw) < 1:
                units.append(_short_unit(offset, reader.tell(), "Short DWARFv5 CU header"))
                break
            address_size = address_raw[0]
            abbrev_raw = reader.read_exact(offset_width)
        else:
            abbrev_raw = reader.read_exact(offset_width)
            address_raw = reader.read_exact(1)
            if len(abbrev_raw) < offset_width or len(address_raw) < 1:
                units.append(_short_unit(offset, reader.tell(), "Short DWARF CU header"))
                break
            address_size = address_raw[0]

        if len(abbrev_raw) == offset_width:
            abbrev_format = "Q" if offset_width == 8 else "I"
            abbrev_offset = struct.unpack(endian + abbrev_format, abbrev_raw)[0]

        header_end = reader.tell()
        declared_end = header_start + length_field_size + unit_length
        if declared_end < header_end:
            units.append(
                CompilationUnitReport(
                    offset=header_start,
                    declared_size=unit_length,
                    end=declared_end,
                    status=STATUS_ERROR,
                    version=version,
                    dwarf_format=dwarf_format,
                    address_size=address_size,
                    abbrev_offset=abbrev_offset,
                    available_end=header_end,
                    error="CU length ends before its header",
                )
            )
            break

        reader.skip(declared_end - header_end)
        available_end = reader.tell()
        missing_bytes = max(0, declared_end - available_end)
        reader_error = getattr(reader, "error", None)
        status = STATUS_COMPLETE if missing_bytes == 0 and reader_error is None else STATUS_PARTIAL
        units.append(
            CompilationUnitReport(
                offset=header_start,
                declared_size=length_field_size + unit_length,
                end=declared_end,
                status=status,
                version=version,
                dwarf_format=dwarf_format,
                address_size=address_size,
                abbrev_offset=abbrev_offset,
                available_end=available_end,
                missing_bytes=missing_bytes,
                error=reader_error,
            )
        )
        offset = available_end
        if status != STATUS_COMPLETE:
            break

    return units


def _read_at_most(stream: IO[bytes], offset: int, size: int) -> bytes:
    try:
        stream.seek(offset)
    except (OSError, ValueError):
        return b""
    chunk = stream.read(size)
    return chunk or b""


def _compression_info(
    elf: ELFFile,
    header: Any,
    name: str,
    report: SectionReport,
) -> CompressionInfo | None:
    offset = int(header["sh_offset"])
    size = int(header["sh_size"])
    flags = int(header["sh_flags"])

    if name.startswith(".zdebug_"):
        header_bytes = _read_at_most(elf.stream, offset, 12)
        if len(header_bytes) < 12 or header_bytes[:4] != b"ZLIB":
            report.status = STATUS_ERROR
            report.error = {"type": "CompressionError", "message": "Invalid GNU ZLIB debug header"}
            return None
        expected_size = struct.unpack(">Q", header_bytes[4:12])[0]
        report.kind = "gnu-zlib"
        report.compression_type = "ZLIB"
        report.compression_header_size = 12
        report.decompressed_size = expected_size
        return CompressionInfo("gnu-zlib", "ZLIB", 12, offset + 12, max(0, size - 12), expected_size)

    if flags & SH_FLAGS.SHF_COMPRESSED:
        header_size = int(elf.structs.Elf_Chdr.sizeof())
        try:
            compression_header = struct_parse(elf.structs.Elf_Chdr, elf.stream, stream_pos=offset)
        except Exception as exc:
            report.status = STATUS_ERROR
            report.error = {"type": type(exc).__name__, "message": str(exc)[:200]}
            return None

        compression_type = compression_header["ch_type"]
        if compression_type not in ("ELFCOMPRESS_ZLIB", 1):
            report.status = STATUS_UNSUPPORTED
            report.error = {
                "type": "ELFCompressionError",
                "message": f"Unknown compression type: {compression_type!r}",
            }
            return None

        expected_size = int(compression_header["ch_size"])
        report.kind = "elf-zlib"
        report.compression_type = compression_type
        report.compression_header_size = header_size
        report.decompressed_size = expected_size
        return CompressionInfo(
            "elf-zlib",
            compression_type,
            header_size,
            offset + header_size,
            max(0, size - header_size),
            expected_size,
        )

    return None


def _record_reader_metrics(report: SectionReport, reader: _SequentialReader) -> None:
    report.read_calls = reader.read_calls
    report.bytes_read = reader.bytes_read
    report.observed_bytes = reader.bytes_read
    report.sha256 = reader.digest()
    report.read_spans = [{"offset": offset, "size": size} for offset, size in reader.spans]


def _finish_range_report(report: SectionReport, reader: _SequentialReader) -> None:
    _record_reader_metrics(report, reader)
    if reader.bytes_read < report.size:
        gap_start = int(report.offset or 0) + reader.bytes_read
        gap_end = int(report.offset or 0) + report.size
        report.missing_ranges.append(_range_dict(gap_start, gap_end - gap_start))
        report.status = STATUS_PARTIAL
    elif report.status not in (STATUS_ERROR, STATUS_UNSUPPORTED):
        report.status = STATUS_COMPLETE


def _inspect_raw_section(
    elf: ELFFile,
    report: SectionReport,
    chunk_size: int,
    scan_cus: bool,
) -> None:
    offset = int(report.offset or 0)
    try:
        elf.stream.seek(offset)
    except (OSError, ValueError) as exc:
        report.status = STATUS_ERROR
        report.error = {"type": type(exc).__name__, "message": str(exc)}
        return

    reader = _SequentialReader(
        elf.stream,
        chunk_size,
        expected_size=report.size,
        base_offset=offset,
    )
    if scan_cus:
        report.compile_units = _scan_compile_units(reader, elf.little_endian)
    else:
        while reader.bytes_read < report.size:
            if not reader.read(chunk_size):
                break
    _finish_range_report(report, reader)
    report.verified_decompressed_bytes = reader.bytes_read


def _inspect_compressed_section(
    elf: ELFFile,
    report: SectionReport,
    info: CompressionInfo,
    chunk_size: int,
) -> None:
    try:
        elf.stream.seek(info.payload_offset)
    except (OSError, ValueError) as exc:
        report.status = STATUS_ERROR
        report.error = {"type": type(exc).__name__, "message": str(exc)}
        return

    source = _SequentialReader(
        elf.stream,
        chunk_size,
        expected_size=info.payload_size,
        base_offset=info.payload_offset,
    )
    reader = _BoundedZlibReader(source, chunk_size)
    if report.name in (".debug_info", ".zdebug_info"):
        report.compile_units = _scan_compile_units(reader, elf.little_endian)
    else:
        while True:
            chunk = reader.read(chunk_size)
            if not chunk:
                break

    report.verified_decompressed_bytes = reader.produced
    _record_reader_metrics(report, source)
    report.payload_range = _range_dict(info.payload_offset, info.payload_size)
    report.expected_bytes = info.payload_size

    if source.bytes_read < info.payload_size:
        gap_start = info.payload_offset + source.bytes_read
        gap_end = info.payload_offset + info.payload_size
        report.missing_ranges.append(_range_dict(gap_start, gap_end - gap_start))
        report.status = STATUS_PARTIAL
    elif reader.error is not None:
        report.status = STATUS_ERROR
        report.error = {"type": "zlib.error", "message": reader.error}
    else:
        report.status = STATUS_COMPLETE

    if (
        info.expected_size is not None
        and reader.produced != info.expected_size
        and source.bytes_read >= info.payload_size
        and report.status == STATUS_COMPLETE
    ):
        report.status = STATUS_ERROR
        report.error = {
            "type": "ELFCompressionError",
            "message": (
                f"Decompressed data is {reader.produced} bytes long, "
                f"should be {info.expected_size} bytes long"
            ),
        }


def _collect_function_symbols(
    elf: ELFFile,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    from .sections import SymbolTableSection

    functions: list[dict[str, Any]] = []
    tables: list[dict[str, Any]] = []
    for section_name in (".symtab", ".dynsym"):
        section = elf.get_section_by_name(section_name)
        if not isinstance(section, SymbolTableSection):
            continue
        raw_symbols = section._symtab_data
        tables.append(
            {
                "name": section.name,
                "size": len(raw_symbols),
                "sha256": hashlib.sha256(raw_symbols).hexdigest(),
                "symbol_count": section.num_symbols(),
            }
        )
        for symbol in section.iter_symbols():
            info = symbol["st_info"]
            if info["type"] == "STT_FUNC" and symbol.name:
                functions.append(
                    {
                        "name": symbol.name,
                        "value": int(symbol["st_value"]),
                        "size": int(symbol["st_size"]),
                        "section": str(symbol["st_shndx"]),
                    "table": section_name,
                }
            )
        break
    return functions, tables


def _enrich_complete_dwarf(elf: ELFFile, report: ArchiveReport) -> None:
    try:
        dwarf = elf.get_dwarf_info(follow_links=False)
    except Exception as exc:
        report.complete = False
        report.status = STATUS_PARTIAL
        report.issues.append(
            Issue(
                code="DWARF_PARSE_FAILED",
                message=f"{type(exc).__name__}: {str(exc)[:200]}",
                reason="complete_dwarf_parse",
            )
        )
        return

    units_by_offset = {unit.offset: unit for unit in report.compilation_units}
    try:
        compile_units = list(dwarf.iter_CUs())
    except Exception as exc:
        report.issues.append(
            Issue(
                code="COMPILE_UNIT_ITERATION_FAILED",
                message=f"{type(exc).__name__}: {str(exc)[:200]}",
                reason="dwarf_cu_iteration",
            )
        )
        return

    for cu in compile_units:
        unit_report = units_by_offset.get(cu.cu_offset)
        if unit_report is None:
            unit_report = CompilationUnitReport(
                offset=cu.cu_offset,
                declared_size=cu.size,
                end=cu.cu_offset + cu.size,
                status=STATUS_COMPLETE,
                version=int(cu["version"]),
                dwarf_format=cu.structs.dwarf_format,
                address_size=cu.structs.address_size,
                abbrev_offset=int(cu["debug_abbrev_offset"]),
            )
            report.compilation_units.append(unit_report)

        try:
            top_die = cu.get_top_DIE()
            name_attribute = top_die.attributes.get("DW_AT_name")
            if name_attribute is not None:
                unit_report.name = _decode_text(name_attribute.value)

            line_program = dwarf.line_program_for_CU(cu)
            if line_program is not None:
                source_files: list[str] = []
                for entry in line_program.header.file_entry:
                    name = getattr(entry, "name", entry)
                    decoded = _decode_text(name if isinstance(name, bytes) else str(name))
                    if decoded:
                        source_files.append(decoded)
                unit_report.source_files = source_files
        except Exception as exc:
            unit_report.error = f"{type(exc).__name__}: {str(exc)[:200]}"


class SymbolArchiveService:
    """Inspect an ELF symbol archive and report each independently verifiable part."""

    def __init__(self, chunk_size: int = DEFAULT_CHUNK_SIZE) -> None:
        if chunk_size <= 0:
            raise ValueError("chunk_size must be positive")
        self.chunk_size = chunk_size

    def inspect(
        self,
        source: str | Path | IO[bytes] | ELFFile,
        *,
        include_full_dwarf: bool = True,
    ) -> ArchiveReport:
        if isinstance(source, ELFFile):
            return self.inspect_elf(source, include_full_dwarf=include_full_dwarf)
        if isinstance(source, (str, Path)):
            with open(source, "rb") as stream:
                return self.inspect_elf(ELFFile(stream), include_full_dwarf=include_full_dwarf)
        if hasattr(source, "read") and hasattr(source, "seek"):
            return self.inspect_elf(ELFFile(source), include_full_dwarf=include_full_dwarf)
        raise TypeError("source must be a path, binary stream, or ELFFile")

    def inspect_elf(self, elf: ELFFile, include_full_dwarf: bool = True) -> ArchiveReport:
        stream_name = getattr(elf.stream, "name", None)
        source_name = stream_name if isinstance(stream_name, str) else None
        file_size = int(elf.stream_len) if getattr(elf, "stream_len", None) is not None else None

        section_reports: list[SectionReport] = []
        segment_reports: list[SegmentReport] = []
        issues: list[Issue] = []

        try:
            segment_count = elf.num_segments()
            for index in range(segment_count):
                header = elf._get_segment_header(index)
                offset = int(header["p_offset"])
                filesz = int(header["p_filesz"])
                segment_end = offset + filesz
                status = STATUS_COMPLETE
                if file_size is not None and segment_end > file_size:
                    status = STATUS_PARTIAL
                segment_reports.append(
                    SegmentReport(
                        index=index,
                        p_type=header["p_type"],
                        offset=offset,
                        filesz=filesz,
                        memsz=int(header["p_memsz"]),
                        vaddr=int(header["p_vaddr"]),
                        flags=int(header["p_flags"]),
                        status=status,
                        file_range=_range_dict(offset, filesz),
                    )
                )
        except Exception as exc:
            issues.append(
                Issue(
                    code="PROGRAM_HEADER_TABLE_UNREADABLE",
                    message=f"{type(exc).__name__}: {str(exc)[:200]}",
                    reason="program_headers",
                )
            )

        try:
            section_count = elf.num_sections()
        except Exception as exc:
            section_count = 0
            issues.append(
                Issue(
                    code="SECTION_HEADER_TABLE_UNREADABLE",
                    message=f"{type(exc).__name__}: {str(exc)[:200]}",
                    reason="section_headers",
                )
            )

        for index in range(section_count):
            try:
                header = elf._get_section_header(index)
                name = elf._get_section_name(header)
            except Exception as exc:
                section_reports.append(
                    SectionReport(
                        name=f"<section {index}>",
                        index=index,
                        sh_type="unknown",
                        offset=None,
                        size=0,
                        status=STATUS_ERROR,
                        error={"type": type(exc).__name__, "message": str(exc)[:200]},
                    )
                )
                issues.append(
                    Issue(
                        code="SECTION_HEADER_UNREADABLE",
                        message=f"{type(exc).__name__}: {str(exc)[:200]}",
                        section=f"<section {index}>",
                        reason="section_header",
                    )
                )
                continue

            offset = int(header["sh_offset"])
            size = int(header["sh_size"])
            flags = int(header["sh_flags"])
            report = SectionReport(
                name=name,
                index=index,
                sh_type=header["sh_type"],
                offset=offset,
                size=size,
                address=int(header["sh_addr"]),
                flags=flags,
                expected_bytes=size,
                file_range=_range_dict(offset, size) if header["sh_type"] != "SHT_NOBITS" else None,
            )

            if header["sh_type"] != "SHT_NOBITS" and file_size is not None and offset + size > file_size:
                missing_start = max(offset, file_size)
                report.missing_ranges.append(
                    _range_dict(missing_start, max(0, offset + size - missing_start))
                )
                report.status = STATUS_MISSING
                issues.append(
                    Issue(
                        code="SECTION_RANGE_OUTSIDE_FILE",
                        message=f"Section {name!r} declares bytes beyond the available stream",
                        section=name,
                        file_range=report.file_range,
                        expected=size,
                        actual=max(0, file_size - offset),
                        reason="declared_range",
                    )
                )

            try:
                compression = _compression_info(elf, header, name, report)
                if compression is not None:
                    _inspect_compressed_section(elf, report, compression, self.chunk_size)
                elif report.status in (STATUS_ERROR, STATUS_UNSUPPORTED):
                    pass
                elif header["sh_type"] == "SHT_NOBITS":
                    report.status = STATUS_COMPLETE
                    report.kind = "nobits"
                elif size == 0:
                    report.status = STATUS_COMPLETE
                elif name == ".debug_info":
                    _inspect_raw_section(elf, report, self.chunk_size, scan_cus=True)
                elif (
                    name.startswith(DEBUG_NAME_PREFIXES)
                    or name in EXTRA_VERIFY_NAMES
                    or bool(flags & SH_FLAGS.SHF_EXECINSTR)
                    or name.startswith(".text")
                ):
                    _inspect_raw_section(elf, report, self.chunk_size, scan_cus=False)
                elif header["sh_type"] in ("SHT_SYMTAB", "SHT_DYNSYM"):
                    report.symbol_count = int(
                        header["sh_size"] // max(1, int(header["sh_entsize"]))
                    )
                else:
                    report.status = STATUS_HEADER
            except Exception as exc:
                report.status = STATUS_ERROR
                report.error = {"type": type(exc).__name__, "message": str(exc)[:200]}
                issues.append(
                    Issue(
                        code="SECTION_INSPECTION_FAILED",
                        message=f"{type(exc).__name__}: {str(exc)[:200]}",
                        section=name,
                        reason="inspection",
                    )
                )

            if report.status in (STATUS_PARTIAL, STATUS_MISSING):
                issue_size = sum(item["size"] for item in report.missing_ranges)
                reason = "compressed_tail_missing" if report.kind in ("elf-zlib", "gnu-zlib") else "short_read"
                issues.append(
                    Issue(
                        code="SECTION_PARTIAL_DATA",
                        message=f"Section {name!r} has {issue_size} unverified bytes",
                        section=name,
                        file_range=report.missing_ranges[-1] if report.missing_ranges else report.file_range,
                        expected=report.expected_bytes,
                        actual=report.observed_bytes,
                        reason=reason,
                    )
                )

            for unit in report.compile_units:
                if unit.status != STATUS_COMPLETE:
                    issues.append(
                        Issue(
                            code="COMPILE_UNIT_PARTIAL",
                            message=f"CU at section offset {unit.offset} is truncated by {unit.missing_bytes} bytes",
                            section=name,
                            expected=unit.declared_size,
                            actual=unit.available_end,
                            reason="compile_unit_tail",
                        )
                    )

            if report.status == STATUS_ERROR and report.error is not None:
                if not any(
                    issue.section == name and issue.code == "SECTION_INSPECTION_FAILED"
                    for issue in issues
                ):
                    issues.append(
                        Issue(
                            code="SECTION_INSPECTION_FAILED",
                            message=report.error.get("message", "Section inspection failed"),
                            section=name,
                            reason=report.error.get("type", "error"),
                        )
                    )
            elif report.status == STATUS_UNSUPPORTED:
                issues.append(
                    Issue(
                        code="SECTION_COMPRESSION_UNSUPPORTED",
                        message=(
                            report.error.get("message", "Unsupported compression")
                            if report.error
                            else "Unsupported compression"
                        ),
                        section=name,
                        reason="compression_type",
                    )
                )

            section_reports.append(report)

        symbol_functions: list[dict[str, Any]] = []
        symbol_tables: list[dict[str, Any]] = []
        try:
            symbol_functions, symbol_tables = _collect_function_symbols(elf)
        except Exception as exc:
            issues.append(
                Issue(
                    code="SYMBOL_TABLE_INSPECTION_FAILED",
                    message=f"{type(exc).__name__}: {str(exc)[:200]}",
                    reason="symbols",
                )
            )
        for table_info in symbol_tables:
            symbol_report = next(
                (
                    section_report
                    for section_report in section_reports
                    if section_report.name == table_info["name"]
                ),
                None,
            )
            if symbol_report is None:
                continue
            symbol_report.status = STATUS_COMPLETE
            symbol_report.size = int(table_info["size"])
            symbol_report.expected_bytes = int(table_info["size"])
            symbol_report.observed_bytes = int(table_info["size"])
            symbol_report.bytes_read = int(table_info["size"])
            symbol_report.read_calls = 1
            symbol_report.sha256 = str(table_info["sha256"])
            symbol_report.symbol_count = int(table_info["symbol_count"])

        compilation_units = [
            unit
            for section in section_reports
            for unit in section.compile_units
        ]

        bad_statuses = {STATUS_PARTIAL, STATUS_MISSING, STATUS_ERROR, STATUS_UNSUPPORTED}
        complete = not issues and not {section.status for section in section_reports} & bad_statuses
        if complete and include_full_dwarf:
            provisional = ArchiveReport(
                source=source_name,
                file_size=file_size,
                status=STATUS_COMPLETE,
                complete=True,
                sections=section_reports,
                segments=segment_reports,
                compilation_units=compilation_units,
                symbol_functions=symbol_functions,
                issues=issues,
                metrics={},
            )
            _enrich_complete_dwarf(elf, provisional)
            compilation_units = provisional.compilation_units
            complete = provisional.complete
            issues = provisional.issues

        if complete:
            status = STATUS_COMPLETE
        elif any(
            issue.code in {"SECTION_PARTIAL_DATA", "SECTION_RANGE_OUTSIDE_FILE", "COMPILE_UNIT_PARTIAL"}
            for issue in issues
        ):
            status = STATUS_PARTIAL
        else:
            status = STATUS_ERROR

        metrics = {
            "chunk_size": self.chunk_size,
            "section_count": len(section_reports),
            "segment_count": len(segment_reports),
            "verified_section_count": sum(section.status == STATUS_COMPLETE for section in section_reports),
            "partial_section_count": sum(
                section.status in (STATUS_PARTIAL, STATUS_MISSING) for section in section_reports
            ),
            "total_source_bytes_read": sum(section.bytes_read for section in section_reports),
            "total_source_read_calls": sum(section.read_calls for section in section_reports),
            "function_symbol_count": len(symbol_functions),
            "compile_unit_count": len(compilation_units),
        }

        return ArchiveReport(
            source=source_name,
            file_size=file_size,
            status=status,
            complete=complete,
            sections=section_reports,
            segments=segment_reports,
            compilation_units=compilation_units,
            symbol_functions=symbol_functions,
            issues=issues,
            metrics=metrics,
        )


def inspect_symbol_archive(
    source: str | Path | IO[bytes] | ELFFile,
    *,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    include_full_dwarf: bool = True,
) -> ArchiveReport:
    """Inspect an ELF archive and return a JSON-serializable itemized report."""
    service = SymbolArchiveService(chunk_size=chunk_size)
    if isinstance(source, ELFFile):
        return service.inspect_elf(source, include_full_dwarf=include_full_dwarf)
    return service.inspect(source, include_full_dwarf=include_full_dwarf)
