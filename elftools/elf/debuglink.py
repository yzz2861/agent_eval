#-------------------------------------------------------------------------------
# elftools: elf/debuglink.py
#
# Helpers for verifying .gnu_debuglink companions.
#
# This code is in the public domain
#-------------------------------------------------------------------------------
from __future__ import annotations

import enum
import struct
from dataclasses import dataclass
from typing import IO

from ..dwarf.dwarf_util import _file_crc32


class DebugLinkStatus(str, enum.Enum):
    """Outcome of checking a .gnu_debuglink companion.

    ``INCOMPLETE`` means the bytes fetched so far do not form a complete ELF
    image (for example because an upload is still in progress).
    ``MISMATCH`` means the fetched image is structurally complete, but its
    bytes are not the companion named by the main file.
    """
    MATCH = 'match'
    INCOMPLETE = 'incomplete'
    MISMATCH = 'mismatch'
    # Common names used by callers for the same two failure states.
    COMPLETE = 'match'
    PENDING = 'incomplete'
    PARTIAL = 'incomplete'
    TRUNCATED = 'incomplete'
    CHECKSUM_MISMATCH = 'mismatch'


@dataclass(frozen=True)
class DebugLinkVerification:
    """Result of verifying one companion stream."""
    status: DebugLinkStatus
    checksum: int
    size: int

    @property
    def is_match(self) -> bool:
        return self.status is DebugLinkStatus.MATCH

    @property
    def is_incomplete(self) -> bool:
        return self.status is DebugLinkStatus.INCOMPLETE

    @property
    def is_mismatch(self) -> bool:
        return self.status is DebugLinkStatus.MISMATCH

    @property
    def is_partial(self) -> bool:
        return self.is_incomplete

    @property
    def is_pending(self) -> bool:
        return self.is_incomplete

    @property
    def is_complete(self) -> bool:
        return self.is_match


class _Capture:
    __slots__ = ('start', 'size', 'data')

    def __init__(self, start: int, size: int) -> None:
        self.start = start
        self.size = size
        self.data: bytearray | None = None

    def allocate(self) -> None:
        if self.data is None:
            self.data = bytearray(self.size)


class _ELFProbe:
    """Observe ELF layout while the source is being checksummed once.

    Only the ELF header and the program/section header tables are copied.
    The copied metadata is bounded; the source itself is never buffered.
    """
    _PREFIX_LIMIT = 64
    _METADATA_LIMIT = 1024 * 1024 - 4096

    def __init__(self) -> None:
        self.offset = 0
        self.header: dict[str, int] | None = None
        self.invalid = False
        self.captures: list[_Capture] = []
        self.capture_limit_reached = False
        self._capture_allocated = 0
        self._metadata_sizes: dict[str, int] = {}
        self._prefix = bytearray()
        self._processed = False

    def feed(self, data: bytes) -> None:
        if not data or self.invalid:
            return

        start = self.offset
        self.offset += len(data)

        if self.header is None and not self._processed:
            # Keep only enough bytes to parse the ELF header. A source is
            # allowed to return a very large chunk even though the checksum
            # loop asks for small reads.
            remaining = self._PREFIX_LIMIT - len(self._prefix)
            self._prefix.extend(data[:remaining])
            if len(self._prefix) >= 4 and self._prefix[:4] != b'\x7fELF':
                self.invalid = True
                self._prefix.clear()
                return
            self._try_parse_header()
            if self.header is not None:
                # The first chunk may contain the program/section header
                # tables as well. Process it now that their ranges are known.
                if start == 0:
                    self._capture_bytes(data, 0)
                else:
                    self._capture_bytes(self._prefix, 0)
                    self._capture_bytes(data, start)
                self._prefix.clear()
                self._processed = True
            elif len(self._prefix) > self._PREFIX_LIMIT:
                self.invalid = True
                self._prefix.clear()
            return

        if self.header is not None:
            self._capture_bytes(data, start)

    def _try_parse_header(self) -> None:
        if len(self._prefix) >= 6:
            elfclass = self._prefix[4]
            encoding = self._prefix[5]
            if elfclass not in (1, 2) or encoding not in (1, 2):
                self.invalid = True
                return
            header_size = 64 if elfclass == 2 else 52
            if len(self._prefix) < header_size:
                return
            order = '<' if encoding == 1 else '>'
            try:
                header = self._parse_header(bytes(self._prefix[:header_size]),
                                            elfclass, order)
            except struct.error:
                self.invalid = True
                return
            self.header = header
            self._setup_captures(header, elfclass)

    @staticmethod
    def _parse_header(data: bytes, elfclass: int, order: str) -> dict[str, int]:
        if elfclass == 2:
            values = struct.unpack_from(order + 'HHIQQQIHHHHHH', data, 16)
            (e_type, e_machine, e_version, e_entry, e_phoff, e_shoff,
             e_flags, e_ehsize, e_phentsize, e_phnum, e_shentsize,
             e_shnum, e_shstrndx) = values
            return {
                'elfclass': 2, 'order': order, 'ehsize': e_ehsize,
                'phoff': e_phoff, 'phentsize': e_phentsize, 'phnum': e_phnum,
                'shoff': e_shoff, 'shentsize': e_shentsize, 'shnum': e_shnum,
                'shstrndx': e_shstrndx,
            }
        values = struct.unpack_from(order + 'HHIIIIIHHHHHH', data, 16)
        (e_type, e_machine, e_version, e_entry, e_phoff, e_shoff,
         e_flags, e_ehsize, e_phentsize, e_phnum, e_shentsize,
         e_shnum, e_shstrndx) = values
        return {
            'elfclass': 1, 'order': order, 'ehsize': e_ehsize,
            'phoff': e_phoff, 'phentsize': e_phentsize, 'phnum': e_phnum,
            'shoff': e_shoff, 'shentsize': e_shentsize, 'shnum': e_shnum,
            'shstrndx': e_shstrndx,
        }

    def _setup_captures(self, header: dict[str, int], elfclass: int) -> None:
        ph_size = 56 if elfclass == 2 else 32
        sh_size = 64 if elfclass == 2 else 40
        self._metadata_sizes = {'ph': ph_size, 'sh': sh_size}

        phoff = header['phoff']
        phnum = header['phnum']
        phentsize = header['phentsize']
        if phoff and phnum and phentsize >= ph_size:
            self._add_capture(phoff, phnum * phentsize)

        shoff = header['shoff']
        shnum = header['shnum']
        shentsize = header['shentsize']
        if shoff and shentsize >= sh_size:
            # With e_shnum == 0 the real count is in section header zero.
            count = shnum if shnum else 1
            self._add_capture(shoff, count * shentsize)

    def _add_capture(self, start: int, size: int) -> None:
        capture = _Capture(start, size)
        remaining = self._METADATA_LIMIT - self._capture_allocated
        if size <= remaining and not self.capture_limit_reached:
            capture.allocate()
            self._capture_allocated += size
        else:
            self.capture_limit_reached = True
        self.captures.append(capture)

    def _capture_bytes(self, data: bytes | bytearray, start: int) -> None:
        end = start + len(data)
        for capture in self.captures:
            if capture.data is None:
                continue
            capture_end = capture.start + capture.size
            overlap_start = max(start, capture.start)
            overlap_end = min(end, capture_end)
            if overlap_start >= overlap_end:
                continue
            source_start = overlap_start - start
            target_start = overlap_start - capture.start
            length = overlap_end - overlap_start
            capture.data[target_start:target_start + length] = \
                data[source_start:source_start + length]

    def classify(self, checksum: int, expected_checksum: int) -> DebugLinkStatus:
        if checksum == expected_checksum:
            return DebugLinkStatus.MATCH
        return DebugLinkStatus.MISMATCH if self._is_complete_elf() else DebugLinkStatus.INCOMPLETE

    def _is_complete_elf(self) -> bool:
        if self.invalid or self.header is None:
            return False
        header = self.header
        total = self.offset
        if total < header['ehsize']:
            return False

        elfclass = header['elfclass']
        order = header['order']
        ph_size = self._metadata_sizes['ph']
        sh_size = self._metadata_sizes['sh']
        phnum = header['phnum']
        shnum = header['shnum']

        if header['shoff'] and shnum == 0:
            sh0 = self._first_section_header()
            if sh0 is not None:
                shnum = sh0['sh_size']
            if phnum == 0xffff and sh0 is not None:
                phnum = sh0['sh_info']

        if phnum:
            if not header['phoff'] or header['phentsize'] < ph_size:
                return False
            ph_end = header['phoff'] + phnum * header['phentsize']
            if ph_end > total:
                return False

        if shnum:
            if not header['shoff'] or header['shentsize'] < sh_size:
                return False
            sh_end = header['shoff'] + shnum * header['shentsize']
            if sh_end > total:
                return False

        if not self.capture_limit_reached:
            if not self._check_program_headers(phnum, header['phentsize'], elfclass, order):
                return False
            if not self._check_section_headers(shnum, header['shentsize'], elfclass, order):
                return False
        return True

    def _first_section_header(self) -> dict[str, int] | None:
        header = self.header
        if header is None:
            return None
        for capture in self.captures:
            if capture.start == header['shoff'] and capture.data is not None:
                return self._unpack_section_header(
                    bytes(capture.data[:self._metadata_sizes['sh']]),
                    header['elfclass'], header['order'])
        return None

    def _check_program_headers(self, phnum: int, phentsize: int,
                               elfclass: int, order: str) -> bool:
        if not phnum:
            return True
        data = self._capture_data(self.header['phoff']) if self.header else None
        if data is None or len(data) < phnum * phentsize:
            return True
        for index in range(phnum):
            offset = index * phentsize
            if offset + self._metadata_sizes['ph'] > len(data):
                return False
            program = self._unpack_program_header(bytes(
                data[offset:offset + self._metadata_sizes['ph']]), elfclass, order)
            if program['p_offset'] + program['p_filesz'] > self.offset:
                return False
        return True

    def _check_section_headers(self, shnum: int, shentsize: int,
                               elfclass: int, order: str) -> bool:
        if not shnum:
            return True
        data = self._capture_data(self.header['shoff']) if self.header else None
        if data is None or len(data) < shnum * shentsize:
            return True
        for index in range(shnum):
            offset = index * shentsize
            if offset + self._metadata_sizes['sh'] > len(data):
                return False
            section = self._unpack_section_header(bytes(
                data[offset:offset + self._metadata_sizes['sh']]), elfclass, order)
            # SHT_NOBITS occupies no file bytes.
            if section['sh_type'] != 8 and section['sh_offset'] + section['sh_size'] > self.offset:
                return False
        return True

    def _capture_data(self, start: int) -> bytearray | None:
        for capture in self.captures:
            if capture.start == start and capture.data is not None:
                return capture.data
        return None

    @staticmethod
    def _unpack_program_header(data: bytes, elfclass: int, order: str) -> dict[str, int]:
        if elfclass == 2:
            return {'p_offset': struct.unpack_from(order + 'Q', data, 8)[0],
                    'p_filesz': struct.unpack_from(order + 'Q', data, 32)[0]}
        return {'p_offset': struct.unpack_from(order + 'I', data, 4)[0],
                'p_filesz': struct.unpack_from(order + 'I', data, 16)[0]}

    @staticmethod
    def _unpack_section_header(data: bytes, elfclass: int, order: str) -> dict[str, int]:
        if elfclass == 2:
            return {'sh_type': struct.unpack_from(order + 'I', data, 4)[0],
                    'sh_offset': struct.unpack_from(order + 'Q', data, 24)[0],
                    'sh_size': struct.unpack_from(order + 'Q', data, 32)[0],
                    'sh_info': struct.unpack_from(order + 'I', data, 44)[0]}
        return {'sh_type': struct.unpack_from(order + 'I', data, 4)[0],
                'sh_offset': struct.unpack_from(order + 'I', data, 16)[0],
                'sh_size': struct.unpack_from(order + 'I', data, 20)[0],
                'sh_info': struct.unpack_from(order + 'I', data, 28)[0]}


class _TrackingStream:
    """A read-only view that feeds bytes to an _ELFProbe while they are read."""
    __slots__ = ('_stream', '_probe')

    def __init__(self, stream: IO[bytes], probe: _ELFProbe) -> None:
        self._stream = stream
        self._probe = probe

    def read(self, size: int = -1) -> bytes:
        data = self._stream.read(size)
        self._probe.feed(data)
        return data


def verify_debug_link(source: IO[bytes], expected_checksum: int, *,
                      rewind: bool = True) -> DebugLinkVerification:
    """Checksum a debuglink companion and classify its state in one pass.

    The source is read once, in bounded chunks. Only small ELF header
    metadata is retained, so a large companion does not need to be copied to
    Python memory. The source is left at EOF on return.
    """
    if rewind:
        try:
            source.seek(0)
        except (AttributeError, OSError):
            pass

    probe = _ELFProbe()
    tracked = _TrackingStream(source, probe)
    checksum = _file_crc32(tracked)

    return DebugLinkVerification(
        status=probe.classify(checksum, expected_checksum),
        checksum=checksum,
        size=probe.offset)


DebugLinkState = DebugLinkStatus
DebugLinkResult = DebugLinkVerification
check_debug_link = verify_debug_link
