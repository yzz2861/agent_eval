"""
Tolerant loading of pcap-ng streams that do not start with a valid
Section Header Block.

A capture file can have its beginning truncated (for example when the
collection device only kept the most recent bytes).  The standard
:class:`~pcapng.scanner.FileScanner` refuses such streams because block
types and multi-byte integers only make sense *inside* a section and its
declared byte order.

This module provides two recovery strategies:

* :func:`resync` scans the raw bytes for the next Section Header Block and
  reports everything found before it as a skipped prefix.  Each section is
  still decoded with its own byte order, so little- and big-endian sections
  can be mixed freely.
* :func:`load_capture` additionally knows how to prepend a recovered
  ``SHB + IDB`` prefix (obtained through a handover credential) so the
  blocks of a headless capture become fully decodable.
"""

import io

from pcapng import blocks as blocks_module
from pcapng.scanner import FileScanner
from pcapng.structs import read_int, read_section_header

SHB_MAGIC_BYTES = b"\x0a\x0d\x0d\x0a"


def _read_source(source):
    """Return the raw bytes of raw bytes, a file path or a file-like object."""
    if isinstance(source, (bytes, bytearray)):
        return bytes(source)
    if hasattr(source, "read"):
        return source.read()
    with open(source, "rb") as fp:
        return fp.read()


def find_section_header(data, start=0):
    """
    Find the offset of the next Section Header Block in ``data``.

    Only occurrences whose block length is internally consistent (the
    trailing block length matches the leading one) are accepted, which
    keeps us from latching onto the SHB magic appearing inside packet data.

    :return: the offset of a valid SHB, or ``-1`` when none was found.
    """
    offset = data.find(SHB_MAGIC_BYTES, start)
    while offset != -1:
        if _is_valid_section_header(data, offset):
            return offset
        offset = data.find(SHB_MAGIC_BYTES, offset + 1)
    return -1


def _is_valid_section_header(data, offset):
    try:
        stream = io.BytesIO(data[offset:])
        # Consume the block type magic, then parse a full SHB. The parser
        # validates the byte-order magic and the matching block lengths.
        read_int(stream, 32, signed=False, endianness=">")
        read_section_header(stream)
    except Exception:
        return False
    return True


def resync(source):
    """
    Locate the beginning of the first decodable section.

    :return: a :class:`ResyncResult` describing the number of skipped bytes
        and the offset at which a decodable section starts.
    """
    data = _read_source(source)
    if not data:
        return ResyncResult(data=b"", skipped=0, section_offset=-1)
    offset = find_section_header(data)
    if offset == -1:
        return ResyncResult(data=data, skipped=len(data), section_offset=-1)
    return ResyncResult(data=data, skipped=offset, section_offset=offset)


class ResyncResult(object):
    """Outcome of :func:`resync`."""

    __slots__ = ["data", "skipped", "section_offset"]

    def __init__(self, data, skipped, section_offset):
        self.data = data
        self.skipped = skipped
        self.section_offset = section_offset

    @property
    def recovered(self):
        """Whether a decodable section header was found."""
        return self.section_offset != -1

    @property
    def payload(self):
        """The bytes from the first valid section header onwards."""
        if not self.recovered:
            return b""
        return self.data[self.section_offset:]

    @property
    def skipped_bytes(self):
        """The undecodable bytes that preceded the first section header."""
        return self.data[: self.skipped]

    def __repr__(self):
        return (
            "<ResyncResult skipped={0} section_offset={1} recovered={2}>"
        ).format(self.skipped, self.section_offset, self.recovered)


def iter_sections(source, prefix=b""):
    """
    Return a list of :class:`LoadedSection` objects, one per pcap-ng section.

    Every section carries its own byte order; nothing about endianness is
    shared between sections, even within a single file.  A headless stream
    can be made decodable by passing the raw ``SHB + IDB`` bytes recovered
    for the handover batch as ``prefix``; the prefix is only attached to a
    stream that does not already start with a section header.

    :param source: raw bytes, a file-like object or a path to a capture.
    :param prefix: optional raw pcap-ng prefix used to repair a headless
        capture.
    """
    data = _read_source(source)
    if prefix and not data.startswith(SHB_MAGIC_BYTES):
        data = prefix + data

    sections = []
    current = None
    scanner = FileScanner(io.BytesIO(data))
    for block in scanner:
        if isinstance(block, blocks_module.SectionHeader):
            current = LoadedSection(
                index=len(sections),
                header=block,
                endianness=block.endianness,
            )
            sections.append(current)
        else:
            if current is None:
                # Should be impossible: FileScanner requires an SHB first.
                raise ValueError("block found before any section header")
            current.blocks.append(block)
    return sections


class LoadedSection(object):
    """A section header together with the blocks belonging to the section."""

    __slots__ = ["index", "header", "endianness", "blocks"]

    def __init__(self, index, header, endianness):
        self.index = index
        self.header = header
        self.endianness = endianness
        self.blocks = []

    @property
    def interfaces(self):
        """Mapping of interface id -> InterfaceDescription block."""
        return self.header.interfaces

    def packet_blocks(self):
        """All packet-carrying blocks recorded in this section."""
        return [
            block
            for block in self.blocks
            if isinstance(block, blocks_module.BasePacketBlock)
        ]

    def __repr__(self):
        return "<LoadedSection index={0} endianness={1!r} blocks={2}>".format(
            self.index, self.endianness, len(self.blocks)
        )


def load_capture(source, prefix=b""):
    """
    Load a capture, tolerating a truncated beginning.

    When the stream starts with a Section Header Block it is parsed
    directly.  Otherwise :func:`resync` is used to jump to the next valid
    section header, unless a repair ``prefix`` was supplied (typically the
    credential-backed fragment for the current handover batch).

    :return: a :class:`CaptureLoadResult`.
    """
    data = _read_source(source)
    result = resync(data)

    if prefix:
        sections = iter_sections(data, prefix=prefix)
        return CaptureLoadResult(
            sections=sections,
            skipped=0,
            repaired_with_prefix=True,
            prefix=prefix,
        )

    if not result.recovered:
        return CaptureLoadResult(
            sections=[],
            skipped=result.skipped,
            repaired_with_prefix=False,
            prefix=b"",
        )

    sections = iter_sections(result.payload)
    return CaptureLoadResult(
        sections=sections,
        skipped=result.skipped,
        repaired_with_prefix=False,
        prefix=b"",
    )


class CaptureLoadResult(object):
    """Outcome of :func:`load_capture`."""

    __slots__ = ["sections", "skipped", "repaired_with_prefix", "prefix"]

    def __init__(self, sections, skipped, repaired_with_prefix, prefix):
        self.sections = sections
        self.skipped = skipped
        self.repaired_with_prefix = repaired_with_prefix
        self.prefix = prefix

    @property
    def generations(self):
        """Number of sections; each section is an independent capture epoch."""
        return len(self.sections)

    def packet_blocks(self):
        """All packet blocks across every section, in stream order."""
        packets = []
        for section in self.sections:
            packets.extend(section.packet_blocks())
        return packets

    def __repr__(self):
        return (
            "<CaptureLoadResult sections={0} skipped={1} "
            "repaired_with_prefix={2}>"
        ).format(len(self.sections), self.skipped, self.repaired_with_prefix)
