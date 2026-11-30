"""Offline, section-preserving pcapng merging and verification.

Interface IDs are local to a section.  A merger that drops section headers (or
that otherwise treats interface IDs as file-global) can therefore silently make
``interface_id == 0`` in the second capture point at the wrong NIC.  This module
keeps every input section, in input order, so the section-local interface maps
and packet directions stay intact.

The merger also writes provenance as ordinary pcapng ``opt_comment`` options on
the output section, interface and packet blocks.  A packet can consequently be
traced back to its input source and source section after the merge, without
needing a sidecar database.

Records that refer to an interface which is not defined in their section are
not written to the merged file.  They are returned in
:attr:`MergeReport.quarantined` and may additionally be written to a JSONL
quarantine file.
"""

import argparse
import base64
import json
import os
import sys

import pcapng.blocks as blocks
from pcapng.exceptions import (
    PcapngException,
    PcapngMergeError,
    PcapngVerificationError,
)
from pcapng.scanner import FileScanner
from pcapng.structs import write_bytes_padded, write_int

PROVENANCE_PREFIX = "pcapng-merge-provenance:"
PROVENANCE_VERSION = 1


def _as_path(value):
    """Return *value* as a filesystem path, or ``None`` for streams."""
    if isinstance(value, bytes):
        return os.fsdecode(value)
    if isinstance(value, str):
        return value
    path_like = getattr(os, "PathLike", ())
    if path_like and isinstance(value, path_like):
        return os.fsdecode(os.fspath(value))
    return None


def _is_stream(value):
    return _as_path(value) is None and hasattr(value, "read")


def _open_input(source):
    path = _as_path(source)
    if path is not None:
        return open(path, "rb"), True, path
    if not hasattr(source, "read"):
        raise TypeError("source must be a path or a file-like object")
    stream_path = getattr(source, "name", None)
    if not isinstance(stream_path, str):
        stream_path = None
    return source, False, stream_path


def _open_output(output):
    path = _as_path(output)
    if path is not None:
        return open(path, "wb"), True
    if not hasattr(output, "write"):
        raise TypeError("output must be a path or a writeable file-like object")
    return output, False


def _normalise_sources(sources):
    if _as_path(sources) is not None or _is_stream(sources):
        sources = [sources]
    else:
        sources = list(sources)
    if not sources:
        raise ValueError("at least one source is required")
    return sources


def _default_source_name(source, index):
    path = _as_path(source)
    if path is None:
        path = getattr(source, "name", None)
    if isinstance(path, str) and path:
        name = os.path.basename(path)
        if name:
            return name
    return "source-{}".format(index + 1)


def _make_source_names(sources, source_names):
    if source_names is None:
        names = [_default_source_name(source, i) for i, source in enumerate(sources)]
    else:
        if isinstance(source_names, str):
            source_names = [source_names]
        names = list(source_names)
        if len(names) != len(sources):
            raise ValueError("source_names must have one entry per source")

    seen = set()
    unique_names = []
    for index, name in enumerate(names):
        if not isinstance(name, str) or not name:
            raise ValueError("source names must be non-empty strings")
        original = name
        suffix = 2
        while name in seen:
            if source_names is not None:
                raise ValueError("duplicate source name: {!r}".format(original))
            name = "{}#{}".format(original, suffix)
            suffix += 1
        seen.add(name)
        unique_names.append(name)
    return unique_names


def _source_path(source):
    path = _as_path(source)
    if path is not None:
        return path
    stream_path = getattr(source, "name", None)
    if isinstance(stream_path, str):
        return stream_path
    return None


def _b64(data):
    if data is None:
        return None
    return base64.b64encode(bytes(data)).decode("ascii")


class InterfaceRecord(object):
    """Description of one output interface and its capture source."""

    __slots__ = [
        "source",
        "source_path",
        "source_section",
        "output_section",
        "interface_id",
        "source_interface_id",
        "output_interface_id",
        "if_name",
        "link_type",
        "snaplen",
        "timestamp_resolution",
    ]

    def __init__(
        self,
        source=None,
        source_path=None,
        source_section=None,
        output_section=None,
        interface_id=None,
        source_interface_id=None,
        output_interface_id=None,
        if_name=None,
        link_type=None,
        snaplen=None,
        timestamp_resolution=None,
    ):
        self.source = source
        self.source_path = source_path
        self.source_section = source_section
        self.output_section = output_section
        self.interface_id = interface_id
        self.source_interface_id = (
            interface_id if source_interface_id is None else source_interface_id
        )
        self.output_interface_id = (
            interface_id if output_interface_id is None else output_interface_id
        )
        self.if_name = if_name
        self.link_type = link_type
        self.snaplen = snaplen
        self.timestamp_resolution = timestamp_resolution

    def as_dict(self):
        return {
            "source": self.source,
            "source_path": self.source_path,
            "source_section": self.source_section,
            "output_section": self.output_section,
            "interface_id": self.interface_id,
            "source_interface_id": self.source_interface_id,
            "output_interface_id": self.output_interface_id,
            "if_name": self.if_name,
            "link_type": self.link_type,
            "snaplen": self.snaplen,
            "timestamp_resolution": self.timestamp_resolution,
        }

    def __repr__(self):
        return (
            "<InterfaceRecord source={0!r} section={1!r} id={2!r} name={3!r}>"
        ).format(
            self.source,
            self.source_section,
            self.interface_id,
            self.if_name,
        )


class SectionRecord(object):
    """Description of one output section and its source section."""

    __slots__ = [
        "source",
        "source_path",
        "source_section",
        "output_section",
        "endianness",
        "interfaces",
    ]

    def __init__(
        self,
        source=None,
        source_path=None,
        source_section=None,
        output_section=None,
        endianness=None,
        interfaces=None,
    ):
        self.source = source
        self.source_path = source_path
        self.source_section = source_section
        self.output_section = output_section
        self.endianness = endianness
        self.interfaces = interfaces if interfaces is not None else {}

    @property
    def interface_map(self):
        """Map section-local interface IDs to interface names."""
        return {
            interface_id: interface.if_name
            for interface_id, interface in self.interfaces.items()
        }

    def as_dict(self):
        return {
            "source": self.source,
            "source_path": self.source_path,
            "source_section": self.source_section,
            "output_section": self.output_section,
            "endianness": self.endianness,
            "interface_map": {
                str(key): value for key, value in sorted(self.interface_map.items())
            },
            "interfaces": [
                interface.as_dict() for _, interface in sorted(self.interfaces.items())
            ],
        }

    def __repr__(self):
        return (
            "<SectionRecord source={0!r} source_section={1!r} "
            "output_section={2!r} endianness={3!r} interfaces={4!r}>"
        ).format(
            self.source,
            self.source_section,
            self.output_section,
            self.endianness,
            self.interface_map,
        )


class PacketRecord(object):
    """A packet written to the merged output and where it came from."""

    __slots__ = [
        "source",
        "source_path",
        "source_section",
        "output_section",
        "output_index",
        "block_index",
        "interface_id",
        "source_interface_id",
        "interface_name",
        "direction",
        "block_type",
        "timestamp",
        "packet_len",
        "packet_data",
    ]

    def __init__(
        self,
        source=None,
        source_path=None,
        source_section=None,
        output_section=None,
        output_index=None,
        block_index=None,
        interface_id=None,
        source_interface_id=None,
        interface_name=None,
        direction=None,
        block_type=None,
        timestamp=None,
        packet_len=None,
        packet_data=None,
    ):
        self.source = source
        self.source_path = source_path
        self.source_section = source_section
        self.output_section = output_section
        self.output_index = output_index
        self.block_index = block_index
        self.interface_id = interface_id
        self.source_interface_id = (
            interface_id if source_interface_id is None else source_interface_id
        )
        self.interface_name = interface_name
        self.direction = direction
        self.block_type = block_type
        self.timestamp = timestamp
        self.packet_len = packet_len
        self.packet_data = packet_data

    def as_dict(self, include_packet_data=False):
        data = {
            "source": self.source,
            "source_path": self.source_path,
            "source_section": self.source_section,
            "output_section": self.output_section,
            "output_index": self.output_index,
            "block_index": self.block_index,
            "interface_id": self.interface_id,
            "source_interface_id": self.source_interface_id,
            "interface_name": self.interface_name,
            "direction": self.direction,
            "block_type": self.block_type,
            "timestamp": self.timestamp,
            "packet_len": self.packet_len,
        }
        if include_packet_data:
            data["packet_data_b64"] = _b64(self.packet_data)
        return data

    def __repr__(self):
        return (
            "<PacketRecord source={0!r} section={1!r} interface={2!r} "
            "direction={3!r} type={4!r}>"
        ).format(
            self.source,
            self.source_section,
            self.interface_name,
            self.direction,
            self.block_type,
        )


class QuarantinedRecord(object):
    """A source record that was not copied because its interface is missing."""

    __slots__ = [
        "source",
        "source_path",
        "source_section",
        "output_section",
        "block_index",
        "interface_id",
        "block_type",
        "reason",
        "packet_len",
        "packet_data",
        "block",
    ]

    def __init__(
        self,
        source=None,
        source_path=None,
        source_section=None,
        output_section=None,
        block_index=None,
        interface_id=None,
        block_type=None,
        reason=None,
        packet_len=None,
        packet_data=None,
        block=None,
    ):
        self.source = source
        self.source_path = source_path
        self.source_section = source_section
        self.output_section = output_section
        self.block_index = block_index
        self.interface_id = interface_id
        self.block_type = block_type
        self.reason = reason
        self.packet_len = packet_len
        self.packet_data = packet_data
        self.block = block

    def as_dict(self, include_packet_data=True):
        data = {
            "source": self.source,
            "source_path": self.source_path,
            "source_section": self.source_section,
            "output_section": self.output_section,
            "block_index": self.block_index,
            "interface_id": self.interface_id,
            "block_type": self.block_type,
            "reason": self.reason,
            "packet_len": self.packet_len,
        }
        if include_packet_data:
            data["packet_data_b64"] = _b64(self.packet_data)
        return data

    def __repr__(self):
        return (
            "<QuarantinedRecord source={0!r} section={1!r} "
            "interface_id={2!r} reason={3!r}>"
        ).format(
            self.source,
            self.source_section,
            self.interface_id,
            self.reason,
        )


class MergeReport(object):
    """Summary of an offline merge."""

    __slots__ = ["sources", "sections", "interfaces", "packets", "quarantined"]

    def __init__(self, sources=None):
        self.sources = list(sources or [])
        self.sections = []
        self.interfaces = []
        self.packets = []
        self.quarantined = []

    @property
    def ok(self):
        return not self.quarantined

    @property
    def is_valid(self):
        return self.ok

    @property
    def quarantine_count(self):
        return len(self.quarantined)

    def to_dict(self, include_packet_data=False):
        return {
            "sources": list(self.sources),
            "sections": [section.as_dict() for section in self.sections],
            "interfaces": [interface.as_dict() for interface in self.interfaces],
            "packets": [
                packet.as_dict(include_packet_data=include_packet_data)
                for packet in self.packets
            ],
            "quarantined": [
                record.as_dict(include_packet_data=include_packet_data)
                for record in self.quarantined
            ],
            "ok": self.ok,
        }

    def to_json(self, include_packet_data=False, indent=2):
        return json.dumps(
            self.to_dict(include_packet_data=include_packet_data),
            indent=indent,
            sort_keys=True,
        )


class VerificationReport(object):
    """Result of re-scanning a merged pcapng file."""

    __slots__ = ["sections", "interfaces", "packets", "errors", "warnings"]

    def __init__(self):
        self.sections = []
        self.interfaces = []
        self.packets = []
        self.errors = []
        self.warnings = []

    @property
    def ok(self):
        return not self.errors

    @property
    def is_valid(self):
        return self.ok

    @property
    def valid(self):
        return self.ok

    def raise_if_invalid(self):
        if self.errors:
            raise PcapngVerificationError("; ".join(self.errors))

    def to_dict(self, include_packet_data=False):
        return {
            "sections": [section.as_dict() for section in self.sections],
            "interfaces": [interface.as_dict() for interface in self.interfaces],
            "packets": [
                packet.as_dict(include_packet_data=include_packet_data)
                for packet in self.packets
            ],
            "errors": list(self.errors),
            "warnings": list(self.warnings),
            "ok": self.ok,
        }

    def to_json(self, include_packet_data=False, indent=2):
        return json.dumps(
            self.to_dict(include_packet_data=include_packet_data),
            indent=indent,
            sort_keys=True,
        )


class _QuarantineSink(object):
    """Write quarantined records as JSON lines, or pass them to a callback."""

    __slots__ = ["target", "stream", "_owned", "_callback"]

    def __init__(self, target):
        self.target = target
        self.stream = None
        self._owned = False
        self._callback = None
        if target is None:
            return
        if callable(target):
            self._callback = target
            return
        if not hasattr(target, "write") and hasattr(target, "append"):
            self._callback = target.append
            return
        path = _as_path(target)
        if path is not None:
            self.stream = open(path, "w", encoding="utf-8")
            self._owned = True
        elif hasattr(target, "write"):
            self.stream = target
        else:
            raise TypeError("quarantine must be a path, file-like object or callable")

    def write(self, record):
        if self._callback is not None:
            self._callback(record)
            return
        if self.stream is None:
            return
        line = json.dumps(record.as_dict(include_packet_data=True), sort_keys=True)
        line += "\n"
        try:
            self.stream.write(line)
        except TypeError:
            self.stream.write(line.encode("utf-8"))

    def close(self):
        if self._owned and self.stream is not None:
            self.stream.close()


def _comment(kind, **fields):
    payload = {"v": PROVENANCE_VERSION, "kind": kind}
    payload.update(fields)
    return PROVENANCE_PREFIX + " " + json.dumps(payload, sort_keys=True)


def _append_comment(block, text):
    options = getattr(block, "options", None)
    if options is None:
        return False
    options.add("opt_comment", text)
    return True


def _append_provenance(block, kind, **fields):
    text = _comment(kind, **fields)
    _append_comment(block, text)
    return text


def _provenance_from_options(options):
    if options is None:
        return []
    try:
        comments = options.get_all("opt_comment")
    except (AttributeError, KeyError):
        return []
    result = []
    for comment in comments:
        if not isinstance(comment, str) or not comment.startswith(PROVENANCE_PREFIX):
            continue
        payload = comment[len(PROVENANCE_PREFIX) :].strip()
        try:
            data = json.loads(payload)
        except ValueError:
            continue
        if isinstance(data, dict):
            result.append(data)
    return result


def _provenance_from_block(block):
    return _provenance_from_options(getattr(block, "options", None))


def _first_provenance(block):
    records = _provenance_from_block(block)
    if records:
        return records[-1]
    return None


def capture_source(block):
    """Return provenance for a block, falling back to its section.

    Returns a dictionary (``None`` when the block has no provenance) containing
    at least the ``source`` and ``source_section`` keys.  Packet-level
    provenance also contains ``interface_id`` and ``direction``.
    """
    provenance = _first_provenance(block)
    if provenance is not None:
        return provenance
    section = getattr(block, "section", None)
    if section is not None and section is not block:
        return _first_provenance(section)
    return None


packet_source = capture_source


def source_name(block):
    """Return the capture source name for *block*, if available."""
    provenance = capture_source(block)
    if provenance is None:
        return None
    return provenance.get("source")


def packet_direction(block):
    """Return ``"inbound"``/``"outbound"``/``"NA"`` for a packet block.

    ``None`` means the packet block does not carry a direction option at all.
    Simple Packet Blocks have no flags option and therefore return ``None``.
    """
    if isinstance(block, blocks.EnhancedPacket):
        option_name = "epb_flags"
    elif isinstance(block, blocks.ObsoletePacket):
        option_name = "pack_flags"
    else:
        return None
    try:
        flags = block.options[option_name]
    except (AttributeError, KeyError):
        return None
    return getattr(flags, "inout", None)


def _block_type_name(block):
    if isinstance(block, blocks.UnknownBlock):
        return "UnknownBlock(0x{0:08X})".format(block.block_type)
    return block.__class__.__name__


def _referenced_interface_id(block):
    """Return the interface ID referenced by *block*, if any."""
    if isinstance(block, blocks.SimplePacket):
        return 0
    if isinstance(block, blocks.InterfaceStatistics):
        return block.interface_id
    if isinstance(block, (blocks.EnhancedPacket, blocks.ObsoletePacket)):
        return block.interface_id
    return None


def _interface_name(block):
    try:
        return block.options["if_name"]
    except (AttributeError, KeyError):
        return None


def _packet_data(block):
    try:
        return block.packet_data
    except AttributeError:
        return None


def _packet_length(block):
    try:
        return block.packet_len
    except (AttributeError, KeyError):
        return None


def _packet_timestamp(block):
    try:
        return block.timestamp
    except (AttributeError, KeyError):
        return None


def _write_unknown_block(block, stream, endianness):
    data = block.data or b""
    padded_len = len(data) + ((4 - len(data) % 4) % 4)
    block_len = 12 + padded_len
    write_int(block.block_type, stream, 32, endianness=endianness)
    write_int(block_len, stream, 32, endianness=endianness)
    write_bytes_padded(stream, data)
    write_int(block_len, stream, 32, endianness=endianness)


def _write_block(block, stream, endianness):
    if isinstance(block, blocks.UnknownBlock):
        _write_unknown_block(block, stream, endianness)
        return
    # Call Block._write directly: it bypasses the ObsoletePacket warning/fix
    # hook, so an offline merge preserves the input blocks as they were.
    blocks.Block._write(block, stream)


def _write_report(report, target):
    text = report.to_json(include_packet_data=False)
    path = _as_path(target)
    if path is not None:
        with open(path, "w", encoding="utf-8") as stream:
            stream.write(text)
        return
    try:
        target.write(text)
    except TypeError:
        target.write(text.encode("utf-8"))


def merge_pcapng(sources, output, source_names=None, quarantine=None, report_path=None):
    """Merge pcapng *sources* into *output* without flattening sections.

    Each input section is emitted as its own output section, in the order it
    was read.  This keeps interface IDs section-local: interface 0 in the first
    source section remains distinct from interface 0 in the second.  The
    original section endianness is retained as well.

    Every emitted section, interface and packet gets an ``opt_comment`` with a
    ``pcapng-merge-provenance:`` JSON payload.  Use :func:`capture_source` or
    the returned :class:`MergeReport` to trace packets back to their source.

    Packet (and interface statistics) blocks referring to an interface that is
    not defined in their section are skipped.  They are collected in
    ``report.quarantined`` and, if *quarantine* is given, written as JSON lines
    to that path/file-like object (or passed to a callback).

    :param sources: iterable of paths or readable binary file objects.
    :param output: path or writeable binary file object for the merged file.
    :param source_names: optional labels, one per source.  Defaults to the
        input basename, with a numeric suffix if basenames collide.
    :param quarantine: optional path, text/binary file object, list, or
        callable receiving each :class:`QuarantinedRecord`.
    :param report_path: optional path/file object for a JSON merge report.
    :returns: :class:`MergeReport`
    """
    sources = _normalise_sources(sources)
    names = _make_source_names(sources, source_names)
    report = MergeReport(sources=names)
    quarantine_sink = _QuarantineSink(quarantine)
    out_stream, close_output = _open_output(output)

    try:
        for source_index, source in enumerate(sources):
            source_label = names[source_index]
            in_stream, close_input, stream_path = _open_input(source)
            try:
                scanner = FileScanner(in_stream)
                source_section_index = -1
                section_record = None
                block_index = 0

                for block in scanner:
                    if isinstance(block, blocks.SectionHeader):
                        source_section_index += 1
                        block_index = 0
                        output_section = len(report.sections)
                        _append_provenance(
                            block,
                            "section",
                            source=source_label,
                            source_path=stream_path,
                            source_section=source_section_index,
                            output_section=output_section,
                        )
                        _write_block(block, out_stream, block.endianness)
                        section_record = SectionRecord(
                            source=source_label,
                            source_path=stream_path,
                            source_section=source_section_index,
                            output_section=output_section,
                            endianness=block.endianness,
                        )
                        report.sections.append(section_record)
                        continue

                    if section_record is None:
                        raise PcapngMergeError(
                            "source {!r} has a block before a section header".format(
                                source_label
                            )
                        )

                    block_index += 1
                    reference_id = _referenced_interface_id(block)
                    if (
                        reference_id is not None
                        and reference_id not in block.section.interfaces
                    ):
                        record = QuarantinedRecord(
                            source=source_label,
                            source_path=stream_path,
                            source_section=source_section_index,
                            output_section=section_record.output_section,
                            block_index=block_index,
                            interface_id=reference_id,
                            block_type=_block_type_name(block),
                            reason=(
                                "interface_id {} is not defined in source section {}"
                            ).format(reference_id, source_section_index),
                            packet_len=_packet_length(block),
                            packet_data=_packet_data(block),
                            block=block,
                        )
                        report.quarantined.append(record)
                        quarantine_sink.write(record)
                        continue

                    if isinstance(block, blocks.InterfaceDescription):
                        interface_record = InterfaceRecord(
                            source=source_label,
                            source_path=stream_path,
                            source_section=source_section_index,
                            output_section=section_record.output_section,
                            interface_id=block.interface_id,
                            source_interface_id=block.interface_id,
                            output_interface_id=block.interface_id,
                            if_name=_interface_name(block),
                            link_type=getattr(block, "link_type", None),
                            snaplen=getattr(block, "snaplen", None),
                            timestamp_resolution=getattr(
                                block, "timestamp_resolution", None
                            ),
                        )
                        section_record.interfaces[block.interface_id] = interface_record
                        report.interfaces.append(interface_record)
                        _append_provenance(
                            block,
                            "interface",
                            source=source_label,
                            source_path=stream_path,
                            source_section=source_section_index,
                            output_section=section_record.output_section,
                            interface_id=block.interface_id,
                            source_interface_id=block.interface_id,
                            output_interface_id=block.interface_id,
                            if_name=interface_record.if_name,
                        )
                        _write_block(block, out_stream, section_record.endianness)
                        continue

                    if isinstance(block, blocks.BasePacketBlock):
                        output_index = len(report.packets)
                        direction = packet_direction(block)
                        interface = block.section.interfaces.get(reference_id)
                        interface_name = _interface_name(interface)
                        _append_provenance(
                            block,
                            "packet",
                            source=source_label,
                            source_path=stream_path,
                            source_section=source_section_index,
                            output_section=section_record.output_section,
                            output_packet=output_index,
                            interface_id=reference_id,
                            source_interface_id=reference_id,
                            if_name=interface_name,
                            direction=direction,
                            block_type=_block_type_name(block),
                        )
                        _write_block(block, out_stream, section_record.endianness)
                        report.packets.append(
                            PacketRecord(
                                source=source_label,
                                source_path=stream_path,
                                source_section=source_section_index,
                                output_section=section_record.output_section,
                                output_index=output_index,
                                block_index=block_index,
                                interface_id=reference_id,
                                source_interface_id=reference_id,
                                interface_name=interface_name,
                                direction=direction,
                                block_type=_block_type_name(block),
                                timestamp=_packet_timestamp(block),
                                packet_len=_packet_length(block),
                                packet_data=_packet_data(block),
                            )
                        )
                        continue

                    if isinstance(block, blocks.InterfaceStatistics):
                        _append_provenance(
                            block,
                            "interface_statistics",
                            source=source_label,
                            source_path=stream_path,
                            source_section=source_section_index,
                            output_section=section_record.output_section,
                            interface_id=reference_id,
                            block_type=_block_type_name(block),
                        )

                    _write_block(block, out_stream, section_record.endianness)
            finally:
                if close_input:
                    in_stream.close()
    finally:
        quarantine_sink.close()
        if close_output:
            out_stream.close()

    if report_path is not None:
        _write_report(report, report_path)

    return report


def merge_files(
    inputs, output, quarantine_path=None, source_names=None, report_path=None
):
    """Path-oriented convenience wrapper around :func:`merge_pcapng`."""
    return merge_pcapng(
        inputs,
        output,
        source_names=source_names,
        quarantine=quarantine_path,
        report_path=report_path,
    )


def merge_and_verify(
    sources,
    output,
    source_names=None,
    quarantine=None,
    report_path=None,
    require_provenance=True,
):
    """Merge *sources* and immediately re-scan the result.

    :returns: ``(merge_report, verification_report)``
    """
    merge_report = merge_pcapng(
        sources,
        output,
        source_names=source_names,
        quarantine=quarantine,
        report_path=report_path,
    )
    if _as_path(output) is None and hasattr(output, "seek"):
        output.seek(0)
    verification_report = verify_pcapng(
        output,
        expected=merge_report,
        require_provenance=require_provenance,
    )
    return merge_report, verification_report


def _coerce_expected_report(expected):
    if expected is None:
        return None
    if isinstance(expected, MergeReport):
        return expected.to_dict(include_packet_data=True)
    if isinstance(expected, VerificationReport):
        return expected.to_dict(include_packet_data=True)
    if isinstance(expected, dict):
        return expected
    path = _as_path(expected)
    if path is not None:
        with open(path, "r", encoding="utf-8") as stream:
            return json.load(stream)
    raise TypeError("expected must be a report, dict, path, or None")


def _compare_expected(report, expected):
    if expected is None:
        return

    expected_sections = expected.get("sections", [])
    actual_sections = [section.as_dict() for section in report.sections]
    if len(expected_sections) != len(actual_sections):
        report.errors.append(
            "section count mismatch: expected {}, got {}".format(
                len(expected_sections), len(actual_sections)
            )
        )
    else:
        for index, (wanted, actual) in enumerate(
            zip(expected_sections, actual_sections)
        ):
            for key in ("source", "source_section", "output_section", "endianness"):
                if key in wanted and wanted.get(key) != actual.get(key):
                    report.errors.append(
                        "section {} {} mismatch: expected {!r}, got {!r}".format(
                            index, key, wanted.get(key), actual.get(key)
                        )
                    )
            if "interface_map" in wanted and wanted.get("interface_map") != actual.get(
                "interface_map"
            ):
                report.errors.append(
                    "section {} interface map mismatch: expected {!r}, got {!r}".format(
                        index,
                        wanted.get("interface_map"),
                        actual.get("interface_map"),
                    )
                )

    expected_sources = expected.get("sources")
    if expected_sources is not None:
        actual_sources = []
        for section in report.sections:
            if not actual_sources or actual_sources[-1] != section.source:
                actual_sources.append(section.source)
        unique_actual_sources = []
        for source in actual_sources:
            if source not in unique_actual_sources:
                unique_actual_sources.append(source)
        if list(expected_sources) != unique_actual_sources:
            report.errors.append(
                "source section order mismatch: expected {!r}, got {!r}".format(
                    list(expected_sources), unique_actual_sources
                )
            )

    expected_packets = expected.get("packets", [])
    actual_packets = [
        packet.as_dict(include_packet_data=True) for packet in report.packets
    ]
    if len(expected_packets) != len(actual_packets):
        report.errors.append(
            "packet count mismatch: expected {}, got {}".format(
                len(expected_packets), len(actual_packets)
            )
        )
        return

    keys = (
        "source",
        "source_section",
        "output_section",
        "output_index",
        "interface_id",
        "source_interface_id",
        "interface_name",
        "direction",
        "block_type",
        "timestamp",
        "packet_len",
    )
    for index, (wanted, actual) in enumerate(zip(expected_packets, actual_packets)):
        for key in keys:
            if key in wanted and wanted.get(key) != actual.get(key):
                report.errors.append(
                    "packet {} {} mismatch: expected {!r}, got {!r}".format(
                        index, key, wanted.get(key), actual.get(key)
                    )
                )
        if "packet_data_b64" in wanted and wanted.get("packet_data_b64") != actual.get(
            "packet_data_b64"
        ):
            report.errors.append("packet {} payload mismatch".format(index))


def verify_pcapng(source, expected=None, require_provenance=True, raise_on_error=False):
    """Re-scan a merged pcapng file and verify its interfaces and provenance.

    The verifier checks that every packet/statistics block references an
    interface defined in its own section, that section/interface/packet
    provenance is present, and that packet direction still matches what the
    merger recorded.  When *expected* is a :class:`MergeReport` (or its JSON
    form), section order, interface maps, packet count and payloads are also
    compared against the merge result.

    :param source: path or readable binary file object.
    :param expected: optional :class:`MergeReport`, report dict or JSON path.
    :param require_provenance: require merge provenance comments in the output.
    :param raise_on_error: raise :class:`PcapngVerificationError` if invalid.
    :returns: :class:`VerificationReport`
    """
    expected_dict = _coerce_expected_report(expected)
    report = VerificationReport()
    in_stream, close_input, _ = _open_input(source)

    try:
        scanner = FileScanner(in_stream)
        section_record = None
        section_provenance = None
        section_index = -1
        block_index = 0
        packet_index = 0

        try:
            for block in scanner:
                if isinstance(block, blocks.SectionHeader):
                    section_index += 1
                    block_index = 0
                    section_provenance = _first_provenance(block)
                    if require_provenance and section_provenance is None:
                        report.errors.append(
                            "section {} has no merge provenance".format(section_index)
                        )
                    provenance = section_provenance or {}
                    section_record = SectionRecord(
                        source=provenance.get("source"),
                        source_path=provenance.get("source_path"),
                        source_section=provenance.get("source_section"),
                        output_section=section_index,
                        endianness=block.endianness,
                    )
                    report.sections.append(section_record)
                    continue

                if section_record is None:
                    report.errors.append("block found before section header")
                    continue

                block_index += 1
                reference_id = _referenced_interface_id(block)
                if (
                    reference_id is not None
                    and reference_id not in block.section.interfaces
                ):
                    report.errors.append(
                        "section {} block {} ({}): interface_id {} "
                        "is not defined".format(
                            section_index,
                            block_index,
                            _block_type_name(block),
                            reference_id,
                        )
                    )

                if isinstance(block, blocks.InterfaceDescription):
                    provenance = _first_provenance(block) or {}
                    if require_provenance and not provenance:
                        report.errors.append(
                            "section {} interface {} has no provenance".format(
                                section_index, block.interface_id
                            )
                        )
                    interface_record = InterfaceRecord(
                        source=provenance.get(
                            "source",
                            (
                                section_provenance.get("source")
                                if section_provenance
                                else None
                            ),
                        ),
                        source_path=provenance.get(
                            "source_path",
                            (
                                section_provenance.get("source_path")
                                if section_provenance
                                else None
                            ),
                        ),
                        source_section=provenance.get(
                            "source_section",
                            (
                                section_provenance.get("source_section")
                                if section_provenance
                                else None
                            ),
                        ),
                        output_section=section_index,
                        interface_id=block.interface_id,
                        source_interface_id=provenance.get(
                            "source_interface_id", block.interface_id
                        ),
                        output_interface_id=provenance.get(
                            "output_interface_id", block.interface_id
                        ),
                        if_name=_interface_name(block),
                        link_type=getattr(block, "link_type", None),
                        snaplen=getattr(block, "snaplen", None),
                        timestamp_resolution=getattr(
                            block, "timestamp_resolution", None
                        ),
                    )
                    section_record.interfaces[block.interface_id] = interface_record
                    report.interfaces.append(interface_record)
                    if provenance and provenance.get("if_name") not in (
                        None,
                        interface_record.if_name,
                    ):
                        report.errors.append(
                            "section {} interface {} name mismatch".format(
                                section_index, block.interface_id
                            )
                        )
                    continue

                if isinstance(block, blocks.BasePacketBlock):
                    provenance = _first_provenance(block)
                    effective = provenance or section_provenance
                    if require_provenance and effective is None:
                        report.errors.append(
                            "section {} block {} packet has no provenance".format(
                                section_index, block_index
                            )
                        )
                    if provenance and section_provenance:
                        for key in ("source", "source_section"):
                            left = provenance.get(key)
                            right = section_provenance.get(key)
                            if left is not None and right is not None and left != right:
                                report.errors.append(
                                    "section {} packet {} {} conflicts "
                                    "with section".format(
                                        section_index, block_index, key
                                    )
                                )
                    if provenance and provenance.get("output_packet") not in (
                        None,
                        packet_index,
                    ):
                        report.errors.append(
                            "section {} packet {} output index mismatch".format(
                                section_index, block_index
                            )
                        )
                    if provenance and provenance.get("interface_id") not in (
                        None,
                        reference_id,
                    ):
                        report.errors.append(
                            "section {} packet {} interface id mismatch".format(
                                section_index, block_index
                            )
                        )

                    direction = packet_direction(block)
                    if provenance and "direction" in provenance:
                        if provenance.get("direction") != direction:
                            report.errors.append(
                                "section {} packet {} direction changed".format(
                                    section_index, block_index
                                )
                            )

                    interface = block.section.interfaces.get(reference_id)
                    actual_interface_name = _interface_name(interface)
                    interface_name = (
                        provenance.get("if_name")
                        if provenance is not None
                        else actual_interface_name
                    )
                    if (
                        provenance
                        and interface is not None
                        and interface_name not in (None, actual_interface_name)
                    ):
                        report.errors.append(
                            "section {} packet {} interface name mismatch".format(
                                section_index, block_index
                            )
                        )

                    effective = effective or {}
                    report.packets.append(
                        PacketRecord(
                            source=effective.get("source"),
                            source_path=effective.get("source_path"),
                            source_section=effective.get("source_section"),
                            output_section=section_index,
                            output_index=packet_index,
                            block_index=block_index,
                            interface_id=reference_id,
                            source_interface_id=effective.get(
                                "source_interface_id", reference_id
                            ),
                            interface_name=interface_name,
                            direction=direction,
                            block_type=_block_type_name(block),
                            timestamp=_packet_timestamp(block),
                            packet_len=_packet_length(block),
                            packet_data=_packet_data(block),
                        )
                    )
                    packet_index += 1
        except PcapngException as exc:
            report.errors.append("failed to scan input: {}".format(exc))
    finally:
        if close_input:
            in_stream.close()

    _compare_expected(report, expected_dict)

    if raise_on_error and report.errors:
        report.raise_if_invalid()

    return report


merge_captures = merge_pcapng
merge = merge_pcapng
merge_pcapng_files = merge_files
merge_verify = merge_and_verify
check_pcapng = verify_pcapng
verify = verify_pcapng
verify_merge = verify_pcapng
verify_merged_capture = verify_pcapng


def _cmd_merge(args):
    report = merge_pcapng(
        args.inputs,
        args.output,
        source_names=args.source_name,
        quarantine=args.quarantine,
        report_path=args.report,
    )
    summary = report.to_dict(include_packet_data=False)
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


def _cmd_verify(args):
    report = verify_pcapng(
        args.input,
        expected=args.report,
        require_provenance=not args.no_require_provenance,
    )
    print(
        json.dumps(report.to_dict(include_packet_data=False), indent=2, sort_keys=True)
    )
    return 0 if report.ok else 1


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Merge pcapng sections without losing interface identity"
    )
    subparsers = parser.add_subparsers(dest="command")

    merge_parser = subparsers.add_parser("merge", help="merge capture files")
    merge_parser.add_argument("inputs", nargs="+", help="input pcapng files")
    merge_parser.add_argument("-o", "--output", required=True)
    merge_parser.add_argument("--quarantine", help="JSONL quarantine output")
    merge_parser.add_argument("--report", help="write a JSON merge report")
    merge_parser.add_argument(
        "--source-name",
        action="append",
        help="source label (repeat once per input)",
    )
    merge_parser.set_defaults(func=_cmd_merge)

    verify_parser = subparsers.add_parser("verify", help="verify merged capture")
    verify_parser.add_argument("input", help="merged pcapng file")
    verify_parser.add_argument("--report", help="expected JSON merge report")
    verify_parser.add_argument(
        "--no-require-provenance",
        action="store_true",
        help="only check interface references",
    )
    verify_parser.set_defaults(func=_cmd_verify)

    args = parser.parse_args(argv)
    if not hasattr(args, "func"):
        parser.print_help()
        return 2
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
