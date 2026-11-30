"""
Local, load-command level comparison of Mach-O files.

The comparison is deliberately expressed as small, local slices instead of a
single digest of the whole file.  Every reported change records the original
load command (index, file offset, size and SHA-256) and the corresponding
field slices when a semantic value changed.  This makes it possible to review
two different changes made in the same file independently.

The module recognises four kinds of entries:

``offset``
    The command payload did not change, only its position in the load command
    table (or inside a command's padded payload) changed.

``semantic``
    One or more command fields changed, for example the deployment target
    (``minos``) of a single architecture.

``removed_basis``
    The before file contained a command or architecture slice that the after
    file no longer contains, so there is no comparable basis for that item.
    The original command/header slice is still located in the report.

``added``
    The after file contains a command or architecture slice that did not exist
    before.
"""

from __future__ import absolute_import, print_function

import argparse
import binascii
import hashlib
import json
import os
import struct
import sys
import tempfile
import uuid as uuid_module
from collections import OrderedDict
from difflib import SequenceMatcher

from macholib.MachO import MachO
from macholib.mach_o import (
    CPU_TYPE_NAMES,
    LC_BUILD_VERSION,
    LC_NAMES,
    LC_SEGMENT,
    LC_SEGMENT_64,
    LC_VERSION_MIN_IPHONEOS,
    LC_VERSION_MIN_MACOSX,
    LC_VERSION_MIN_TVOS,
    LC_VERSION_MIN_WATCHOS,
    PLATFORM_IOS,
    PLATFORM_MACOS,
    PLATFORM_NAMES,
    PLATFORM_TVOS,
    PLATFORM_WATCHOS,
    TOOL_NAMES,
    format_version,
    get_cpu_subtype,
    lc_str,
)
from macholib.ptypes import sizeof

__all__ = [
    "CHANGE_ADDED",
    "CHANGE_BASIS_REMOVED",
    "CHANGE_OFFSET_ONLY",
    "CHANGE_SEMANTIC",
    "ArchComparison",
    "ArchRecord",
    "Change",
    "CommandRecord",
    "ComparisonReport",
    "DeploymentInfo",
    "FieldChange",
    "FieldValue",
    "MachODiff",
    "MachODiffError",
    "SliceRef",
    "compare",
    "compare_data",
    "compare_macho",
    "diff",
    "diff_macho",
    "main",
]

CHANGE_OFFSET_ONLY = "offset"
CHANGE_SEMANTIC = "semantic"
CHANGE_BASIS_REMOVED = "removed_basis"
CHANGE_ADDED = "added"

CHANGE_KINDS = (
    CHANGE_OFFSET_ONLY,
    CHANGE_SEMANTIC,
    CHANGE_BASIS_REMOVED,
    CHANGE_ADDED,
)

_VERSION_MIN_PLATFORMS = {
    LC_VERSION_MIN_MACOSX: PLATFORM_MACOS,
    LC_VERSION_MIN_IPHONEOS: PLATFORM_IOS,
    LC_VERSION_MIN_TVOS: PLATFORM_TVOS,
    LC_VERSION_MIN_WATCHOS: PLATFORM_WATCHOS,
}

_DEPLOYMENT_COMMANDS = frozenset((LC_BUILD_VERSION,) + tuple(_VERSION_MIN_PLATFORMS))
_SEGMENT_COMMANDS = (LC_SEGMENT, LC_SEGMENT_64)

try:
    string_types = (basestring,)  # noqa: F821
except NameError:
    string_types = (str,)


class MachODiffError(ValueError):
    """Raised when the inputs cannot be used for a local change audit."""


def _text(value):
    if isinstance(value, bytes):
        return value.decode("latin-1")
    return "%s" % (value,)


def _as_bytes(value):
    if isinstance(value, bytes):
        return value
    if isinstance(value, bytearray):
        return bytes(value)
    return _text(value).encode("utf-8")


def _sha256(value):
    return hashlib.sha256(_as_bytes(value)).hexdigest()


def _hex(value):
    return binascii.hexlify(_as_bytes(value)).decode("ascii")


def _decode(value):
    if isinstance(value, bytes):
        try:
            return value.decode("utf-8")
        except UnicodeDecodeError:
            return value.decode("latin-1")
    return value


def _strip_string(value):
    if isinstance(value, bytes):
        return _decode(value.rstrip(b"\x00"))
    return _decode(value).rstrip("\x00")


def _resolve_lc_str(raw, offset):
    offset = int(offset)
    if offset < 0 or offset >= len(raw):
        return ""
    end = raw.find(b"\x00", offset)
    if end < 0:
        end = len(raw)
    return _decode(raw[offset:end])


def _lc_str_bytes(raw, offset):
    offset = int(offset)
    if offset < 0 or offset >= len(raw):
        return b""
    end = raw.find(b"\x00", offset)
    if end < 0:
        end = len(raw)
    return raw[offset:end]


def _uuid_string(value):
    value = bytes(value)
    if len(value) == 16:
        return str(uuid_module.UUID(bytes=value))
    return _hex(value)


def _u32_bytes(value, endian):
    try:
        return struct.pack(endian + "I", int(value) & 0xFFFFFFFF)
    except struct.error:
        return b""


def _format_int_field(command, name, value):
    value = int(value)
    if name in ("minos", "sdk") and command in _DEPLOYMENT_COMMANDS:
        return format_version(value)
    if name == "version" and command in _DEPLOYMENT_COMMANDS:
        return format_version(value)
    if name == "platform" and command == LC_BUILD_VERSION:
        return PLATFORM_NAMES.get(value, value)
    return value


def _matching_pairs(before_values, after_values):
    try:
        matcher = SequenceMatcher(None, before_values, after_values, autojunk=False)
    except TypeError:  # pragma: no cover - very old Python versions
        matcher = SequenceMatcher(None, before_values, after_values)
    pairs = []
    for block in matcher.get_matching_blocks():
        for pos in range(block.size):
            pairs.append((block.a + pos, block.b + pos))
    return pairs


class FieldValue(object):
    """A parsed value plus the exact bytes used as local evidence."""

    def __init__(
        self,
        name,
        value,
        display=None,
        raw_bytes=b"",
        byte_offset=0,
        is_lc_str=False,
    ):
        self.name = name
        self.value = value
        self.display = display if display is not None else value
        self.raw_bytes = _as_bytes(raw_bytes)
        self.byte_offset = byte_offset
        self.is_lc_str = is_lc_str

    @property
    def sha256(self):
        if not self.raw_bytes:
            return None
        return _sha256(self.raw_bytes)


def _command_fields(record):
    if not record.known:
        return OrderedDict()

    result = OrderedDict()
    offset = sizeof(record.lc.__class__)
    for name, field_type in getattr(record.cmd_obj.__class__, "_fields_", ()):
        size = sizeof(field_type)
        value = getattr(record.cmd_obj, name)
        raw_slice = record.raw[offset : offset + size]  # noqa: E203

        if isinstance(field_type, type) and issubclass(field_type, lc_str):
            string_bytes = _lc_str_bytes(record.raw, int(value))
            result[name] = FieldValue(
                name,
                _decode(string_bytes),
                _decode(string_bytes),
                string_bytes,
                int(value),
                is_lc_str=True,
            )
        elif isinstance(value, bytes):
            if record.cmd == 0x1B and name == "uuid":  # LC_UUID
                field_value = bytes(value)
                display = _uuid_string(field_value)
            else:
                field_value = bytes(value).rstrip(b"\x00")
                display = _decode(field_value)
            result[name] = FieldValue(name, field_value, display, raw_slice, offset)
        else:
            try:
                int_value = int(value)
                display = _format_int_field(record.cmd, name, int_value)
            except (TypeError, ValueError):
                if hasattr(value, "_version"):
                    int_value = int(value._version)
                else:
                    int_value = str(value)
                display = str(value)
            result[name] = FieldValue(
                name,
                int_value,
                display,
                raw_slice,
                offset,
            )
        offset += size

    if record.cmd == LC_BUILD_VERSION:
        result["tools"] = _build_tools_field(record, offset)
    elif record.cmd in _SEGMENT_COMMANDS and isinstance(record.data, list):
        result["sections"] = _sections_field(record, offset)
    return result


def _build_tools_field(record, offset):
    data = record.data if isinstance(record.data, bytes) else b""
    count = int(record.cmd_obj.ntools)
    size = count * 8
    tool_bytes = data[:size]
    tools = []
    for index in range(count):
        start = index * 8
        chunk = tool_bytes[start : start + 8]  # noqa: E203
        if len(chunk) != 8:
            break
        tool, version = struct.unpack(record.endian + "II", chunk)
        tools.append(
            {
                "tool": tool,
                "tool_name": TOOL_NAMES.get(tool, str(tool)),
                "version": version,
                "version_string": format_version(version),
            }
        )
    return FieldValue("tools", tools, tools, tool_bytes, offset)


def _sections_field(record, offset):
    sections = []
    for section in record.data:
        sections.append(
            {
                "sectname": _strip_string(section.sectname),
                "segname": _strip_string(section.segname),
                "addr": int(section.addr),
                "size": int(section.size),
                "offset": int(section.offset),
                "flags": int(section.flags),
            }
        )
    raw_bytes = record.raw[offset:]
    return FieldValue("sections", sections, sections, raw_bytes, offset)


def _identity_key(record):
    if not record.known:
        return (record.cmd,)
    if record.cmd in _SEGMENT_COMMANDS:
        value = record.fields.get("segname")
        return (record.cmd, value.value if value is not None else "")
    for value in record.fields.values():
        if value.is_lc_str:
            return (record.cmd, value.value)
    return (record.cmd,)


class CommandRecord(object):
    """One load command with its exact file slice."""

    def __init__(self, header, index, lc, cmd_obj, data, raw, file_offset):
        self.index = index
        self.lc = lc
        self.cmd_obj = cmd_obj
        self.data = data
        self.raw = _as_bytes(raw)
        self.file_offset = file_offset
        self.size = int(lc.cmdsize)
        self.cmd = int(lc.cmd)
        self.command_name = LC_NAMES.get(self.cmd, str(self.cmd))
        self.endian = header.endian
        self.known = cmd_obj is not lc
        self.fields = _command_fields(self)
        self.identity = _identity_key(self)
        self.sha256 = _sha256(self.raw)

    @property
    def payload(self):
        if isinstance(self.data, bytes):
            return self.data
        return b""

    @property
    def payload_offset(self):
        if not self.known:
            return sizeof(self.lc.__class__)
        return sizeof(self.lc.__class__) + sizeof(self.cmd_obj.__class__)

    def slice_ref(self):
        return SliceRef(
            self.index,
            self.file_offset,
            self.size,
            self.sha256,
            command=self.cmd,
            command_name=self.command_name,
        )


class SliceRef(object):
    """Location and digest of one original or updated local slice."""

    def __init__(
        self, index, file_offset, size, sha256, command=None, command_name=None
    ):
        self.index = index
        self.file_offset = file_offset
        self.size = size
        self.sha256 = sha256
        self.command = command
        self.command_name = command_name

    def to_dict(self):
        return {
            "index": self.index,
            "file_offset": self.file_offset,
            "size": self.size,
            "sha256": self.sha256,
            "command": self.command,
            "command_name": self.command_name,
        }

    def format(self, label=""):
        index = "#%s" % (self.index,) if self.index is not None else "-"
        return "%s%s file_offset=0x%x size=%d sha256=%s" % (
            label,
            index,
            self.file_offset,
            self.size,
            self.sha256,
        )


class FieldChange(object):
    """One changed field, carrying its own before/after byte digests."""

    def __init__(
        self,
        name,
        before=None,
        after=None,
        before_display=None,
        after_display=None,
        before_bytes=b"",
        after_bytes=b"",
        byte_offset=0,
    ):
        self.name = name
        self.before = before
        self.after = after
        self.before_display = before if before_display is None else before_display
        self.after_display = after if after_display is None else after_display
        self.before_bytes = _as_bytes(before_bytes)
        self.after_bytes = _as_bytes(after_bytes)
        self.byte_offset = byte_offset
        self.size = max(len(self.before_bytes), len(self.after_bytes))

    @property
    def before_sha256(self):
        if not self.before_bytes:
            return None
        return _sha256(self.before_bytes)

    @property
    def after_sha256(self):
        if not self.after_bytes:
            return None
        return _sha256(self.after_bytes)

    @property
    def before_bytes_hex(self):
        return _hex(self.before_bytes)

    @property
    def after_bytes_hex(self):
        return _hex(self.after_bytes)

    @property
    def fingerprint(self):
        digest = hashlib.sha256()
        for part in (
            self.name,
            self.byte_offset,
            self.before_sha256,
            self.after_sha256,
        ):
            digest.update(_text(part).encode("utf-8"))
            digest.update(b"\x00")
        return digest.hexdigest()

    def to_dict(self):
        return {
            "name": self.name,
            "before": self.before,
            "after": self.after,
            "before_display": self.before_display,
            "after_display": self.after_display,
            "before_bytes_hex": self.before_bytes_hex,
            "after_bytes_hex": self.after_bytes_hex,
            "before_sha256": self.before_sha256,
            "after_sha256": self.after_sha256,
            "byte_offset": self.byte_offset,
            "size": self.size,
            "fingerprint": self.fingerprint,
        }

    def format_lines(self, indent="    "):
        lines = [
            "%s%s: %s -> %s"
            % (
                indent,
                self.name,
                self.before_display,
                self.after_display,
            )
        ]
        lines.append(
            "%s  before-bytes=%s sha256=%s"
            % (indent, _hex(self.before_bytes) or "-", self.before_sha256 or "-")
        )
        lines.append(
            "%s  after-bytes =%s sha256=%s"
            % (indent, _hex(self.after_bytes) or "-", self.after_sha256 or "-")
        )
        return lines


def _field_changes(before, after):
    changes = []
    names = list(before.fields.keys())
    for name in after.fields:
        if name not in before.fields:
            names.append(name)

    for name in names:
        b_value = before.fields.get(name)
        a_value = after.fields.get(name)
        if b_value is None and a_value is None:
            continue
        if b_value is None:
            changes.append(
                FieldChange(
                    name,
                    None,
                    a_value.value,
                    None,
                    a_value.display,
                    b"",
                    a_value.raw_bytes,
                    a_value.byte_offset,
                )
            )
        elif a_value is None:
            changes.append(
                FieldChange(
                    name,
                    b_value.value,
                    None,
                    b_value.display,
                    None,
                    b_value.raw_bytes,
                    b"",
                    b_value.byte_offset,
                )
            )
        elif b_value.value != a_value.value:
            changes.append(
                FieldChange(
                    name,
                    b_value.value,
                    a_value.value,
                    b_value.display,
                    a_value.display,
                    b_value.raw_bytes,
                    a_value.raw_bytes,
                    min(b_value.byte_offset, a_value.byte_offset),
                )
            )
    return changes


class Change(object):
    """A single, independently verifiable change."""

    def __init__(
        self,
        kind,
        arch,
        before=None,
        after=None,
        fields=None,
        moved=False,
        role=None,
        reason=None,
        message=None,
        incidental=False,
    ):
        if kind not in CHANGE_KINDS:
            raise ValueError("Unknown change kind: %r" % (kind,))
        self.kind = kind
        self.arch = arch
        self.before = before
        self.after = after
        self.fields = list(fields or [])
        self.moved = moved
        self.role = role
        self.reason = reason
        self.message = message
        self.incidental = incidental
        self.fingerprint = self._fingerprint()

    @property
    def command(self):
        if self.before is not None:
            return self.before.command
        if self.after is not None:
            return self.after.command
        return None

    @property
    def command_name(self):
        if self.before is not None and self.before.command_name:
            return self.before.command_name
        if self.after is not None:
            return self.after.command_name
        return "<architecture>"

    @property
    def offset_only(self):
        return self.kind == CHANGE_OFFSET_ONLY

    @property
    def semantic(self):
        return self.kind == CHANGE_SEMANTIC

    @property
    def field_semantic(self):
        return self.semantic

    @property
    def basis_removed(self):
        return self.kind == CHANGE_BASIS_REMOVED

    @property
    def comparison_basis_removed(self):
        return self.basis_removed

    @property
    def added(self):
        return self.kind == CHANGE_ADDED

    @property
    def category(self):
        return self.kind

    @property
    def evidence_sha256(self):
        values = []
        if self.before is not None and self.before.sha256:
            values.append(self.before.sha256)
        if self.after is not None and self.after.sha256:
            values.append(self.after.sha256)
        for field in self.fields:
            if field.before_sha256:
                values.append(field.before_sha256)
            if field.after_sha256:
                values.append(field.after_sha256)
        return values

    @property
    def field_fingerprints(self):
        return [field.fingerprint for field in self.fields]

    def _fingerprint(self):
        parts = [
            self.kind,
            self.arch.key,
            self.command,
            self.role,
            self.moved,
        ]
        if self.before is not None:
            parts.extend(
                ("b", self.before.index, self.before.file_offset, self.before.sha256)
            )
        if self.after is not None:
            parts.extend(
                ("a", self.after.index, self.after.file_offset, self.after.sha256)
            )
        for field in self.fields:
            parts.extend(
                (
                    "f",
                    field.name,
                    field.before_sha256,
                    field.after_sha256,
                    field.byte_offset,
                )
            )
        digest = hashlib.sha256()
        for part in parts:
            digest.update(_text(part).encode("utf-8"))
            digest.update(b"\x00")
        return digest.hexdigest()

    def to_dict(self):
        return {
            "kind": self.kind,
            "arch": self.arch.name,
            "arch_key": self.arch.key,
            "command": self.command,
            "command_name": self.command_name,
            "role": self.role,
            "moved": self.moved,
            "incidental": self.incidental,
            "reason": self.reason,
            "message": self.message,
            "before": self.before.to_dict() if self.before is not None else None,
            "after": self.after.to_dict() if self.after is not None else None,
            "fields": [field.to_dict() for field in self.fields],
            "field_fingerprints": self.field_fingerprints,
            "evidence_sha256": self.evidence_sha256,
            "fingerprint": self.fingerprint,
        }

    def format_lines(self):
        kind = {
            CHANGE_OFFSET_ONLY: "offset-only",
            CHANGE_SEMANTIC: "field-semantic",
            CHANGE_BASIS_REMOVED: "basis-removed",
            CHANGE_ADDED: "added",
        }[self.kind]
        title = "  [%s] %s" % (kind, self.command_name)
        if self.role:
            title += " (%s)" % (self.role,)
        if self.moved:
            title += " moved"
        lines = [title]
        if self.before is not None:
            lines.append("    " + self.before.format("before: "))
        else:
            lines.append("    before: -")
        if self.after is not None:
            lines.append("    " + self.after.format("after:  "))
        else:
            lines.append("    after:  -")
        if self.message:
            lines.append("    %s" % (self.message,))
        if self.reason:
            lines.append("    reason: %s" % (self.reason,))
        for field in self.fields:
            lines.extend(field.format_lines())
        return lines


class DeploymentInfo(object):
    """Normalised deployment target for one architecture."""

    def __init__(self, record, platform, minos, sdk, tools=None):
        self.record = record
        self.source_command = record.command_name
        self.platform = int(platform)
        self.platform_name = PLATFORM_NAMES.get(self.platform, str(self.platform))
        self.minos = int(minos)
        self.minos_string = format_version(self.minos)
        self.sdk = int(sdk)
        self.sdk_string = format_version(self.sdk)
        self.tools = list(tools or [])

    def same_relationship(self, other):
        return (
            self.platform == other.platform
            and self.minos == other.minos
            and self.sdk == other.sdk
        )

    def to_dict(self):
        return {
            "source_command": self.source_command,
            "platform": self.platform,
            "platform_name": self.platform_name,
            "minos": self.minos,
            "minos_string": self.minos_string,
            "sdk": self.sdk,
            "sdk_string": self.sdk_string,
            "tools": self.tools,
            "slice": self.record.slice_ref().to_dict(),
        }

    def format(self):
        return "%s %s (sdk %s) via %s" % (
            self.platform_name,
            self.minos_string,
            self.sdk_string,
            self.source_command,
        )


def _deployment_info(records):
    build_versions = [record for record in records if record.cmd == LC_BUILD_VERSION]
    for record in build_versions:
        tools = record.fields.get("tools")
        return DeploymentInfo(
            record,
            int(record.cmd_obj.platform),
            int(record.cmd_obj.minos),
            int(record.cmd_obj.sdk),
            tools.value if tools is not None else [],
        )

    for record in records:
        platform = _VERSION_MIN_PLATFORMS.get(record.cmd)
        if platform is not None:
            return DeploymentInfo(
                record,
                platform,
                int(record.cmd_obj.version),
                int(record.cmd_obj.sdk),
            )
    return None


def _deployment_status(before, after):
    if before is None and after is None:
        return "absent"
    if before is None:
        return "added"
    if after is None:
        return "removed"
    if before.source_command != after.source_command:
        return "representation" if before.same_relationship(after) else "changed"
    if not before.same_relationship(after):
        return "changed"
    return "same"


class ArchRecord(object):
    """One architecture slice and its load commands."""

    def __init__(self, header, index, header_bytes):
        self.header = header
        self.index = index
        self.cputype = int(header.header.cputype)
        self.cpusubtype = int(header.header.cpusubtype)
        self.name = CPU_TYPE_NAMES.get(self.cputype, str(self.cputype))
        self.subtype = get_cpu_subtype(self.cputype, self.cpusubtype)
        self.offset = int(header.offset)
        self.size = int(header.size)
        self.header_bytes = _as_bytes(header_bytes)
        self.header_sha256 = _sha256(self.header_bytes)
        self.commands = []

    @property
    def key(self):
        return "%s/%s" % (self.name, self.subtype)

    def slice_ref(self):
        return SliceRef(
            None,
            self.offset,
            len(self.header_bytes),
            self.header_sha256,
            command_name="<architecture>",
        )

    def to_dict(self):
        return {
            "index": self.index,
            "name": self.name,
            "cputype": self.cputype,
            "cpusubtype": self.cpusubtype,
            "subtype": self.subtype,
            "file_offset": self.offset,
            "size": self.size,
            "header_size": len(self.header_bytes),
            "header_sha256": self.header_sha256,
        }


class ArchComparison(object):
    """Comparison result for one architecture."""

    def __init__(self, before, after):
        self.before = before
        self.after = after
        self.status = "compared"
        if before is None:
            self.status = "added"
        elif after is None:
            self.status = "removed"
        self.changes = []
        self.deployment_before = None
        self.deployment_after = None
        self.deployment_status = "absent"
        self.layout_shifted = False
        self.shifted_commands = []

    @property
    def name(self):
        record = self.before or self.after
        return record.name

    @property
    def subtype(self):
        record = self.before or self.after
        return record.subtype

    @property
    def key(self):
        record = self.before or self.after
        return "%s/%s" % (record.cputype, record.cpusubtype)

    @property
    def offset_changes(self):
        return [c for c in self.changes if c.kind == CHANGE_OFFSET_ONLY]

    @property
    def semantic_changes(self):
        return [c for c in self.changes if c.kind == CHANGE_SEMANTIC]

    @property
    def removed_basis(self):
        return [c for c in self.changes if c.kind == CHANGE_BASIS_REMOVED]

    @property
    def added_changes(self):
        return [c for c in self.changes if c.kind == CHANGE_ADDED]

    def to_dict(self):
        return {
            "name": self.name,
            "subtype": self.subtype,
            "status": self.status,
            "before": self.before.to_dict() if self.before is not None else None,
            "after": self.after.to_dict() if self.after is not None else None,
            "deployment": {
                "status": self.deployment_status,
                "before": (
                    self.deployment_before.to_dict()
                    if self.deployment_before is not None
                    else None
                ),
                "after": (
                    self.deployment_after.to_dict()
                    if self.deployment_after is not None
                    else None
                ),
            },
            "layout_shifted": self.layout_shifted,
            "shifted_commands": list(self.shifted_commands),
            "changes": [change.to_dict() for change in self.changes],
        }


class ComparisonReport(object):
    """The complete local change audit."""

    def __init__(self, before, after):
        self.before = before
        self.after = after
        self.architectures = []
        self.changes = []

    @property
    def offset_changes(self):
        return [c for c in self.changes if c.kind == CHANGE_OFFSET_ONLY]

    @property
    def offset_only_changes(self):
        return self.offset_changes

    @property
    def semantic_changes(self):
        return [c for c in self.changes if c.kind == CHANGE_SEMANTIC]

    @property
    def field_changes(self):
        return self.semantic_changes

    @property
    def removed_basis(self):
        return [c for c in self.changes if c.kind == CHANGE_BASIS_REMOVED]

    @property
    def comparison_basis_removed(self):
        return self.removed_basis

    @property
    def added_changes(self):
        return [c for c in self.changes if c.kind == CHANGE_ADDED]

    @property
    def has_changes(self):
        return bool(self.changes)

    @property
    def has_semantic_changes(self):
        return any(c.kind != CHANGE_OFFSET_ONLY for c in self.changes)

    @property
    def summary(self):
        return {
            "offset": len(self.offset_changes),
            "semantic": len(self.semantic_changes),
            "removed_basis": len(self.removed_basis),
            "added": len(self.added_changes),
        }

    @property
    def fingerprints(self):
        return [change.fingerprint for change in self.changes]

    @property
    def evidence_sha256(self):
        values = []
        for change in self.changes:
            values.extend(change.evidence_sha256)
        return values

    @property
    def command_slices(self):
        """All command slices from both inputs, each with its own digest."""
        values = []
        for arch in self.architectures:
            for side, record in (("before", arch.before), ("after", arch.after)):
                if record is None:
                    continue
                for command in record.commands:
                    values.append(
                        {
                            "arch": arch.name,
                            "side": side,
                            "index": command.index,
                            "command": command.cmd,
                            "command_name": command.command_name,
                            "file_offset": command.file_offset,
                            "size": command.size,
                            "sha256": command.sha256,
                        }
                    )
        return values

    @property
    def slice_digests(self):
        return [entry["sha256"] for entry in self.command_slices]

    def to_dict(self):
        return {
            "before": self.before,
            "after": self.after,
            "has_changes": self.has_changes,
            "has_semantic_changes": self.has_semantic_changes,
            "summary": self.summary,
            "architectures": [arch.to_dict() for arch in self.architectures],
            "changes": [change.to_dict() for change in self.changes],
            "command_slices": self.command_slices,
            "fingerprints": self.fingerprints,
        }

    def format_text(self):
        lines = ["%s -> %s" % (self.before, self.after)]
        for arch in self.architectures:
            status = "" if arch.status == "compared" else " [%s]" % (arch.status,)
            lines.append("")
            lines.append("%s (%s)%s" % (arch.name, arch.subtype, status))
            if arch.deployment_before is not None or arch.deployment_after is not None:
                before = (
                    arch.deployment_before.format()
                    if arch.deployment_before is not None
                    else "-"
                )
                after = (
                    arch.deployment_after.format()
                    if arch.deployment_after is not None
                    else "-"
                )
                lines.append(
                    "  deployment: %s -> %s [%s]"
                    % (before, after, arch.deployment_status)
                )
            if arch.layout_shifted:
                lines.append(
                    "  layout: %d command(s) shifted without semantic change"
                    % (len(arch.shifted_commands),)
                )
            for change in arch.changes:
                lines.extend(change.format_lines())

        lines.append("")
        lines.append(
            "Summary: %d offset-only, %d field-semantic, %d basis-removed, "
            "%d added"
            % (
                len(self.offset_changes),
                len(self.semantic_changes),
                len(self.removed_basis),
                len(self.added_changes),
            )
        )
        lines.append(
            "Evidence: every change carries its own command/field slice "
            "SHA-256; no whole-file digest is used."
        )
        return "\n".join(lines)

    def __str__(self):
        return self.format_text()


def _read_arch_records(macho):
    records = []
    with open(macho.filename, "rb") as fh:
        for arch_index, header in enumerate(macho.headers):
            header_size = sizeof(header.mach_header) + int(header.header.sizeofcmds)
            fh.seek(int(header.offset))
            header_bytes = fh.read(header_size)
            if len(header_bytes) != header_size:
                raise MachODiffError(
                    "short architecture header slice in %r" % (macho.filename,)
                )
            arch = ArchRecord(header, arch_index, header_bytes)
            command_offset = int(header.offset) + sizeof(header.mach_header)
            for index, (lc, cmd_obj, data) in enumerate(header.commands):
                size = int(lc.cmdsize)
                fh.seek(command_offset)
                raw = fh.read(size)
                if len(raw) != size:
                    raise MachODiffError(
                        "short load command %d in %r" % (index, macho.filename)
                    )
                arch.commands.append(
                    CommandRecord(header, index, lc, cmd_obj, data, raw, command_offset)
                )
                command_offset += size
            records.append(arch)
    return records


def _pair_commands(before, after):
    pairs = []
    used_before = set()
    used_after = set()

    exact_aligned = _matching_pairs(
        [record.sha256 for record in before],
        [record.sha256 for record in after],
    )
    for before_index, after_index in exact_aligned:
        pairs.append((before[before_index], after[after_index], True, True))
        used_before.add(before_index)
        used_after.add(after_index)

    remaining_after = {}
    for index, record in enumerate(after):
        if index not in used_after:
            remaining_after.setdefault(record.sha256, []).append(index)
    for before_index, record in enumerate(before):
        if before_index in used_before:
            continue
        candidates = remaining_after.get(record.sha256)
        if candidates:
            after_index = candidates.pop(0)
            pairs.append((record, after[after_index], True, False))
            used_before.add(before_index)
            used_after.add(after_index)

    def pair_by_key(key_function):
        remaining_after = {}
        for index, record in enumerate(after):
            if index not in used_after:
                remaining_after.setdefault(key_function(record), []).append(index)
        for before_index, record in enumerate(before):
            if before_index in used_before:
                continue
            candidates = remaining_after.get(key_function(record))
            if candidates:
                after_index = candidates.pop(0)
                pairs.append((record, after[after_index], False, False))
                used_before.add(before_index)
                used_after.add(after_index)

    pair_by_key(lambda record: record.identity)
    pair_by_key(lambda record: record.cmd)

    removed = [
        record for index, record in enumerate(before) if index not in used_before
    ]
    added = [record for index, record in enumerate(after) if index not in used_after]
    pairs.sort(key=lambda item: item[0].index)
    return pairs, removed, added


def _layout_only(before, after, fields):
    if fields:
        return False
    if not before.known or not after.known:
        return False
    return any(value.is_lc_str for value in before.fields.values()) or any(
        value.is_lc_str for value in after.fields.values()
    )


def _payload_field(before, after):
    before_payload = before.payload
    after_payload = after.payload
    if not before_payload and not after_payload:
        before_payload = before.raw
        after_payload = after.raw
        offset = 0
    else:
        offset = min(before.payload_offset, after.payload_offset)
    return FieldChange(
        "payload",
        _hex(before_payload),
        _hex(after_payload),
        "%d bytes" % (len(before_payload),),
        "%d bytes" % (len(after_payload),),
        before_payload,
        after_payload,
        offset,
    )


def _compare_commands(archcmp, before, after):
    pairs, removed, added = _pair_commands(before.commands, after.commands)
    cmd_aligned = set(
        _matching_pairs(
            [r.cmd for r in before.commands], [r.cmd for r in after.commands]
        )
    )

    for before_record, after_record, exact, aligned in pairs:
        position_aligned = (before_record.index, after_record.index) in cmd_aligned
        moved = not position_aligned and (
            before_record.index != after_record.index
            or before_record.file_offset != after_record.file_offset
        )

        if exact:
            if moved:
                archcmp.changes.append(
                    Change(
                        CHANGE_OFFSET_ONLY,
                        archcmp,
                        before=before_record.slice_ref(),
                        after=after_record.slice_ref(),
                        moved=True,
                        reason="load command moved; payload is byte-identical",
                    )
                )
            elif (
                before_record.index == after_record.index
                and before_record.file_offset != after_record.file_offset
            ):
                archcmp.changes.append(
                    Change(
                        CHANGE_OFFSET_ONLY,
                        archcmp,
                        before=before_record.slice_ref(),
                        after=after_record.slice_ref(),
                        incidental=True,
                        reason="load command shifted; payload is byte-identical",
                    )
                )
            elif (
                before_record.index != after_record.index
                or before_record.file_offset != after_record.file_offset
            ):
                archcmp.layout_shifted = True
                archcmp.shifted_commands.append(before_record.command_name)
            continue

        fields = _field_changes(before_record, after_record)
        if fields:
            archcmp.changes.append(
                Change(
                    CHANGE_SEMANTIC,
                    archcmp,
                    before=before_record.slice_ref(),
                    after=after_record.slice_ref(),
                    fields=fields,
                    moved=moved,
                    reason="load command payload has different field values",
                )
            )
        elif _layout_only(before_record, after_record, fields):
            archcmp.changes.append(
                Change(
                    CHANGE_OFFSET_ONLY,
                    archcmp,
                    before=before_record.slice_ref(),
                    after=after_record.slice_ref(),
                    moved=moved,
                    reason="command payload relocated inside the load command",
                )
            )
        else:
            archcmp.changes.append(
                Change(
                    CHANGE_SEMANTIC,
                    archcmp,
                    before=before_record.slice_ref(),
                    after=after_record.slice_ref(),
                    fields=[_payload_field(before_record, after_record)],
                    moved=moved,
                    reason="unparsed or opaque command payload changed",
                )
            )

    for record in removed:
        archcmp.changes.append(
            Change(
                CHANGE_BASIS_REMOVED,
                archcmp,
                before=record.slice_ref(),
                reason="load command is absent from the after file",
            )
        )
    for record in added:
        archcmp.changes.append(
            Change(
                CHANGE_ADDED,
                archcmp,
                after=record.slice_ref(),
                reason="load command did not exist in the before file",
            )
        )


def _deployment_field(
    name, before_value, after_value, before_display, after_display, endian
):
    return FieldChange(
        name,
        before_value,
        after_value,
        before_display,
        after_display,
        _u32_bytes(before_value, endian),
        _u32_bytes(after_value, endian),
    )


def _removed_deployment_fields(info):
    fields = []
    for name in ("platform", "minos", "sdk"):
        field_name = name
        value = info.record.fields.get(field_name)
        if value is None and name == "minos":
            field_name = "version"
            value = info.record.fields.get(field_name)
        if value is not None:
            fields.append(
                FieldChange(
                    field_name,
                    value.value,
                    None,
                    value.display,
                    None,
                    value.raw_bytes,
                    b"",
                    value.byte_offset,
                )
            )
    return fields


def _added_deployment_fields(info):
    fields = []
    for name in ("platform", "minos", "sdk"):
        field_name = name
        value = info.record.fields.get(field_name)
        if value is None and name == "minos":
            field_name = "version"
            value = info.record.fields.get(field_name)
        if value is not None:
            fields.append(
                FieldChange(
                    field_name,
                    None,
                    value.value,
                    None,
                    value.display,
                    b"",
                    value.raw_bytes,
                    value.byte_offset,
                )
            )
    return fields


def _synthetic_deployment_change(archcmp, before_info, after_info, reason):
    fields = []
    if before_info is not None and after_info is not None:
        endian = before_info.record.endian
        if before_info.source_command != after_info.source_command:
            fields.append(
                FieldChange(
                    "source_command",
                    before_info.source_command,
                    after_info.source_command,
                    before_info.source_command,
                    after_info.source_command,
                    before_info.record.raw,
                    after_info.record.raw,
                )
            )
        for name in ("platform", "minos", "sdk"):
            before_value = getattr(before_info, name)
            after_value = getattr(after_info, name)
            if before_value != after_value:
                before_display = getattr(before_info, name + "_string", before_value)
                after_display = getattr(after_info, name + "_string", after_value)
                if name == "platform":
                    before_display = before_info.platform_name
                    after_display = after_info.platform_name
                fields.append(
                    _deployment_field(
                        name,
                        before_value,
                        after_value,
                        before_display,
                        after_display,
                        endian,
                    )
                )
    return Change(
        CHANGE_SEMANTIC,
        archcmp,
        before=before_info.record.slice_ref() if before_info else None,
        after=after_info.record.slice_ref() if after_info else None,
        fields=fields,
        role="deployment",
        reason=reason,
    )


def _apply_deployment(archcmp):
    before_info = archcmp.deployment_before
    after_info = archcmp.deployment_after
    status = _deployment_status(before_info, after_info)
    archcmp.deployment_status = status

    if status == "same":
        return

    if status == "removed":
        for change in archcmp.changes:
            if (
                change.kind == CHANGE_BASIS_REMOVED
                and change.command == before_info.record.cmd
            ):
                change.role = "deployment"
                change.message = (
                    "deployment declaration removed; no comparable deployment "
                    "basis remains for %s" % (archcmp.name,)
                )
                change.fields = _removed_deployment_fields(before_info)
                change.fingerprint = change._fingerprint()
                return
        archcmp.changes.append(
            Change(
                CHANGE_BASIS_REMOVED,
                archcmp,
                before=before_info.record.slice_ref(),
                role="deployment",
                fields=_removed_deployment_fields(before_info),
                message=(
                    "deployment declaration removed; no comparable deployment "
                    "basis remains for %s" % (archcmp.name,)
                ),
            )
        )
        return

    if status == "added":
        for change in archcmp.changes:
            if change.kind == CHANGE_ADDED and change.command == after_info.record.cmd:
                change.role = "deployment"
                change.fields = _added_deployment_fields(after_info)
                change.fingerprint = change._fingerprint()
                return
        archcmp.changes.append(
            Change(
                CHANGE_ADDED,
                archcmp,
                after=after_info.record.slice_ref(),
                role="deployment",
                fields=_added_deployment_fields(after_info),
            )
        )
        return

    if before_info is not None and after_info is not None:
        if before_info.source_command != after_info.source_command:
            removed_change = None
            added_change = None
            for change in archcmp.changes:
                if (
                    change.kind == CHANGE_BASIS_REMOVED
                    and change.command == before_info.record.cmd
                ):
                    removed_change = change
                elif (
                    change.kind == CHANGE_ADDED
                    and change.command == after_info.record.cmd
                ):
                    added_change = change
            if removed_change is not None and added_change is not None:
                archcmp.changes.remove(removed_change)
                archcmp.changes.remove(added_change)
            archcmp.changes.append(
                _synthetic_deployment_change(
                    archcmp,
                    before_info,
                    after_info,
                    "deployment declaration representation changed",
                )
            )
            return

        for change in archcmp.changes:
            if (
                change.kind == CHANGE_SEMANTIC
                and change.command == before_info.record.cmd
            ):
                change.role = "deployment"
                change.message = "deployment target for %s changed" % (archcmp.name,)
                change.fingerprint = change._fingerprint()
                return
        archcmp.changes.append(
            _synthetic_deployment_change(
                archcmp,
                before_info,
                after_info,
                "deployment target changed",
            )
        )


def _compare_architectures(before_arch, after_arch):
    archcmp = ArchComparison(before_arch, after_arch)
    archcmp.deployment_before = (
        _deployment_info(before_arch.commands) if before_arch is not None else None
    )
    archcmp.deployment_after = (
        _deployment_info(after_arch.commands) if after_arch is not None else None
    )

    if before_arch is not None and after_arch is not None:
        _compare_commands(archcmp, before_arch, after_arch)
    elif before_arch is not None:
        archcmp.changes.append(
            Change(
                CHANGE_BASIS_REMOVED,
                archcmp,
                before=before_arch.slice_ref(),
                role="architecture",
                fields=(
                    _removed_deployment_fields(archcmp.deployment_before)
                    if archcmp.deployment_before is not None
                    else []
                ),
                message=(
                    "architecture slice removed; no comparable basis remains "
                    "for %s" % (before_arch.name,)
                ),
            )
        )
        archcmp.deployment_status = "removed"
        return archcmp
    else:
        archcmp.changes.append(
            Change(
                CHANGE_ADDED,
                archcmp,
                after=after_arch.slice_ref(),
                role="architecture",
                fields=(
                    _added_deployment_fields(archcmp.deployment_after)
                    if archcmp.deployment_after is not None
                    else []
                ),
                message="architecture slice added; no before basis exists",
            )
        )
        archcmp.deployment_status = "added"
        return archcmp

    _apply_deployment(archcmp)
    return archcmp


def _read_macho(value, label):
    if isinstance(value, MachO):
        return value
    if hasattr(os, "PathLike") and isinstance(value, os.PathLike):
        value = os.fspath(value)
    if isinstance(value, string_types):
        try:
            return MachO(value, allow_unknown_load_commands=True)
        except (IOError, OSError, ValueError) as exc:
            raise MachODiffError("cannot read %s %r: %s" % (label, value, exc))
    if isinstance(value, (bytes, bytearray)):
        return _read_bytes(bytes(value), label)
    if hasattr(value, "read"):
        return _read_bytes(value.read(), label)
    raise MachODiffError("unsupported %s input: %r" % (label, type(value)))


def _read_bytes(data, label):
    fd, path = tempfile.mkstemp(prefix="macholib-diff-")
    keep = False
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
        macho = MachO(path, allow_unknown_load_commands=True)
        macho._machodiff_temp_path = path
        macho._machodiff_display_name = "<%s>" % (label,)
        keep = True
        return macho
    except (IOError, OSError, ValueError) as exc:
        raise MachODiffError("cannot read %s bytes: %s" % (label, exc))
    finally:
        if not keep:
            try:
                os.unlink(path)
            except OSError:
                pass


def compare_macho(before, after):
    """
    Compare two Mach-O files (or load-command slices) locally.

    Both arguments can be a path, a :class:`macholib.MachO.MachO` instance,
    a bytes object, or a file-like object.  The returned report contains
    per-architecture and per-command changes with local slice digests.
    """
    before_macho = None
    after_macho = None
    try:
        before_macho = _read_macho(before, "before")
        after_macho = _read_macho(after, "after")
        before_archs = _read_arch_records(before_macho)
        after_archs = _read_arch_records(after_macho)
    finally:
        for macho in (before_macho, after_macho):
            if macho is None:
                continue
            path = getattr(macho, "_machodiff_temp_path", None)
            if path is not None:
                try:
                    os.unlink(path)
                except OSError:
                    pass

    report = ComparisonReport(
        getattr(before_macho, "_machodiff_display_name", before_macho.filename),
        getattr(after_macho, "_machodiff_display_name", after_macho.filename),
    )

    before_by_key = OrderedDict()
    after_by_key = OrderedDict()
    for arch in before_archs:
        before_by_key.setdefault(arch.key, []).append(arch)
    for arch in after_archs:
        after_by_key.setdefault(arch.key, []).append(arch)

    keys = list(before_by_key.keys())
    for key in after_by_key:
        if key not in before_by_key:
            keys.append(key)

    for key in keys:
        before_list = list(before_by_key.get(key, []))
        after_list = list(after_by_key.get(key, []))
        count = max(len(before_list), len(after_list))
        for index in range(count):
            before_arch = before_list[index] if index < len(before_list) else None
            after_arch = after_list[index] if index < len(after_list) else None
            archcmp = _compare_architectures(before_arch, after_arch)
            report.architectures.append(archcmp)
            report.changes.extend(archcmp.changes)

    return report


def compare_data(before, after):
    """Convenience wrapper for two in-memory Mach-O byte strings."""
    return compare_macho(before, after)


def diff_macho(before, after):
    return compare_macho(before, after)


compare = compare_macho
diff = compare_macho


class MachODiff(object):
    """Reusable wrapper around :func:`compare_macho`."""

    def __init__(self, before, after):
        self.before = before
        self.after = after

    def compare(self):
        return compare_macho(self.before, self.after)


def _build_parser():
    parser = argparse.ArgumentParser(
        prog="macho-diff",
        description="Compare Mach-O load commands using local slice evidence.",
    )
    parser.add_argument("before", help="original Mach-O file")
    parser.add_argument("after", help="updated Mach-O file")
    parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="emit a machine readable report",
    )
    parser.add_argument(
        "--fail-on",
        choices=("any", "semantic", "removed", "never"),
        default="semantic",
        help=(
            "exit with status 1 when this class of change is present "
            "(default: semantic; offset-only is considered benign)"
        ),
    )
    return parser


def main(argv=None):
    parser = _build_parser()
    args = parser.parse_args(argv)
    try:
        report = compare_macho(args.before, args.after)
    except MachODiffError as exc:
        print("macho-diff: %s" % (exc,), file=sys.stderr)
        return 2

    if args.as_json:
        print(json.dumps(report.to_dict(), indent=2, sort_keys=True))
    else:
        print(report.format_text())

    if args.fail_on == "any":
        return 1 if report.has_changes else 0
    if args.fail_on == "semantic":
        return 1 if report.has_semantic_changes else 0
    if args.fail_on == "removed":
        return 1 if report.removed_basis else 0
    return 0


if __name__ == "__main__":
    sys.exit(main())
