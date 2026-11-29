#    This file is part of python-registry.
#
#   Licensed under the Apache License, Version 2.0 (the "License");
#   you may not use this file except in compliance with the License.
#   You may obtain a copy of the License at
#
#       http://www.apache.org/licenses/LICENSE-2.0
#
#   Unless required by applicable law or agreed to in writing, software
#   distributed under the License is distributed on an "AS IS" BASIS,
#   WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
#   See the License for the specific language governing permissions and
#   limitations under the License.
"""Lossless views of ``REG_MULTI_SZ`` data.

The historical :meth:`VKRecord.data` API turns a multi-string into a Python
list.  That is convenient, but it discards the difference between an empty
member, the terminator that ends the list, and bytes stored after the
terminator.  The classes in this module keep those details available.

Nothing here changes the legacy API.  A fidelity view is an *additional*
representation that can be serialised and loaded again without losing the
original byte layout or the source offset of each member.
"""
from __future__ import print_function
from __future__ import unicode_literals
from __future__ import absolute_import

import json
import struct


MULTI_SZ_FORMAT = "python-registry.reg_multi_sz_fidelity"
MULTI_SZ_FORMAT_VERSION = 1
MULTI_SZ_ENCODING = "utf-16le"


def _to_bytes(value):
    """Return ``value`` as bytes, accepting the hex form used by exports."""
    if value is None:
        return b""
    if isinstance(value, bytes):
        return value
    if isinstance(value, bytearray):
        return bytes(value)
    if isinstance(value, memoryview):
        return value.tobytes()
    if isinstance(value, str):
        return bytes.fromhex(value)
    raise TypeError("expected bytes or a hexadecimal string")


def _to_hex(value):
    if value is None:
        return None
    return bytes(value).hex()


def _unit_bytes(units):
    if not units:
        return b""
    return struct.pack("<%dH" % len(units), *[int(u) for u in units])


class CodeUnit(int):
    """A UTF-16LE code unit with its position in the value data.

    It is an ``int`` subclass so ``view.code_units[0] == 0x41`` works just
    like an ordinary list of units, while ``.byte_offset`` and ``.raw`` keep
    the encoding information needed for a forensic report.
    """

    def __new__(cls, value, index=0, byte_offset=0, raw=None):
        obj = int.__new__(cls, value)
        obj.value = int(value)
        obj.index = index
        obj.unit_index = index
        obj.byte_offset = byte_offset
        obj.offset = byte_offset
        if raw is None:
            raw = struct.pack("<H", int(value) & 0xFFFF)
        obj.raw = bytes(raw)
        obj.is_null = (int(value) == 0)
        return obj

    def to_dict(self):
        return {
            "index": self.index,
            "value": int(self),
            "byte_offset": self.byte_offset,
            "raw": _to_hex(self.raw),
            "null": self.is_null,
        }

    def __repr__(self):
        return "CodeUnit(0x%04x, byte_offset=0x%x)" % (int(self), self.byte_offset)


class MultiSZMember(str):
    """One NUL-delimited member of a multi-string.

    This is a ``str`` subclass, which keeps comparisons such as
    ``view.members[0] == "foo"`` natural.  Empty members are represented by
    ``""`` and remain distinct from a missing member because the object also
    carries byte and code-unit boundaries.
    """

    def __new__(cls, text, index=0, start=0, end=0, start_unit=0, end_unit=0,
                terminator=None, terminator_unit=None, terminated=False,
                raw=b"", code_units=None, base_offset=None, valid=True,
                decode_error=None):
        obj = str.__new__(cls, text)
        obj.index = index
        obj.text = str(obj)
        obj.value = str(obj)
        obj.start = start
        obj.end = end
        obj.begin = start
        obj.finish = end
        obj.start_byte = start
        obj.end_byte = end
        obj.start_offset = start
        obj.end_offset = end
        obj.start_unit = start_unit
        obj.end_unit = end_unit
        obj.span = (start_unit, end_unit)
        obj.length = end - start
        obj.byte_length = obj.length
        obj.offset = start
        obj.terminator = terminator
        obj.terminator_unit = terminator_unit
        obj.terminator_offset = terminator
        obj.terminator_byte = terminator
        obj.terminator_end = (None if terminator is None else terminator + 2)
        obj.record_end = (end if terminator is None else terminator + 2)
        obj.terminated = bool(terminated)
        obj.unterminated = not obj.terminated
        obj.raw = bytes(raw)
        obj.bytes = obj.raw
        obj.data = obj.raw
        obj.code_units = list(code_units or [])
        obj.units = obj.code_units
        obj.empty = (len(obj) == 0)
        obj.is_empty = obj.empty
        obj.valid = bool(valid)
        obj.decode_error = decode_error
        obj.base_offset = base_offset
        if base_offset is None:
            obj.absolute_start = None
            obj.absolute_end = None
            obj.absolute_terminator = None
        else:
            obj.absolute_start = base_offset + start
            obj.absolute_end = base_offset + end
            obj.absolute_terminator = (None if terminator is None
                                       else base_offset + terminator)
        obj.complete = bool(valid)
        obj.provenance = {
            "start": start,
            "end": end,
            "start_unit": start_unit,
            "end_unit": end_unit,
            "terminator": terminator,
            "absolute_start": obj.absolute_start,
            "absolute_end": obj.absolute_end,
            "byte_length": end - start,
        }
        obj.source = obj.provenance
        return obj

    def to_dict(self):
        return {
            "index": self.index,
            "text": self.text,
            "value": self.value,
            "empty": self.empty,
            "start": self.start,
            "end": self.end,
            "start_unit": self.start_unit,
            "end_unit": self.end_unit,
            "terminator": self.terminator,
            "terminator_unit": self.terminator_unit,
            "terminated": self.terminated,
            "valid": self.valid,
            "decode_error": self.decode_error,
            "raw": _to_hex(self.raw),
            "code_units": [int(u) for u in self.code_units],
            "absolute_start": self.absolute_start,
            "absolute_end": self.absolute_end,
            "source_ranges": list(getattr(self, "source_ranges", [])),
            "provenance": dict(self.provenance),
        }

    def __repr__(self):
        return ("MultiSZMember(%r, start=0x%x, end=0x%x, "
                "terminator=%r)" %
                (self.text, self.start, self.end, self.terminator))


class MultiSZTerminator(int):
    """The end marker of a multi-string.

    The integer value is the first unit of the terminating NUL run.  For a
    normal ``REG_MULTI_SZ`` this run has two units (the last member's NUL and
    the list's empty-string terminator).  Extra NULs are retained as trailing
    bytes and are not part of this object.
    """

    def __new__(cls, start_unit, end_unit, kind="double_null",
                member_terminator_unit=None, end_marker_unit=None,
                raw=b"", byte_offset=0):
        obj = int.__new__(cls, start_unit)
        obj.start = byte_offset
        obj.end = byte_offset + len(raw)
        obj.start_byte = obj.start
        obj.end_byte = obj.end
        obj.start_unit = start_unit
        obj.end_unit = end_unit
        obj.byte_offset = byte_offset
        obj.byte_length = len(raw)
        obj.length = len(raw)
        obj.kind = kind
        obj.marker_kind = kind
        obj.member_terminator_unit = member_terminator_unit
        obj.end_marker_unit = end_marker_unit
        obj.raw = bytes(raw)
        obj.code_units = [0] * max(0, end_unit - start_unit)
        obj.is_double_null = (kind == "double_null")
        obj.is_single_null = (kind == "single_null")
        obj.present = (kind != "none")
        return obj

    def to_dict(self):
        return {
            "start": self.start,
            "end": self.end,
            "start_unit": self.start_unit,
            "end_unit": self.end_unit,
            "byte_offset": self.byte_offset,
            "byte_length": self.byte_length,
            "kind": self.kind,
            "member_terminator_unit": self.member_terminator_unit,
            "end_marker_unit": self.end_marker_unit,
            "raw": _to_hex(self.raw),
        }

    def __repr__(self):
        return ("MultiSZTerminator(kind=%r, units=%d..%d, "
                "bytes=0x%x..0x%x)" %
                (self.kind, self.start_unit, self.end_unit,
                 self.start, self.end))


class DataExtent(object):
    """A contiguous run of value-data bytes and its hive location."""

    def __init__(self, logical_start, logical_end, absolute_offset, data):
        self.logical_start = logical_start
        self.logical_end = logical_end
        self.start = logical_start
        self.end = logical_end
        self.absolute_offset = absolute_offset
        self.absolute_start = absolute_offset
        self.length = logical_end - logical_start
        self.data = bytes(data)

    def to_dict(self):
        return {
            "logical_start": self.logical_start,
            "logical_end": self.logical_end,
            "absolute_offset": self.absolute_offset,
            "length": self.length,
        }

    def __repr__(self):
        return ("DataExtent(logical=0x%x..0x%x, absolute=0x%x)" %
                (self.logical_start, self.logical_end, self.absolute_offset))


class RawDataSlice(object):
    """The result of a byte-range read from a registry value.

    ``data`` is only the bytes that were actually present.  ``missing_ranges``
    and ``missing_bytes`` describe the part of the request that could not be
    read, so a zero-length result is not mistaken for a genuinely empty
    string.
    """

    def __init__(self, data, requested_offset, requested_length,
                 declared_length, available_length, missing_ranges,
                 extents=None, base_offset=None, storage=None,
                 overrun=0):
        self.data = bytes(data)
        self.raw = self.data
        self.requested_offset = requested_offset
        self.requested_length = requested_length
        self.requested_end = requested_offset + requested_length
        self.declared_length = declared_length
        self.available_length = available_length
        self.missing_ranges = list(missing_ranges)
        self.missing_bytes = sum(end - start for start, end in self.missing_ranges)
        self.extents = list(extents or [])
        self.base_offset = base_offset
        self.storage = storage
        self.overrun = overrun
        self.complete = (self.missing_bytes == 0)
        self.has_data = (len(self.data) > 0)
        self.present = (self.has_data or self.complete)
        self.is_partial = not self.complete
        self.is_empty = (len(self.data) == 0 and self.complete)
        self.empty = self.is_empty

    def to_dict(self):
        return {
            "data": _to_hex(self.data),
            "requested_offset": self.requested_offset,
            "requested_length": self.requested_length,
            "declared_length": self.declared_length,
            "available_length": self.available_length,
            "missing_bytes": self.missing_bytes,
            "missing_ranges": [list(r) for r in self.missing_ranges],
            "complete": self.complete,
            "base_offset": self.base_offset,
            "storage": self.storage,
            "overrun": self.overrun,
            "extents": [e.to_dict() for e in self.extents],
        }

    def __repr__(self):
        return ("RawDataSlice(bytes=%d, requested=%d..%d, missing=%d)" %
                (len(self.data), self.requested_offset,
                 self.requested_end, self.missing_bytes))


def _decode_member(raw, units):
    try:
        return raw.decode("utf-16le"), True, None
    except UnicodeDecodeError as exc:
        text = raw.decode("utf-16le", "replace")
        return text, False, str(exc)


class RegMultiSZView(object):
    """A lossless view of REG_MULTI_SZ value bytes.

    The important pieces of layout are exposed independently:

    * ``code_units`` / ``encoding_units`` - every complete UTF-16LE unit;
    * ``members`` - NUL-delimited member boundaries, including empty members;
    * ``terminator`` / ``end_marker`` - the NUL run which ends the list;
    * ``trailing_bytes`` - bytes stored after the end marker.

    ``declared_length`` is the length recorded in the VK record.  When fewer
    bytes are available, ``missing_bytes`` is non-zero rather than silently
    treating the value as an empty string.
    """

    def __init__(self, raw=None, declared_length=None, base_offset=None,
                 extents=None, storage=None, overrun=0,
                 requested_offset=0, missing_ranges=None, **kwargs):
        if raw is None:
            raw = kwargs.get("data", kwargs.get("raw_bytes"))
        if raw is None:
            units = kwargs.get("units", kwargs.get("code_units"))
            if units is not None:
                raw = _unit_bytes(units)
                odd = kwargs.get("odd_byte")
                if odd is not None:
                    raw += bytes(bytearray([int(odd) & 0xFF]))
        if raw is None:
            raw = b""
        self.raw = _to_bytes(raw)
        self.raw_bytes = self.raw
        self.raw_data = self.raw
        self.bytes = self.raw
        self.data = self.raw
        self.encoding = MULTI_SZ_ENCODING
        self.base_offset = base_offset
        self.absolute_offset = base_offset
        if extents is None:
            extents = kwargs.get("extents") or []
        self.extents = []
        for extent in extents:
            if isinstance(extent, dict):
                start = extent.get("logical_start", extent.get("start", 0))
                end = extent.get("logical_end", extent.get("end", start))
                self.extents.append(DataExtent(
                    start, end, extent.get("absolute_offset"), b""))
            else:
                self.extents.append(extent)
        self.storage = storage
        if storage is None:
            self.storage = kwargs.get("storage")
        self.requested_offset = requested_offset
        if declared_length is None:
            declared_length = kwargs.get("declared_length")
        if declared_length is None:
            declared_length = len(self.raw)
        self.declared_length = int(declared_length)
        self.declared = self.declared_length
        self.data_length = self.declared_length
        self.raw_length = len(self.raw)
        self.overrun = max(overrun, len(self.raw) - self.declared_length)
        self.available_length = len(self.raw)
        self.available = self.available_length
        self.source_declared_length = self.declared_length
        self.declared_units = self.declared_length // 2
        if missing_ranges is None:
            missing_ranges = kwargs.get("missing_ranges")
        if missing_ranges is None:
            missing = max(0, self.declared_length - self.available_length)
            missing_ranges = ([] if missing == 0 else
                              [(self.available_length, self.declared_length)])
        self.missing_ranges = [tuple(r) for r in missing_ranges]
        self.missing_bytes = sum(end - start
                                 for start, end in self.missing_ranges)
        self.missing_length = self.missing_bytes
        self.missing = self.missing_bytes
        self.complete = (self.missing_bytes == 0)
        self.is_partial = not self.complete
        self.partial = self.is_partial
        self.truncated = (self.available_length < self.declared_length)

        self.code_units = []
        self.encoding_units = self.code_units
        unit_count = self.available_length // 2
        for index in range(unit_count):
            offset = index * 2
            value = struct.unpack_from("<H", self.raw, offset)[0]
            self.code_units.append(CodeUnit(value, index, offset,
                                            self.raw[offset:offset + 2]))
        self.units = self.code_units
        self.raw_units = self.code_units
        self.unit_values = [int(u) for u in self.code_units]
        self.available_units = len(self.code_units)
        self.null_units = [self.code_units[i]
                           for i, u in enumerate(self.code_units)
                           if int(u) == 0]
        self.nul_units = self.null_units
        self.null_positions = self.null_units

        self.odd_byte = None
        self.odd_byte_offset = None
        self.odd_tail = b""
        self.stranded_byte = None
        if self.available_length % 2:
            self.odd_byte_offset = self.available_length - 1
            self.odd_byte = self.raw[-1]
            self.odd_tail = self.raw[-1:]
            self.stranded_byte = self.odd_byte
        self.odd = self.odd_byte
        self.odd_offset = self.odd_byte_offset

        self._parse_members()
        self.decode_error = None
        for member in self.members:
            if not member.valid:
                self.decode_error = member.decode_error
                break
        self.valid = (self.decode_error is None)

    @classmethod
    def from_bytes(cls, raw, declared_length=None, base_offset=None,
                   extents=None, storage=None, overrun=0):
        return cls(raw, declared_length=declared_length,
                   base_offset=base_offset, extents=extents,
                   storage=storage, overrun=overrun)

    @classmethod
    def from_units(cls, units, odd_byte=None, trailing_bytes=b"",
                   declared_length=None, base_offset=None, extents=None,
                   storage=None, overrun=0):
        raw = _unit_bytes(units)
        if odd_byte is not None:
            raw += bytes(bytearray([int(odd_byte) & 0xFF]))
        raw += _to_bytes(trailing_bytes)
        return cls(raw, declared_length=declared_length,
                   base_offset=base_offset, extents=extents,
                   storage=storage, overrun=overrun)

    @classmethod
    def from_value(cls, value, overrun=0):
        """Build a view from a RegistryValue or VKRecord-like object."""
        if hasattr(value, "multi_sz_view"):
            return value.multi_sz_view(overrun=overrun)
        data = value.raw_data_slice(overrun=overrun)
        return cls.from_raw_slice(data)

    @classmethod
    def from_raw_slice(cls, raw_slice):
        extents = getattr(raw_slice, "extents", None)
        view = cls(raw_slice.data,
                   declared_length=getattr(raw_slice, "declared_length",
                                           len(raw_slice.data)),
                   base_offset=getattr(raw_slice, "base_offset", None),
                   extents=extents,
                   storage=getattr(raw_slice, "storage", None),
                   overrun=getattr(raw_slice, "overrun", 0),
                   requested_offset=getattr(raw_slice, "requested_offset", 0),
                   missing_ranges=getattr(raw_slice, "missing_ranges", None))
        view.requested_length = getattr(raw_slice, "requested_length",
                                        len(raw_slice.data))
        view.source_declared_length = view.declared_length
        view.slice_offset = getattr(raw_slice, "requested_offset", 0)
        return view

    def _parse_members(self):
        units = self.code_units
        total = len(units)
        last_non_null = None
        for index in range(total - 1, -1, -1):
            if int(units[index]) != 0:
                last_non_null = index
                break

        if last_non_null is None:
            run_start = 0
            run_length = total
        else:
            run_start = last_non_null + 1
            run_length = total - run_start

        self.first_double_null = None
        self.double_nulls = []
        self.double_null_runs = []
        for index in range(total - 1):
            if int(units[index]) == 0 and int(units[index + 1]) == 0:
                if self.first_double_null is None:
                    self.first_double_null = index
                self.double_nulls.append(index)
                self.double_null_runs.append((index, index + 2))
        self.first_double_null_byte_offset = (None if self.first_double_null is None
                                              else self.first_double_null * 2)
        self.double_null_byte_offsets = [i * 2 for i in self.double_nulls]
        if self.first_double_null is None:
            self.bytes_after_first_double_null = b""
        else:
            self.bytes_after_first_double_null = self.raw[
                (self.first_double_null + 2) * 2:]

        if run_length >= 2:
            kind = "double_null"
            term_start = run_start
            term_end = run_start + 2
            member_end = run_start + 1
            member_term = run_start
            end_marker_unit = run_start + 1
        elif self.double_nulls:
            # A double NUL earlier in the value ended the list, but non-NUL
            # units follow it.  Keep those bytes as an abnormal tail rather
            # than silently turning them into extra members.
            term_start = self.double_nulls[-1]
            term_end = term_start + 2
            member_end = term_start + 1
            member_term = term_start
            end_marker_unit = term_start + 1
            kind = "double_null"
        elif run_length == 1:
            kind = "single_null"
            term_start = run_start
            term_end = run_start + 1
            member_end = run_start + 1
            member_term = run_start
            end_marker_unit = None
        else:
            kind = "none"
            term_start = total
            term_end = total
            member_end = total
            member_term = None
            end_marker_unit = None

        term_byte_start = term_start * 2
        term_byte_end = term_end * 2
        term_raw = self.raw[term_byte_start:term_byte_end]
        self.terminator = MultiSZTerminator(term_start, term_end,
                                            kind=kind,
                                            member_terminator_unit=member_term,
                                            end_marker_unit=end_marker_unit,
                                            raw=term_raw,
                                            byte_offset=term_byte_start)
        self.end_marker = self.terminator
        self.end_marker_span = (term_start, term_end)
        self.termination = self.terminator
        self.terminator_span = (term_start, term_end)
        self.list_terminator = self.terminator
        self.termination_marker = self.terminator
        self.list_end_marker = self.terminator
        self.end_markers = [self.terminator]
        self.end_marker_unit = end_marker_unit
        self.end_marker_offset = (None if end_marker_unit is None
                                  else end_marker_unit * 2)
        self.end_marker_position = self.end_marker_unit
        self.end_marker_positions = ([] if end_marker_unit is None
                                     else [end_marker_unit])
        self.terminator_offset = term_byte_start
        self.terminator_start = term_byte_start
        self.terminator_end = term_byte_end
        self.terminator_kind = kind
        self.has_terminator = (kind != "none")
        self.has_end_marker = (end_marker_unit is not None)
        self.terminators = list(self.null_units)
        self.null_byte_offsets = [i * 2 for i in self.null_units]
        self.terminator_bytes = self.null_byte_offsets

        members = []
        current_start = 0
        segment_units = units[:member_end]
        for index, unit in enumerate(segment_units):
            if int(unit) != 0:
                continue
            member_units = segment_units[current_start:index]
            members.append(self._make_member(
                len(members), current_start, index, index, True,
                member_units, current_start * 2, index * 2))
            current_start = index + 1
        if current_start < len(segment_units):
            member_units = segment_units[current_start:]
            members.append(self._make_member(
                len(members), current_start, len(segment_units), None, False,
                member_units, current_start * 2, len(segment_units) * 2))

        self.members = members
        if self.first_double_null is None:
            self.members_before_first_double_null = list(members)
        else:
            boundary = self.first_double_null * 2
            self.members_before_first_double_null = [
                m for m in members if m.terminator is not None and
                m.terminator <= boundary]
        self.strings = [str(m) for m in members]
        self.decoded = self.strings
        self.is_empty = (len(self.raw) == 0 and self.missing_bytes == 0)
        self.empty = self.is_empty
        self.has_data = (len(self.raw) > 0)
        self.is_missing = (self.missing_bytes > 0)
        self.present = True
        self.has_empty_members = any(m.empty for m in members)
        self.member_boundaries = [(m.start, m.end) for m in members]
        self.member_spans = [{"start": m.start, "end": m.end,
                              "start_unit": m.start_unit,
                              "end_unit": m.end_unit,
                              "terminator": m.terminator}
                             for m in members]
        self.member_offsets = self.member_spans
        self.boundaries = self.member_spans

        trailing_start = term_byte_end
        if trailing_start > self.available_length:
            trailing_start = self.available_length
        self.trailing_bytes = self.raw[trailing_start:]
        self.trailing_start = trailing_start
        self.trailing = self.trailing_bytes
        self.trailing_data = self.trailing_bytes
        self.trailing_bytes_after_terminator = self.trailing_bytes
        self.trailing_raw = self.trailing_bytes
        self.tail = self.trailing_bytes
        self.abnormal_tail = self.trailing_bytes
        self.trailing_units = []
        for index in range(term_end, total):
            self.trailing_units.append(units[index])
        if self.odd_byte_offset is not None and self.odd_byte_offset >= trailing_start:
            self.trailing_odd_byte = self.odd_byte
        else:
            self.trailing_odd_byte = None

    def _make_member(self, index, start_unit, end_unit, terminator_unit,
                     terminated, member_units, start, end):
        raw = self.raw[start:end]
        text, valid, error = _decode_member(raw, member_units)
        member = MultiSZMember(text,
                               index=index,
                               start=start,
                               end=end,
                               start_unit=start_unit,
                               end_unit=end_unit,
                               terminator=(None if terminator_unit is None
                                           else terminator_unit * 2),
                               terminator_unit=terminator_unit,
                               terminated=terminated,
                               raw=raw,
                               code_units=[int(u) for u in member_units],
                               base_offset=self.base_offset,
                               valid=valid,
                               decode_error=error)
        member.source_ranges = self._source_ranges(start, end)
        member.provenance["source_ranges"] = member.source_ranges
        return member

    def _source_ranges(self, start, end):
        """Map a logical byte range to absolute hive offsets."""
        if self.base_offset is not None:
            return [{"offset": start, "length": max(0, end - start),
                     "absolute_offset": self.base_offset + start}]
        ranges = []
        logical = 0
        for extent in self.extents:
            extent_start = logical
            extent_end = logical + extent.length
            logical = extent_end
            overlap_start = max(start, extent_start)
            overlap_end = min(end, extent_end)
            if overlap_start < overlap_end:
                if extent.absolute_offset is None:
                    continue
                ranges.append({
                    "offset": overlap_start,
                    "length": overlap_end - overlap_start,
                    "absolute_offset": (extent.absolute_offset +
                                        (overlap_start - extent_start)),
                })
        return ranges

    def read(self, offset=0, length=None):
        """Read a byte range from this view.

        Missing bytes are reported in the returned view's ``missing_ranges``;
        they are never replaced with empty data.  Offsets are relative to this
        view's value data.  A new view is returned, so the original layout is
        unchanged.
        """
        if offset < 0:
            raise ValueError("offset must not be negative")
        if length is None:
            length = max(0, self.declared_length - offset)
        if length < 0:
            raise ValueError("length must not be negative")

        requested_end = offset + length
        available_end = len(self.raw)
        data_start = min(offset, available_end)
        data_end = min(requested_end, available_end)
        data = self.raw[data_start:data_end]

        missing = []
        if offset > available_end:
            missing.append((offset, requested_end))
        elif requested_end > available_end:
            missing.append((available_end, requested_end))

        base = self.base_offset
        if base is not None:
            base += offset
        result = RegMultiSZView(
            data,
            declared_length=length,
            base_offset=base,
            extents=self._slice_extents(offset, requested_end),
            storage=self.storage,
            overrun=0,
            requested_offset=self.requested_offset + offset,
            missing_ranges=missing)
        result.source_declared_length = self.declared_length
        result.source_missing_bytes = self.missing_bytes
        result.source_truncated = self.truncated
        result.requested_length = length
        result.slice_offset = offset
        return result

    def slice(self, offset=0, length=None):
        return self.read(offset=offset, length=length)

    partial_view = slice
    read_partial = slice

    def _slice_extents(self, offset, requested_end):
        result = []
        relative = 0
        for extent in self.extents:
            start = relative
            end = relative + extent.length
            relative = end
            overlap_start = max(offset, start)
            overlap_end = min(requested_end, end)
            if overlap_start < overlap_end:
                if extent.absolute_offset is None:
                    continue
                result.append(DataExtent(
                    overlap_start - offset,
                    overlap_end - offset,
                    extent.absolute_offset + (overlap_start - start),
                    extent.data[overlap_start - start:overlap_end - start]))
        return result

    def value(self):
        """Return the legacy-style list of member strings."""
        return list(self.strings)

    def __call__(self):
        # Makes a view usable both as ``value.fidelity`` and
        # ``value.fidelity()`` without changing its representation.
        return self

    def __iter__(self):
        return iter(self.strings)

    def __len__(self):
        return len(self.members)

    def __repr__(self):
        return ("RegMultiSZView(members=%r, terminator=%r, "
                "trailing=%r, missing=%d)" %
                (self.strings, self.terminator.kind,
                 self.trailing_bytes, self.missing_bytes))

    def __eq__(self, other):
        if isinstance(other, RegMultiSZView):
            return self.to_dict() == other.to_dict()
        if isinstance(other, (list, tuple)):
            return self.strings == list(other)
        return NotImplemented

    def __ne__(self, other):
        result = self.__eq__(other)
        if result is NotImplemented:
            return result
        return not result

    def __getitem__(self, index):
        if isinstance(index, str):
            for member in self.members:
                if member.text == index:
                    return member
            raise KeyError(index)
        return self.members[index]

    def to_bytes(self):
        return self.raw

    rebuild = to_bytes
    reconstruct = to_bytes

    def to_dict(self):
        """Return a JSON-safe, lossless representation of this view."""
        return {
            "format": MULTI_SZ_FORMAT,
            "version": MULTI_SZ_FORMAT_VERSION,
            "encoding": MULTI_SZ_ENCODING,
            "raw": _to_hex(self.raw),
            "data": _to_hex(self.raw),
            "raw_length": len(self.raw),
            "declared_length": self.declared_length,
            "available_length": self.available_length,
            "missing_bytes": self.missing_bytes,
            "missing": self.missing_bytes,
            "missing_ranges": [list(r) for r in self.missing_ranges],
            "complete": self.complete,
            "base_offset": self.base_offset,
            "storage": self.storage,
            "overrun": self.overrun,
            "code_units": [int(u) for u in self.code_units],
            "units": [int(u) for u in self.code_units],
            "encoding_units": [u.to_dict() for u in self.code_units],
            "odd_byte": self.odd_byte,
            "odd_byte_offset": self.odd_byte_offset,
            "members": [m.to_dict() for m in self.members],
            "member_boundaries": [list(b) for b in self.member_boundaries],
            "terminator": self.terminator.to_dict(),
            "end_marker": self.terminator.to_dict(),
            "terminators": list(self.terminators),
            "first_double_null": self.first_double_null,
            "double_nulls": list(self.double_nulls),
            "double_null_runs": [list(r) for r in self.double_null_runs],
            "bytes_after_first_double_null": _to_hex(
                self.bytes_after_first_double_null),
            "trailing_bytes": _to_hex(self.trailing_bytes),
            "trailing": _to_hex(self.trailing_bytes),
            "trailing_units": [int(u) for u in self.trailing_units],
            "extents": [e.to_dict() for e in self.extents],
        }

    as_dict = to_dict
    serialize = to_dict

    def export(self):
        return self.to_dict()

    export_dict = export

    def to_json(self, **kwargs):
        kwargs.setdefault("sort_keys", True)
        return json.dumps(self.to_dict(), **kwargs)

    dumps = to_json
    export_json = to_json
    json = to_json

    @classmethod
    def from_dict(cls, value):
        raw = value.get("raw")
        if raw is None:
            raw = value.get("raw_bytes")
        if raw is None:
            raw = value.get("data")
        if raw is None:
            units = value.get("code_units", value.get("units", []))
            raw = _unit_bytes(units)
            odd = value.get("odd_byte")
            if odd is not None:
                raw += bytes(bytearray([int(odd) & 0xFF]))
            trailing = value.get("trailing_bytes")
            if trailing is None:
                trailing = value.get("trailing")
            if trailing is not None:
                raw += _to_bytes(trailing)

        extents = value.get("extents") or []
        extents = [DataExtent(e["logical_start"], e["logical_end"],
                              e["absolute_offset"], b"")
                   for e in extents]
        return cls(_to_bytes(raw),
                   declared_length=value.get("declared_length"),
                   base_offset=value.get("base_offset"),
                   extents=extents,
                   storage=value.get("storage"),
                   overrun=value.get("overrun", 0),
                   missing_ranges=value.get("missing_ranges"))

    @classmethod
    def from_json(cls, value):
        return cls.from_dict(json.loads(value))

    loads = from_json
    deserialize = from_dict
    load = from_dict
    import_view = from_dict


# Friendly aliases used by callers and older reports.
MultiSZView = RegMultiSZView
FidelityView = RegMultiSZView
RegMultiSzView = RegMultiSZView
MultiStringView = RegMultiSZView
MultiString = RegMultiSZView
RegMultiSZ = RegMultiSZView
RegMultiStringView = RegMultiSZView
from_bytes = RegMultiSZView.from_bytes
from_dict = RegMultiSZView.from_dict
from_json = RegMultiSZView.from_json
loads = RegMultiSZView.from_json


def parse(value, **kwargs):
    if hasattr(value, "multi_sz_view"):
        return value.multi_sz_view(overrun=kwargs.get("overrun", 0))
    if hasattr(value, "raw_data_slice"):
        return RegMultiSZView.from_raw_slice(
            value.raw_data_slice(overrun=kwargs.get("overrun", 0)))
    return RegMultiSZView.from_bytes(value, **kwargs)


parse_multi_sz = parse
parse_multi_string = parse


def export(view):
    return view.to_dict()


__all__ = [
    "CodeUnit",
    "MultiSZMember",
    "MultiSZTerminator",
    "DataExtent",
    "RawDataSlice",
    "RegMultiSZView",
    "MultiSZView",
    "FidelityView",
    "RegMultiSzView",
    "MultiStringView",
    "MultiString",
    "RegMultiSZ",
    "RegMultiStringView",
    "parse",
    "parse_multi_sz",
    "parse_multi_string",
    "from_bytes",
    "from_dict",
    "from_json",
    "loads",
    "export",
]
