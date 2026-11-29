"""Restricted, offline inspection of OLE2 external-link objects.

The functions in this module only read streams that are already open through
``olefile``.  They deliberately do not instantiate COM objects, resolve
monikers, open target files, or perform network requests.  A link structure
that cannot be parsed is reported as an incomplete audit; it is never treated
as evidence that a document has no links.
"""

from __future__ import print_function

import binascii
import io
import struct
from itertools import islice


try:
    basestring
except NameError:
    basestring = str


CLSID_OLE2LINK = "00000300-0000-0000-C000-000000000046"
CLSID_FILE_MONIKER = "00000303-0000-0000-C000-000000000046"
CLSID_ITEM_MONIKER = "00000304-0000-0000-C000-000000000046"
CLSID_ANTI_MONIKER = "00000305-0000-0000-C000-000000000046"
CLSID_COMPOSITE_MONIKER = "00000309-0000-0000-C000-000000000046"
CLSID_URL_MONIKER = "79EAC9E0-BAF9-11CE-8C82-00AA004BA90B"

_KNOWN_MONIKERS = {
    CLSID_FILE_MONIKER: "FileMoniker",
    CLSID_ITEM_MONIKER: "ItemMoniker",
    CLSID_ANTI_MONIKER: "AntiMoniker",
    CLSID_COMPOSITE_MONIKER: "CompositeMoniker",
    CLSID_URL_MONIKER: "URLMoniker",
}

_NETWORK_SCHEMES = frozenset((
    "ftp", "ftps", "http", "https", "ldap", "ldaps", "mailto",
    "smb", "ssh", "telnet", "ws", "wss",
))

_LINK_STREAM_NAMES = frozenset((u"\x01ole",))
_MAX_ITEMS = 4096


def _u32(data, offset):
    return struct.unpack_from("<I", data, offset)[0]


def _guid(data, offset):
    if offset < 0 or offset + 16 > len(data):
        raise ValueError("truncated GUID")
    raw = data[offset:offset + 16]
    return (("%08X-%04X-%04X-" + "%02X" * 2 + "-" + "%02X" * 6) %
            ((_u32(raw, 0), struct.unpack_from("<H", raw, 4)[0],
              struct.unpack_from("<H", raw, 6)[0]) +
             tuple(bytearray(raw[8:16]))))


def _decode_bytes(raw, preferred="cp1252"):
    if not raw:
        return u""
    if raw.endswith(b"\x00"):
        raw = raw[:-1]
    try:
        return raw.decode(preferred)
    except (UnicodeDecodeError, LookupError):
        return raw.decode("latin-1")


def _decode_utf16(raw):
    raw = raw[:len(raw) - (len(raw) % 2)]
    try:
        value = raw.decode("utf-16le")
    except UnicodeDecodeError:
        value = raw.decode("utf-16le", "replace")
    if value.endswith(u"\x00"):
        value = value[:-1]
    return value


def _is_relative_path(path):
    if not path:
        return False
    if path.startswith((u"\\\\", u"//", u"/")):
        return False
    if len(path) >= 3 and path[1:3] == u":\\":
        return False
    if len(path) >= 2 and path[1] == u":":
        # C:foo is drive-relative; C:\foo is absolute.
        return len(path) == 2 or path[2] not in (u"\\", u"/")
    return True


def _is_unc_path(path):
    return path.startswith((u"\\\\", u"//"))


def _looks_like_url(value):
    if not value or u":" not in value:
        return False
    scheme = value.split(u":", 1)[0]
    if not scheme or not (scheme[0].isalpha()):
        return False
    return all(ch.isalnum() or ch in u"+-." for ch in scheme)


def _url_target_type(value):
    if not value:
        return "unknown"
    scheme = value.split(u":", 1)[0].lower()
    if scheme == u"file":
        remainder = value[5:]
        if remainder.startswith(u"//"):
            authority = remainder[2:].split(u"/", 1)[0]
            if authority and authority.lower() != u"localhost":
                return "network"
        return "file"
    if scheme in _NETWORK_SCHEMES:
        return "network"
    return "unknown"


class SourceSpan(object):
    """A static location in a stream inside the compound file."""

    def __init__(self, stream_parts, offset, length, label=None):
        self.stream_parts = tuple(stream_parts)
        self.stream_path = u"/".join(self.stream_parts)
        self.offset = int(offset)
        self.length = int(length)
        self.label = label

    def to_dict(self):
        return {
            "stream_path": self.stream_path,
            "stream_parts": list(self.stream_parts),
            "offset": self.offset,
            "length": self.length,
            "label": self.label,
        }

    def __repr__(self):
        return "SourceSpan(%r, offset=%d, length=%d)" % (
            self.stream_path, self.offset, self.length)


class LinkIssue(object):
    """A syntax or support problem found while inspecting a link stream."""

    def __init__(self, code, message, source, severity="error", raw=b""):
        self.code = code
        self.message = message
        self.source = source
        self.severity = severity
        self.raw = bytes(raw)

    @property
    def stream_path(self):
        return self.source.stream_path

    @property
    def offset(self):
        return self.source.offset

    @property
    def length(self):
        return self.source.length

    @property
    def path(self):
        return self.target

    def to_dict(self):
        return {
            "code": self.code,
            "message": self.message,
            "severity": self.severity,
            "source": self.source.to_dict(),
            "raw_hex": binascii.hexlify(self.raw).decode("ascii"),
        }


class Moniker(object):
    """One explicitly supported component of a serialized target moniker."""

    def __init__(self, clsid, class_name, kind, raw, raw_target, source,
                 target=None, is_relative=False, relative_base=None,
                 components=None, ansi_path=None, unicode_path=None,
                 issues=None, payload_unparsed=False):
        self.clsid = clsid
        self.class_name = class_name
        self.kind = kind
        self.target = target
        self.raw = bytes(raw)
        self.raw_target = bytes(raw_target)
        self.source = source
        self.is_relative = bool(is_relative)
        self.relative_base = relative_base
        self.components = tuple(components or ())
        self.ansi_path = ansi_path
        self.unicode_path = unicode_path
        self.issues = tuple(issues or ())
        self.payload_unparsed = bool(payload_unparsed)

    @property
    def offset(self):
        return self.source.offset

    @property
    def length(self):
        return self.source.length

    def to_dict(self):
        return {
            "clsid": self.clsid,
            "class_name": self.class_name,
            "kind": self.kind,
            "target": self.target,
            "is_relative": self.is_relative,
            "relative_base": self.relative_base,
            "raw_hex": binascii.hexlify(self.raw).decode("ascii"),
            "raw_target_hex": binascii.hexlify(self.raw_target).decode("ascii"),
            "source": self.source.to_dict(),
            "components": [component.to_dict() for component in self.components],
            "ansi_path": self.ansi_path,
            "unicode_path": self.unicode_path,
            "payload_unparsed": self.payload_unparsed,
        }


class ExternalLink(object):
    """A link entry with one composed target and its static provenance."""

    def __init__(self, index, link_clsid, monikers, raw, raw_target, source,
                 storage_path, stream_paths, issues=None):
        self.index = index
        self.link_clsid = link_clsid
        self.monikers = tuple(monikers)
        self.raw = bytes(raw)
        self.raw_target = bytes(raw_target)
        self.source = source
        self.storage_path = storage_path
        self.stream_paths = tuple(tuple(path) for path in stream_paths)
        self.issues = tuple(issues or ())

    @property
    def target_type(self):
        kinds = [moniker.kind for moniker in self.monikers]
        if "network" in kinds:
            return "network"
        if "file" in kinds:
            return "file"
        return "unknown"

    @property
    def kind(self):
        return self.target_type

    @property
    def target(self):
        targets = [m.target for m in self.monikers if m.target]
        if not targets:
            return None
        if len(targets) == 1:
            return targets[0]
        return u"!".join(targets)

    @property
    def object_path(self):
        return self.target

    @property
    def target_path(self):
        return self.target

    @property
    def stream_path(self):
        return self.stream_paths[0] if self.stream_paths else None

    @property
    def relative_base(self):
        for moniker in self.monikers:
            if moniker.relative_base:
                return moniker.relative_base
        return None

    @property
    def is_relative(self):
        return any(_moniker_is_relative(moniker) for moniker in self.monikers)

    @property
    def provenance(self):
        spans = [self.source]
        for moniker in self.monikers:
            spans.append(moniker.source)
            for child in moniker.components:
                spans.append(child.source)
        return tuple(spans)

    def to_dict(self):
        return {
            "index": self.index,
            "kind": self.kind,
            "target_type": self.target_type,
            "target": self.target,
            "object_path": self.object_path,
            "target_path": self.target_path,
            "storage_path": self.storage_path,
            "stream_path": self.stream_path,
            "stream_paths": list(self.stream_paths),
            "link_clsid": self.link_clsid,
            "is_relative": self.is_relative,
            "relative_base": self.relative_base,
            "raw_hex": binascii.hexlify(self.raw).decode("ascii"),
            "raw_target_hex": binascii.hexlify(self.raw_target).decode("ascii"),
            "source": self.source.to_dict(),
            "monikers": [moniker.to_dict() for moniker in self.monikers],
            "provenance": [span.to_dict() for span in self.provenance],
        }


class LinkStreamReport(object):
    """Result of examining one link-bearing stream."""

    def __init__(self, stream_parts, clsid, declared_links, links, issues,
                 complete):
        self.stream_parts = tuple(stream_parts)
        self.stream_path = u"/".join(self.stream_parts)
        self.clsid = clsid
        self.declared_links = declared_links
        self.links = tuple(links)
        self.issues = tuple(issues)
        self.complete = bool(complete)

    @property
    def has_unresolved(self):
        return (not self.complete or
                any(issue.code == "unknown_moniker_class"
                    for issue in self.issues) or
                any(link.kind == "unknown" for link in self.links))

    @property
    def fully_interpreted(self):
        return self.complete and not self.has_unresolved

    def to_dict(self):
        return {
            "stream_path": self.stream_path,
            "stream_parts": list(self.stream_parts),
            "clsid": self.clsid,
            "declared_links": self.declared_links,
            "complete": self.complete,
            "fully_interpreted": self.fully_interpreted,
            "has_unresolved": self.has_unresolved,
            "links": [link.to_dict() for link in self.links],
            "issues": [issue.to_dict() for issue in self.issues],
        }


class LinkAudit(object):
    """Aggregate result for all inspected streams in a compound document."""

    def __init__(self, streams):
        self.streams = tuple(streams)
        self.links = tuple(link for stream in self.streams
                           for link in stream.links)
        self.issues = tuple(issue for stream in self.streams
                            for issue in stream.issues)
        self.structurally_complete = all(
            stream.complete for stream in self.streams)

    @property
    def has_external_links(self):
        return bool(self.links)

    @property
    def has_parse_errors(self):
        return any(issue.severity == "error" for issue in self.issues)

    @property
    def has_unresolved(self):
        return (self.has_parse_errors or
                any(issue.code == "unknown_moniker_class"
                    for issue in self.issues) or
                any(link.kind == "unknown" for link in self.links))

    @property
    def fully_interpreted(self):
        return self.complete and not self.has_unresolved

    @property
    def complete(self):
        return self.structurally_complete and not self.has_unresolved

    @property
    def needs_review(self):
        return bool(self.issues or any(link.kind == "unknown"
                                       for link in self.links))

    @property
    def status(self):
        if not self.complete:
            return "incomplete"
        if self.links:
            return "linked"
        return "clean"

    def to_dict(self):
        return {
            "status": self.status,
            "complete": self.complete,
            "structurally_complete": self.structurally_complete,
            "has_external_links": self.has_external_links,
            "fully_interpreted": self.fully_interpreted,
            "has_unresolved": self.has_unresolved,
            "needs_review": self.needs_review,
            "links": [link.to_dict() for link in self.links],
            "issues": [issue.to_dict() for issue in self.issues],
            "streams": [stream.to_dict() for stream in self.streams],
        }

    def __repr__(self):
        return "LinkAudit(status=%r, links=%d, issues=%d)" % (
            self.status, len(self.links), len(self.issues))


class _ParseFailure(Exception):
    def __init__(self, code, message, offset, length=0):
        Exception.__init__(self, message)
        self.code = code
        self.message = message
        self.offset = offset
        self.length = length


def _failure_to_issue(failure, stream_parts, data):
    offset = max(0, min(int(failure.offset), len(data)))
    length = max(0, min(int(failure.length), len(data) - offset))
    return LinkIssue(failure.code, failure.message,
                     SourceSpan(stream_parts, offset, length), "error",
                     data[offset:offset + length])


def _parse_file_moniker(clsid, data, start, end, stream_parts):
    payload = data[start + 16:end]
    source = SourceSpan(stream_parts, start, end - start, "FileMoniker")
    if len(payload) < 8:
        raise _ParseFailure("truncated_file_moniker",
                            "FileMoniker header is truncated", start, end - start)
    c_anti, cch_ansi = struct.unpack_from("<II", payload, 0)
    if c_anti > 0x10000:
        raise _ParseFailure("invalid_file_moniker",
                            "FileMoniker anti-moniker count is unreasonable",
                            start + 16, 4)
    cursor = 8
    if cch_ansi > len(payload) - cursor:
        raise _ParseFailure("truncated_file_moniker",
                            "FileMoniker ANSI path exceeds its record",
                            start + 16 + cursor, cch_ansi)
    ansi_raw = payload[cursor:cursor + cch_ansi]
    cursor += cch_ansi

    unicode_raw = b""
    if cursor < len(payload):
        if len(payload) - cursor < 4:
            raise _ParseFailure("truncated_file_moniker",
                                "FileMoniker Unicode length is truncated",
                                start + 16 + cursor, len(payload) - cursor)
        cch_unicode = _u32(payload, cursor)
        cursor += 4
        if cch_unicode > _MAX_ITEMS or cch_unicode * 2 > len(payload) - cursor:
            raise _ParseFailure("truncated_file_moniker",
                                "FileMoniker Unicode path exceeds its record",
                                start + 16 + cursor, cch_unicode * 2)
        unicode_raw = payload[cursor:cursor + cch_unicode * 2]
        cursor += cch_unicode * 2
    if cursor != len(payload) and any(bytearray(payload[cursor:])):
        raise _ParseFailure("invalid_file_moniker",
                            "FileMoniker contains unexplained trailing bytes",
                            start + 16 + cursor, len(payload) - cursor)

    ansi_path = _decode_bytes(ansi_raw)
    unicode_path = _decode_utf16(unicode_raw) if unicode_raw else None
    path = unicode_path or ansi_path
    if not path:
        raise _ParseFailure("invalid_file_moniker",
                            "FileMoniker does not contain a path",
                            start, end - start)
    is_relative = _is_relative_path(path)
    kind = "network" if _is_unc_path(path) else "file"
    return Moniker(
        clsid, "FileMoniker", kind, data[start:end], data[start + 16:end],
        source, target=path, is_relative=is_relative,
        ansi_path=ansi_path, unicode_path=unicode_path)


def _decode_url_payload(payload, start):
    candidates = []
    if len(payload) >= 4:
        count = _u32(payload, 0)
        if count <= _MAX_ITEMS and count * 2 <= len(payload) - 4:
            candidates.append((4, count))
    if len(payload) >= 8:
        size = _u32(payload, 0)
        count = _u32(payload, 4)
        if size <= len(payload) and count <= _MAX_ITEMS and count * 2 <= len(payload) - 8:
            candidates.append((8, count))
    if len(payload) >= 4:
        ansi_count = _u32(payload, 0)
        if ansi_count <= len(payload) - 4:
            ansi = _decode_bytes(payload[4:4 + ansi_count])
            if _looks_like_url(ansi):
                return ansi, 4 + ansi_count
            wide_offset = 4 + ansi_count
            if wide_offset + 4 <= len(payload):
                wide_count = _u32(payload, wide_offset)
                wide_offset += 4
                if wide_count <= _MAX_ITEMS and wide_count * 2 <= len(payload) - wide_offset:
                    wide = _decode_utf16(
                        payload[wide_offset:wide_offset + wide_count * 2])
                    if _looks_like_url(wide):
                        return wide, wide_offset + wide_count * 2
    for offset, count in candidates:
        value = _decode_utf16(payload[offset:offset + count * 2])
        if _looks_like_url(value):
            return value, offset + count * 2
    if len(payload) >= 2:
        value = _decode_utf16(payload)
        if _looks_like_url(value):
            return value, len(payload)
    raise _ParseFailure("invalid_url_moniker",
                        "URLMoniker does not contain a terminated URL",
                        start + 16, len(payload))


def _parse_url_moniker(clsid, data, start, end, stream_parts):
    payload = data[start + 16:end]
    value, consumed = _decode_url_payload(payload, start)
    if consumed < len(payload) and any(bytearray(payload[consumed:])):
        raise _ParseFailure("invalid_url_moniker",
                            "URLMoniker contains unexplained trailing bytes",
                            start + 16 + consumed, len(payload) - consumed)
    source = SourceSpan(stream_parts, start, end - start, "URLMoniker")
    return Moniker(clsid, "URLMoniker", _url_target_type(value),
                   data[start:end], data[start + 16:end], source,
                   target=value, is_relative=False)


def _parse_moniker_packet(data, offset, limit, stream_parts, depth=0,
                          preferred_end=None):
    """Parse one length-prefixed serialized moniker.

    Some producers count the length field in ``cbMoniker`` and some do not.
    Both layouts are accepted, but the selected layout must parse cleanly and
    end exactly at the declared boundary.
    """
    if depth > 32:
        raise _ParseFailure("moniker_nesting", "moniker nesting is too deep",
                            offset, max(0, limit - offset))
    if offset + 4 > limit:
        raise _ParseFailure("truncated_moniker", "moniker size is truncated",
                            offset, limit - offset)
    size = _u32(data, offset)
    if size == 0:
        raise _ParseFailure("invalid_moniker", "moniker size is zero",
                            offset, 4)
    candidates = [offset + size, offset + 4 + size, offset + 20 + size]
    if preferred_end in candidates:
        candidates.remove(preferred_end)
        candidates.insert(0, preferred_end)
    failures = []
    for end in candidates:
        if end <= offset + 4 or end > limit:
            continue
        try:
            moniker = _parse_moniker_blob(data, offset + 4, end, stream_parts,
                                           depth)
            return moniker, end
        except _ParseFailure as exc:
            failures.append(exc)
    if failures:
        raise failures[-1]
    raise _ParseFailure("truncated_moniker",
                        "moniker extends beyond its containing record",
                        offset, max(0, limit - offset))


def _parse_moniker_blob(data, start, end, stream_parts, depth):
    if end - start < 16:
        raise _ParseFailure("truncated_moniker",
                            "serialized moniker has no complete CLSID",
                            start, end - start)
    clsid = _guid(data, start)
    class_name = _KNOWN_MONIKERS.get(clsid, "UnknownMoniker")
    if clsid == CLSID_FILE_MONIKER:
        return _parse_file_moniker(clsid, data, start, end, stream_parts)
    if clsid == CLSID_URL_MONIKER:
        return _parse_url_moniker(clsid, data, start, end, stream_parts)
    if clsid == CLSID_COMPOSITE_MONIKER:
        return _parse_composite_moniker(clsid, data, start, end, stream_parts,
                                        depth)
    source = SourceSpan(stream_parts, start, end - start, class_name)
    issue = LinkIssue("unknown_moniker_class",
                      "unsupported moniker CLSID %s; target was retained but not interpreted" % clsid,
                      source, "warning", data[start:end])
    return Moniker(clsid, class_name, "unknown", data[start:end],
                   data[start + 16:end], source, issues=(issue,),
                   payload_unparsed=True)


def _parse_composite_moniker(clsid, data, start, end, stream_parts, depth):
    if end - start < 20:
        raise _ParseFailure("truncated_composite_moniker",
                            "CompositeMoniker has no component count",
                            start, end - start)
    count = _u32(data, start + 16)
    if count > _MAX_ITEMS:
        raise _ParseFailure("invalid_composite_moniker",
                            "CompositeMoniker has an unreasonable component count",
                            start + 16, 4)
    cursor = start + 20
    components = []
    issues = []
    for index in range(count):
        if cursor >= end:
            raise _ParseFailure("truncated_composite_moniker",
                                "CompositeMoniker is shorter than its component count",
                                cursor, end - cursor)
        try:
            preferred_end = end if index == count - 1 else None
            component, cursor = _parse_moniker_packet(
                data, cursor, end, stream_parts, depth + 1,
                preferred_end=preferred_end)
            components.append(component)
        except _ParseFailure as exc:
            issues.append(_failure_to_issue(exc, stream_parts, data))
            break
    if cursor != end and not _all_zero(data, cursor, end):
        issues.append(LinkIssue(
            "invalid_composite_moniker",
            "CompositeMoniker contains unexplained trailing bytes",
            SourceSpan(stream_parts, cursor, end - cursor), "error",
            data[cursor:end]))

    source = SourceSpan(stream_parts, start, end - start, "CompositeMoniker")
    kinds = [component.kind for component in components]
    if "network" in kinds:
        kind = "network"
    elif "file" in kinds:
        kind = "file"
    else:
        kind = "unknown"

    relative_base = None
    for component in components:
        if component.kind in ("file", "network") and component.target \
                and not component.is_relative:
            relative_base = component.target
            break

    targets = [component.target for component in components if component.target]
    target = None
    if targets:
        target = targets[0]
        for component in targets[1:]:
            if target.endswith((u"\\", u"/")) or component.startswith((u"\\", u"/")):
                target += component
            elif len(target) >= 2 and target[1] == u":" and not target.startswith((u"http:", u"https:")):
                target += u"\\" + component
            else:
                target += u"!" + component
    return Moniker(clsid, "CompositeMoniker", kind, data[start:end],
                   data[start + 16:end], source, target=target,
                   relative_base=relative_base, components=components,
                   issues=issues, payload_unparsed=bool(issues))


def _moniker_is_relative(moniker):
    if moniker.is_relative:
        return True
    return any(_moniker_is_relative(component)
               for component in moniker.components)


def _moniker_issues(moniker):
    issues = list(moniker.issues)
    for component in moniker.components:
        issues.extend(_moniker_issues(component))
    return issues


def _parse_link_body(data, start, end, stream_parts):
    if end - start < 20:
        raise _ParseFailure("truncated_link", "OLE2Link entry header is truncated",
                            start, end - start)
    link_clsid = _guid(data, start)
    count = _u32(data, start + 16)
    if count > _MAX_ITEMS:
        raise _ParseFailure("invalid_link",
                            "OLE2Link has an unreasonable moniker count",
                            start + 16, 4)
    monikers = []
    issues = []
    if count == 0:
        issues.append(LinkIssue(
            "empty_link",
            "OLE2Link entry declares no target monikers",
            SourceSpan(stream_parts, start + 16, 4), "warning",
            data[start + 16:start + 20]))
    cursor = start + 20
    for moniker_index in range(count):
        if cursor >= end:
            raise _ParseFailure("truncated_link",
                                "OLE2Link is shorter than its moniker count",
                                cursor, end - cursor)
        try:
            preferred_end = end if moniker_index == count - 1 else None
            moniker, cursor = _parse_moniker_packet(
                data, cursor, end, stream_parts,
                preferred_end=preferred_end)
            monikers.append(moniker)
        except _ParseFailure as exc:
            issues.append(_failure_to_issue(exc, stream_parts, data))
            break
    if cursor != end and not _all_zero(data, cursor, end):
        issues.append(LinkIssue(
            "invalid_link", "OLE2Link contains unexplained trailing bytes",
            SourceSpan(stream_parts, cursor, end - cursor), "error",
            data[cursor:end]))
    return link_clsid, monikers, issues


def _all_zero(data, start=0, end=None):
    for value in islice(data, start, end):
        if value != 0 and value != b"\x00":
            return False
    return True


def _valid_link_at(data, offset, stream_parts):
    if offset + 4 > len(data):
        return False
    size = _u32(data, offset)
    if size == 0:
        return False
    for end in (offset + size, offset + 4 + size, offset + 20 + size):
        if end <= offset + 4 or end > len(data) or offset + 24 > end:
            continue
        try:
            _clsid, _monikers, issues = _parse_link_body(
                data, offset + 4, end, stream_parts)
            if not any(issue.severity == "error" for issue in issues):
                return True
        except _ParseFailure:
            pass
    return False


def _link_boundary_score(data, end, remaining_links, stream_parts):
    if end == len(data):
        return 100
    if _all_zero(data, end):
        return 90
    if remaining_links and _valid_link_at(data, end, stream_parts):
        return 80
    return 0


def _choose_header_end(data, header_size, declared_links, stream_parts):
    candidates = []
    for end in (header_size, header_size + 4, header_size + 8, 24, 32):
        if end >= 24 and end <= len(data) and end not in candidates:
            candidates.append(end)
    best_end = candidates[0] if candidates else min(24, len(data))
    best_score = None
    for end in candidates:
        if end == len(data):
            score = 100
        elif declared_links and _valid_link_at(data, end, stream_parts):
            score = 80
        elif not declared_links and _all_zero(data, end):
            score = 90
        else:
            score = 0
        if best_score is None or score > best_score:
            best_end = end
            best_score = score
    return best_end


def _parse_ole2link_stream(stream_parts, data):
    issues = []
    links = []
    if len(data) < 24:
        issue = LinkIssue(
            "truncated_ole_link_header",
            "stream is too short to contain an OLE2Link header",
            SourceSpan(stream_parts, 0, len(data)), "error", data)
        return LinkStreamReport(stream_parts, None, 0, (), (issue,), False)

    header_size = _u32(data, 0)
    header_clsid = _guid(data, 4)
    declared_links = _u32(data, 20)
    header_issue = None
    header_end = header_size
    if header_size < 24 or header_size > len(data):
        header_issue = LinkIssue(
            "invalid_ole_link_header",
            "OLE2Link header size %d is outside the stream" % header_size,
            SourceSpan(stream_parts, 0, min(len(data), 4)), "error",
            data[0:min(len(data), 4)])
        issues.append(header_issue)
        header_end = 24
    else:
        header_end = _choose_header_end(
            data, header_size, declared_links, stream_parts)
    if declared_links > _MAX_ITEMS:
        issue = LinkIssue(
            "invalid_ole_link_header",
            "OLE2Link declares an unreasonable number of links",
            SourceSpan(stream_parts, 20, 4), "error", data[20:24])
        issues.append(issue)
        return LinkStreamReport(stream_parts, header_clsid, declared_links,
                                (), issues, False)

    cursor = header_end
    completed_links = 0
    for index in range(declared_links):
        if cursor + 4 > len(data):
            issue = LinkIssue(
                "truncated_link",
                "OLE2Link ends before link %d of %d" % (index + 1, declared_links),
                SourceSpan(stream_parts, cursor, len(data) - cursor), "error",
                data[cursor:])
            issues.append(issue)
            break
        link_size = _u32(data, cursor)
        if link_size == 0:
            code = "truncated_link" if _all_zero(data, cursor) else "invalid_link"
            message = ("OLE2Link ends before link %d of %d" %
                       (index + 1, declared_links) if code == "truncated_link"
                       else "OLE2Link entry has a zero length")
            issue = LinkIssue(
                code, message,
                SourceSpan(stream_parts, cursor, 4), "error",
                data[cursor:cursor + 4])
            issues.append(issue)
            break

        record_start = cursor
        body_start = cursor + 4
        candidates = (record_start + link_size, body_start + link_size,
                      body_start + 20 + link_size)
        parsed = None
        selected_end = None
        selected_score = None
        last_failure = None
        for record_end in candidates:
            if record_end <= body_start or record_end > len(data):
                continue
            if body_start + 20 > record_end:
                continue
            try:
                candidate_parsed = _parse_link_body(
                    data, body_start, record_end, stream_parts)
                candidate_issues = candidate_parsed[2]
                score = _link_boundary_score(
                    data, record_end, declared_links - index - 1,
                    stream_parts)
                if any(issue.severity == "error" for issue in candidate_issues):
                    score -= 1000
                if selected_score is None or score > selected_score:
                    parsed = candidate_parsed
                    selected_end = record_end
                    selected_score = score
                if selected_score >= 100:
                    break
            except _ParseFailure as exc:
                last_failure = exc
        if parsed is None:
            if last_failure is not None:
                issue = _failure_to_issue(last_failure, stream_parts, data)
            else:
                issue = LinkIssue(
                    "truncated_link",
                    "OLE2Link entry extends beyond the stream",
                    SourceSpan(stream_parts, record_start, len(data) - record_start),
                    "error", data[record_start:])
            issues.append(issue)
            # Keep the unparsed entry as an unknown dependency rather than
            # silently dropping a declared link.
            raw_end = min(len(data), max(record_start + 4, record_start + link_size))
            raw = data[record_start:raw_end]
            source = SourceSpan(stream_parts, record_start, len(raw),
                                "unparsed OLE2Link entry")
            unknown = ExternalLink(index, None, (), raw, raw, source,
                                   u"/".join(stream_parts[:-1]),
                                   (stream_parts,), (issue,))
            links.append(unknown)
            break

        link_clsid, monikers, link_issues = parsed
        for moniker in monikers:
            link_issues.extend(_moniker_issues(moniker))
        unique_issues = []
        seen_issues = set()
        for issue in link_issues:
            marker = (issue.code, issue.source.offset, issue.source.length)
            if marker not in seen_issues:
                seen_issues.add(marker)
                unique_issues.append(issue)
        link_issues = unique_issues
        issues.extend(link_issues)
        record_raw = data[record_start:selected_end]
        target_raw = b"".join(moniker.raw for moniker in monikers)
        if not target_raw and link_issues:
            target_start = min(body_start + 20, selected_end)
            target_raw = data[target_start:selected_end]
        link_source = SourceSpan(stream_parts, record_start,
                                selected_end - record_start, "OLE2Link entry")
        storage_path = u"/".join(stream_parts[:-1])
        links.append(ExternalLink(
            index, link_clsid, monikers, record_raw, target_raw, link_source,
            storage_path, (stream_parts,), link_issues))
        cursor = selected_end
        completed_links += 1

    if header_issue is None and completed_links == declared_links \
            and cursor < len(data) and not _all_zero(data, cursor):
        issues.append(LinkIssue(
            "trailing_link_data",
            "OLE2Link stream contains data after the declared entries",
            SourceSpan(stream_parts, cursor, len(data) - cursor), "error",
            data[cursor:]))

    complete = not any(issue.severity == "error" for issue in issues)
    return LinkStreamReport(stream_parts, header_clsid, declared_links,
                            links, issues, complete)


def _is_link_stream(stream_parts):
    if not stream_parts:
        return False
    return stream_parts[-1].lower() in _LINK_STREAM_NAMES


def _normalize_stream_name(name):
    if isinstance(name, bytes):
        name = name.decode("latin-1")
    return name.lower()


def _read_stream(ole, parts):
    stream = ole.openstream(parts)
    try:
        return stream.read()
    finally:
        stream.close()


def inspect_link_stream(data, stream_parts=None):
    """Inspect the bytes of one OLE2Link stream without resolving anything.

    ``stream_parts`` is only used for provenance and defaults to
    ``(u"\\x01Ole",)``.  It may be a sequence of storage/stream names or a
    slash-separated string.
    """
    if stream_parts is None:
        stream_parts = (u"\x01Ole",)
    elif isinstance(stream_parts, basestring):
        stream_parts = tuple(stream_parts.split(u"/"))
    else:
        stream_parts = tuple(stream_parts)
    return _parse_ole2link_stream(stream_parts, bytes(data))


def parse_link_stream(data, stream_parts=None):
    """Alias for :func:`inspect_link_stream`."""
    return inspect_link_stream(data, stream_parts=stream_parts)


def inspect_links(source, stream_names=None):
    """Inspect a compound document for OLE2Link external dependencies.

    ``source`` may be an :class:`olefile.OleFileIO` instance, a filename, a
    binary file object, or compound-file bytes.  Only ``\x01Ole`` streams are
    examined.  No moniker is resolved and no target is opened.

    ``stream_names`` is an optional iterable of stream basenames to inspect;
    by default only the standard ``\x01Ole`` stream name is used.
    """
    from .olefile import OleFileIO, MAGIC

    owned = None
    if isinstance(source, OleFileIO):
        ole = source
    elif isinstance(source, bytes) and source.startswith(MAGIC):
        owned = OleFileIO(io.BytesIO(source))
        ole = owned
    elif isinstance(source, bytearray) and bytes(source).startswith(MAGIC):
        owned = OleFileIO(io.BytesIO(bytes(source)))
        ole = owned
    else:
        owned = OleFileIO(source)
        ole = owned

    names = None
    if stream_names is not None:
        names = frozenset(_normalize_stream_name(name)
                          for name in stream_names)
    try:
        reports = []
        for parts in ole.listdir(streams=True, storages=False):
            selected = (_is_link_stream(parts) if names is None
                        else bool(parts) and _normalize_stream_name(parts[-1]) in names)
            if selected:
                data = _read_stream(ole, parts)
                reports.append(_parse_ole2link_stream(parts, data))
        return LinkAudit(reports)
    finally:
        if owned is not None:
            owned.close()


def audit_links(source, stream_names=None):
    """Alias for :func:`inspect_links`."""
    return inspect_links(source, stream_names=stream_names)


__all__ = [
    "CLSID_OLE2LINK", "CLSID_FILE_MONIKER", "CLSID_ITEM_MONIKER",
    "CLSID_ANTI_MONIKER", "CLSID_COMPOSITE_MONIKER", "CLSID_URL_MONIKER",
    "SourceSpan", "LinkIssue", "Moniker", "ExternalLink",
    "LinkStreamReport", "LinkAudit", "inspect_link_stream",
    "parse_link_stream", "inspect_links", "audit_links",
]
