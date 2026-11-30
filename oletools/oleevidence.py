#!/usr/bin/env python
"""
oleevidence.py

Read-only occurrence evidence for OLE and OOXML attachments.

The same attachment can be embedded several times in one document.  A hash
alone answers "what is it?" but not "where does each copy come from?".  This
module walks nested OLE and ZIP containers without starting Office, hashes
content in bounded chunks, and stores every occurrence with:

* the container hierarchy (input file -> ZIP member -> OLE stream ...),
* the input member that owns the bytes (member path chain),
* the logical offset/length inside that member,
* the content digest and a digest-based content index.

The walk has an explicit cumulative content budget.  A record is only placed
in the content index when its bytes were read completely; partial reads carry
an explicit truncation reason instead of a misleading full-file hash.

This is evidence collection, not execution: input files are opened with mode
"rb", embedded programs are never run, and XML relationship files are parsed
with a small attribute reader rather than an external-entity-capable parser.

oleevidence is part of the python-oletools package:
http://www.decalage.info/python/oletools
"""

from __future__ import print_function

import argparse
import hashlib
import io
import json
import os
import posixpath
import re
import struct
import sys
import zipfile

import olefile

_THISMODULE_DIR = os.path.normpath(os.path.abspath(os.path.dirname(__file__)))
_PARENT_DIR = os.path.normpath(os.path.join(_THISMODULE_DIR, ".."))
if _PARENT_DIR not in sys.path:
    sys.path.insert(0, _PARENT_DIR)

try:
    from html import unescape as _xml_unescape
except ImportError:
    from xml.sax.saxutils import unescape as _xml_unescape


__version__ = "0.1.0"
SCHEMA = "oletools.oleevidence/1"

OLE_MAGIC = olefile.MAGIC
ZIP_MAGICS = (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")

MAX_SKIPPED_DETAILS = 500
MAX_ERRORS = 200
MAX_WARNINGS = 200
MAX_REFERENCE_DEPTH = 12
MAX_REFERENCE_CHAINS = 32


class _LimitExceeded(Exception):
    """Raised when a metadata or content read would exceed its policy."""


class _Budget(object):
    """Cumulative read budget for bytes used as evidence content."""

    def __init__(self, limit):
        self.limit = max(0, int(limit))
        self.used = 0
        self.exhausted = False

    def available(self):
        return max(0, self.limit - self.used)

    def spend(self, count):
        self.used += max(0, int(count))
        if self.used > self.limit:
            self.used = self.limit
            self.exhausted = True


class _Meter(object):
    """Counts container-structure reads separately from evidence content."""

    def __init__(self, limit):
        self.limit = max(0, int(limit))
        self.used = 0


class _MeteredReader(object):
    """File-like wrapper that caps structural reads at the metadata limit."""

    def __init__(self, fp, meter):
        self.fp = fp
        self.meter = meter

    def readable(self):
        return True

    def seekable(self):
        return True

    def writable(self):
        return False

    def read(self, size=-1):
        if size == 0:
            return b""
        remaining = self.meter.limit - self.meter.used
        if remaining <= 0:
            raise _LimitExceeded("metadata read budget exhausted")
        if size is None or size < 0:
            data = self.fp.read(remaining + 1)
            if len(data) > remaining:
                raise _LimitExceeded("metadata read budget exhausted")
        else:
            if size > remaining:
                raise _LimitExceeded("metadata read budget exhausted")
            data = self.fp.read(size)
        self.meter.used += len(data)
        return data

    def readinto(self, buffer):
        data = self.read(len(buffer))
        buffer[:len(data)] = data
        return len(data)

    def seek(self, offset, whence=os.SEEK_SET):
        return self.fp.seek(offset, whence)

    def tell(self):
        return self.fp.tell()

    def close(self):
        return None


class EvidenceLimits(object):
    """Limits and policy for one evidence walk."""

    def __init__(self, max_total_bytes=16 * 1024 * 1024,
                 max_member_bytes=4 * 1024 * 1024,
                 max_metadata_bytes=None, max_depth=8,
                 max_containers=64, max_records=20000,
                 chunk_size=64 * 1024):
        if max_total_bytes < 0:
            raise ValueError("max_total_bytes must be >= 0")
        if max_member_bytes < 0:
            raise ValueError("max_member_bytes must be >= 0")
        if chunk_size <= 0:
            raise ValueError("chunk_size must be > 0")
        if max_depth < 0:
            raise ValueError("max_depth must be >= 0")
        if max_containers < 1:
            raise ValueError("max_containers must be >= 1")
        if max_records < 1:
            raise ValueError("max_records must be >= 1")
        if max_metadata_bytes is None:
            max_metadata_bytes = max_total_bytes
        if max_metadata_bytes < 0:
            raise ValueError("max_metadata_bytes must be >= 0")
        self.max_total_bytes = int(max_total_bytes)
        self.max_member_bytes = int(max_member_bytes)
        self.max_metadata_bytes = int(max_metadata_bytes)
        self.max_depth = int(max_depth)
        self.max_containers = int(max_containers)
        self.max_records = int(max_records)
        self.chunk_size = int(chunk_size)

    def to_dict(self):
        return {
            "max_total_bytes": self.max_total_bytes,
            "max_member_bytes": self.max_member_bytes,
            "max_metadata_bytes": self.max_metadata_bytes,
            "max_depth": self.max_depth,
            "max_containers": self.max_containers,
            "max_records": self.max_records,
            "chunk_size": self.chunk_size,
        }


def _sha256(data):
    return hashlib.sha256(data).hexdigest()


def _read_u16(data, offset):
    if offset + 2 > len(data):
        raise ValueError("short u16")
    return struct.unpack_from("<H", data, offset)[0], offset + 2


def _read_u32(data, offset):
    if offset + 4 > len(data):
        raise ValueError("short u32")
    return struct.unpack_from("<I", data, offset)[0], offset + 4


def _read_zstring(data, offset, max_length=4096):
    end = data.find(b"\x00", offset, min(len(data), offset + max_length))
    if end < 0:
        raise ValueError("unterminated string")
    raw = data[offset:end]
    try:
        value = raw.decode("utf-8")
    except UnicodeDecodeError:
        value = raw.decode("latin-1", "replace")
    return value, end + 1


def _parse_ole10native(data):
    """Parse an OLE 1.0 Native stream and locate its payload bytes.

    See MS-OLEDS 2.3.6.  The returned offset is relative to the beginning of
    the \x01Ole10Native stream, which is important evidence when two packages
    contain identical files.
    """
    try:
        offset = 0
        native_size, offset = _read_u32(data, offset)
        _unknown_short, offset = _read_u16(data, offset)
        filename, offset = _read_zstring(data, offset)
        source_path, offset = _read_zstring(data, offset)
        if offset + 8 > len(data):
            return None
        offset += 8
        temp_path, offset = _read_zstring(data, offset)
        actual_size, offset = _read_u32(data, offset)
        if actual_size == 0 or offset >= len(data):
            return None
        payload = data[offset:offset + actual_size]
        return {
            "payload": payload,
            "offset": offset,
            "declared_size": actual_size,
            "complete": len(payload) == actual_size,
            "native_size": native_size,
            "filename": filename,
            "source_path": source_path,
            "temp_path": temp_path,
        }
    except (ValueError, struct.error):
        return None


def _parse_ole1(data):
    """Parse an OLE 1.0 object stream (\x01Ole) when possible."""
    try:
        from oletools.oleobj import OleObject
        obj = OleObject(data)
        if obj.format_id != obj.TYPE_EMBEDDED or not obj.data:
            return None
        extra = getattr(obj, "extra_data", b"")
        offset = len(data) - len(extra) - len(obj.data)
        class_name = obj.class_name
        if isinstance(class_name, bytes):
            class_name = class_name.decode("latin-1", "replace")
        return {
            "payload": obj.data,
            "offset": offset,
            "declared_size": obj.data_size,
            "complete": len(obj.data) == obj.data_size,
            "class_name": class_name,
        }
    except Exception:
        return None


_REL_TAG_RE = re.compile(r"<(?:[A-Za-z_][\w.-]*:)?Relationship\b([^>]*)/?>",
                         re.IGNORECASE)
_REL_ATTR_RE = re.compile(
    r"([A-Za-z_][\w.:-]*)\s*=\s*(?:\"([^\"]*)\"|'([^']*)')")
_SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:")


def _rels_source_part(rels_member):
    name = rels_member.replace("\\", "/")
    if name == "_rels/.rels":
        return ""
    marker = "/_rels/"
    index = name.rfind(marker)
    if index < 0:
        return ""
    folder = name[:index]
    base = name[index + len(marker):]
    if base.lower().endswith(".rels"):
        base = base[:-5]
    return posixpath.join(folder, base) if folder else base


def _resolve_part(source_part, target):
    target = target.replace("\\", "/")
    if target.startswith("/"):
        result = target[1:]
    else:
        base = posixpath.dirname(source_part)
        result = posixpath.join(base, target) if base else target
    result = posixpath.normpath(result)
    while result.startswith("../"):
        result = result[3:]
    return result


def _parse_relationships(data, rels_member):
    """Read local Relationship tags without an XML entity parser."""
    text = data.decode("utf-8", "replace")
    source_part = _rels_source_part(rels_member)
    relationships = []
    for tag_match in _REL_TAG_RE.finditer(text):
        attributes = {}
        for attr_match in _REL_ATTR_RE.finditer(tag_match.group(1)):
            key = attr_match.group(1)
            value = attr_match.group(2)
            if value is None:
                value = attr_match.group(3)
            attributes[key] = _xml_unescape(value)

        target = attributes.get("Target")
        if not target:
            continue
        target_mode = attributes.get("TargetMode", "Internal")
        if target_mode.lower() == "external" or _SCHEME_RE.match(target):
            continue
        type_url = attributes.get("Type", "")
        relationships.append({
            "source_part": source_part,
            "target_part": _resolve_part(source_part, target),
            "target": target,
            "type": type_url.rsplit("/", 1)[-1] if type_url else "",
            "type_url": type_url,
            "id": attributes.get("Id"),
            "rels_member": rels_member,
        })
    return relationships


def _sniff_format(data):
    if data.startswith(OLE_MAGIC):
        return "ole"
    if data.startswith(ZIP_MAGICS):
        return "zip"
    return None


def _detect_format(path):
    try:
        with open(path, "rb") as stream:
            head = stream.read(8)
    except (IOError, OSError):
        return "unknown"
    if head == OLE_MAGIC:
        return "ole"
    if head.startswith(b"PK"):
        return "zip"
    return "unknown"


def _printable(value):
    if value is None:
        return "<none>"
    result = []
    for char in value:
        try:
            printable = char.isprintable()
        except AttributeError:
            printable = 32 <= ord(char) < 127 or ord(char) >= 160
        if printable:
            result.append(char)
        else:
            result.append("\\x%02x" % ord(char))
    return "".join(result)


class EvidenceCollector(object):
    """Walk one input file and build an occurrence/content evidence index."""

    def __init__(self, path, limits=None):
        self.path = os.path.abspath(path)
        self.limits = limits if limits is not None else EvidenceLimits()
        self.content_budget = _Budget(self.limits.max_total_bytes)
        self.metadata_meter = _Meter(self.limits.max_metadata_bytes)
        self.containers = []
        self.containers_by_id = {}
        self.records = []
        self.records_by_id = {}
        self._index = {}
        self.errors = []
        self.warnings = []
        self.input_size = 0
        self.input_format = "unknown"
        self.input_sha256 = None
        self.input_sha256_complete = False
        self.input_digest_note = None
        self.stop_reason = None
        self._container_seq = 0
        self._record_seq = 0

    def _error(self, stage, message, container=None, member_path=None):
        if len(self.errors) >= MAX_ERRORS:
            return
        entry = {"stage": stage, "message": str(message)}
        if container is not None:
            entry["container_id"] = container["container_id"]
        if member_path is not None:
            entry["member_path"] = member_path
        self.errors.append(entry)

    def _warning(self, stage, message, container=None, member_path=None):
        if len(self.warnings) >= MAX_WARNINGS:
            return
        entry = {"stage": stage, "message": str(message)}
        if container is not None:
            entry["container_id"] = container["container_id"]
        if member_path is not None:
            entry["member_path"] = member_path
        self.warnings.append(entry)

    def _ancestor_containers(self, container):
        chain = []
        current = container
        while current is not None:
            chain.append(current)
            current = self.containers_by_id.get(current.get("parent_container_id"))
        chain.reverse()
        return chain

    def _new_container(self, parent, fmt, locator, depth, origin_record=None):
        container_id = "c%04d" % self._container_seq
        self._container_seq += 1
        if parent is None:
            display_path = os.path.basename(self.path)
            member_chain = []
            member_digests = []
            origin = None
        else:
            display_path = parent["display_path"] + "!/" + locator["member_path"]
            if locator.get("kind") == "ole-payload":
                display_path += "#%d+%d" % (locator.get("offset", 0),
                                            locator.get("length", 0))
            member_chain = list(parent["member_chain"])
            member_chain.append(locator["member_path"])
            member_digests = list(parent.get("member_digests", []))
            if origin_record is not None:
                owner_digest = (origin_record.get("ownership", {})
                                .get("owner_member_sha256"))
                content_digest = origin_record["content"].get("sha256")
                member_digests.append(owner_digest or content_digest)
                origin = {
                    "record_id": origin_record["record_id"],
                    "content_sha256": content_digest,
                    "owner_member_sha256": owner_digest,
                }
            else:
                member_digests.append(None)
                origin = None
        container = {
            "container_id": container_id,
            "parent_container_id": parent["container_id"] if parent else None,
            "format": fmt,
            "depth": depth,
            "locator": locator,
            "display_path": display_path,
            "member_chain": member_chain,
            "member_digests": member_digests,
            "origin": origin,
            "status": "complete",
            "stream_count": 0,
            "storage_count": 0,
            "skipped": [],
            "skipped_count": 0,
            "references": [],
            "_ancestry": set(),
            "_relationships": [],
            "_reverse_rels": {},
        }
        self.containers.append(container)
        self.containers_by_id[container_id] = container
        return container

    def _new_record(self, kind, location, ownership):
        record_id = "r%05d" % self._record_seq
        self._record_seq += 1
        record = {
            "record_id": record_id,
            "kind": kind,
            "container_id": location["container_id"],
            "location": location,
            "ownership": ownership,
            "content": {},
            "references": [],
        }
        self.records.append(record)
        self.records_by_id[record_id] = record
        return record

    def _location(self, container, member_path, offset, length,
                  parts=None, is_payload=False, extra=None):
        display_path = container["display_path"] + "!/" + member_path
        if is_payload:
            display_path += "#%d+%d" % (offset, length)
        location = {
            "container_id": container["container_id"],
            "container_path": container["display_path"],
            "container_chain": [item["display_path"]
                                for item in self._ancestor_containers(container)],
            "depth": container["depth"],
            "member_path": member_path,
            "offset": offset,
            "length": length,
            "display_path": display_path,
            "storage_path": None,
            "stream_name": None,
        }
        if parts is not None:
            location["storage_path"] = "/".join(parts[:-1]) if len(parts) > 1 else None
            location["stream_name"] = parts[-1]
        if extra:
            location.update(extra)
        return location

    def _ownership(self, container, member_path):
        member_chain = list(container["member_chain"])
        member_chain.append(member_path)
        member_digests = list(container.get("member_digests", []))
        return {
            "input": self.path,
            "input_member": member_chain[0] if member_chain else None,
            "member_chain": member_chain,
            "input_member_sha256": member_digests[0] if member_digests else None,
            "container_member_digests": member_digests,
            "owner_container_id": container["container_id"],
            "owner_member": member_path,
        }

    def _note_skipped(self, container, member_path, reason, size=None):
        container["status"] = "partial"
        container["skipped_count"] += 1
        if len(container["skipped"]) < MAX_SKIPPED_DETAILS:
            container["skipped"].append({
                "member_path": member_path,
                "reason": reason,
                "size": size,
            })

    def _at_record_limit(self):
        if len(self.records) >= self.limits.max_records:
            if self.stop_reason is None:
                self.stop_reason = "max_records"
            return True
        return False

    def _read_whole_path(self, size):
        if size > self.content_budget.available():
            return None
        digest = hashlib.sha256()
        chunks = []
        total = 0
        try:
            with open(self.path, "rb") as stream:
                while total < size:
                    wanted = min(self.limits.chunk_size, size - total)
                    chunk = stream.read(wanted)
                    if not chunk:
                        break
                    digest.update(chunk)
                    chunks.append(chunk)
                    self.content_budget.spend(len(chunk))
                    total += len(chunk)
        except (IOError, OSError) as exc:
            self._error("read_input", exc)
            return None
        if total != size:
            self._error("read_input", "short read: %d of %d bytes" % (total, size))
            return None
        return b"".join(chunks), digest.hexdigest()

    def _read_member(self, container, member_path, declared_size, opener, kind,
                     parts=None, extra=None):
        declared_size = max(0, int(declared_size))
        location = self._location(container, member_path, 0, declared_size,
                                  parts=parts, extra=extra)
        record = self._new_record(kind, location, self._ownership(container,
                                                                   member_path))
        content = {
            "sha256": None,
            "size": declared_size,
            "complete": False,
            "bytes_read": 0,
        }
        record["content"] = content

        if self.stop_reason is not None:
            content["truncation_reason"] = self.stop_reason
            self._note_skipped(container, member_path, self.stop_reason, declared_size)
            return record, None
        if self._at_record_limit():
            content["truncation_reason"] = "max_records"
            self._note_skipped(container, member_path, "max_records", declared_size)
            return record, None

        available = self.content_budget.available()
        if available <= 0:
            self.content_budget.exhausted = True
            self.stop_reason = "total_budget"
            content["truncation_reason"] = "total_budget"
            self._note_skipped(container, member_path, "total_budget", declared_size)
            return record, None

        member_cap = min(declared_size, self.limits.max_member_bytes)
        member_limited = declared_size > member_cap
        to_read = min(member_cap, available)
        budget_cut = to_read < member_cap

        digest = hashlib.sha256()
        chunks = []
        total = 0
        read_error = None
        try:
            stream = opener()
            try:
                while total < to_read:
                    wanted = min(self.limits.chunk_size, to_read - total)
                    chunk = stream.read(wanted)
                    if not chunk:
                        break
                    digest.update(chunk)
                    chunks.append(chunk)
                    self.content_budget.spend(len(chunk))
                    total += len(chunk)
            finally:
                try:
                    stream.close()
                except Exception:
                    pass
        except _LimitExceeded as exc:
            read_error = exc
            self._error("metadata_budget", exc, container, member_path)
            if self.stop_reason is None:
                self.stop_reason = "metadata_budget"
        except Exception as exc:
            read_error = exc
            self._error("read_member", exc, container, member_path)

        complete = (total == declared_size and not member_limited and
                    not budget_cut and read_error is None)
        content["bytes_read"] = total
        if complete:
            content["sha256"] = digest.hexdigest()
            content["complete"] = True
            record["ownership"]["owner_member_sha256"] = content["sha256"]
            if not container["member_chain"]:
                record["ownership"]["input_member_sha256"] = content["sha256"]
            key = "sha256:" + content["sha256"]
            self._index.setdefault(key, []).append(record["record_id"])
            return record, b"".join(chunks)

        content["sha256_partial"] = digest.hexdigest() if total else None
        record["ownership"]["owner_member_sha256"] = content["sha256_partial"]
        if not container["member_chain"]:
            record["ownership"]["input_member_sha256"] = content["sha256_partial"]
        if isinstance(read_error, _LimitExceeded):
            reason = "metadata_budget"
        elif read_error is not None:
            reason = "read_error"
        elif budget_cut:
            reason = "total_budget"
        elif member_limited:
            reason = "member_limit"
        else:
            reason = "short_read"
        content["truncation_reason"] = reason
        content["truncated"] = {
            "reason": reason,
            "declared_size": declared_size,
            "bytes_read": total,
        }
        container["status"] = "partial"
        if reason == "total_budget":
            self.content_budget.exhausted = True
            self.stop_reason = "total_budget"
        return record, None

    def _scan_ole(self, container, ole):
        stream_paths = ole.listdir(streams=True, storages=False)
        storage_paths = ole.listdir(streams=False, storages=True)
        container["stream_count"] = len(stream_paths)
        container["storage_count"] = len(storage_paths)

        for parts in stream_paths:
            member_path = "/".join(parts)
            if self.stop_reason is not None:
                try:
                    size = ole.get_size(parts)
                except Exception:
                    size = None
                self._note_skipped(container, member_path, self.stop_reason, size)
                continue
            if self._at_record_limit():
                self._note_skipped(container, member_path, "max_records")
                continue
            try:
                size = ole.get_size(parts)
            except Exception as exc:
                self._error("ole_size", exc, container, member_path)
                continue
            record, data = self._read_member(
                container, member_path, size,
                lambda parts=parts: ole.openstream(parts),
                "ole-stream", parts=parts)
            if data is None:
                continue
            handled_payload = self._handle_ole_payloads(container, record, data,
                                                        member_path, parts)
            if not handled_payload:
                self._maybe_recurse(container, record, data, member_path,
                                    "ole-stream", 0, len(data))

    def _scan_zip(self, container, archive):
        infos = archive.infolist()
        container["stream_count"] = sum(
            1 for info in infos if not info.filename.endswith("/"))
        container["storage_count"] = 0

        for index, info in enumerate(infos):
            if info.filename.endswith("/"):
                continue
            member_path = info.filename
            if self.stop_reason is not None:
                self._note_skipped(container, member_path, self.stop_reason,
                                   info.file_size)
                continue
            if self._at_record_limit():
                self._note_skipped(container, member_path, "max_records",
                                   info.file_size)
                continue
            record, data = self._read_member(
                container, member_path, info.file_size,
                lambda info=info: archive.open(info),
                "zip-member",
                extra={
                    "member_index": index,
                    "compress_type": info.compress_type,
                    "flag_bits": info.flag_bits,
                })
            if data is None:
                continue
            if member_path.lower().endswith(".rels"):
                rels = _parse_relationships(data, member_path)
                for relationship in rels:
                    relationship["container_id"] = container["container_id"]
                container["_relationships"].extend(rels)
            self._maybe_recurse(container, record, data, member_path,
                                "zip-member", 0, len(data))

    def _scan_container(self, container, fmt, source):
        try:
            if fmt == "ole":
                ole = olefile.OleFileIO(source)
                try:
                    self._scan_ole(container, ole)
                finally:
                    ole.close()
            elif fmt == "zip":
                archive = zipfile.ZipFile(source, "r")
                try:
                    self._scan_zip(container, archive)
                finally:
                    archive.close()
            else:
                container["status"] = "error"
                self._error("parse_container", "unsupported container format",
                            container)
        except _LimitExceeded as exc:
            container["status"] = "partial"
            self._error("metadata_budget", exc, container)
            if self.stop_reason is None:
                self.stop_reason = "metadata_budget"
        except Exception as exc:
            container["status"] = "error"
            self._error("parse_container", exc, container)

    def _scan_container_from_path(self, container, fmt):
        self.metadata_meter = _Meter(self.limits.max_metadata_bytes)
        try:
            raw = open(self.path, "rb")
        except (IOError, OSError) as exc:
            container["status"] = "error"
            self._error("open_input", exc, container)
            return
        try:
            reader = _MeteredReader(raw, self.metadata_meter)
            self._scan_container(container, fmt, reader)
        finally:
            raw.close()

    def _content_from_payload(self, payload, declared_size, complete=True):
        actual = len(payload)
        if declared_size is None:
            declared_size = actual
        if actual != declared_size:
            complete = False
        content = {
            "sha256": _sha256(payload) if complete else None,
            "sha256_partial": None if complete else (_sha256(payload) if actual else None),
            "size": declared_size,
            "complete": complete,
            "bytes_read": actual,
        }
        if not complete:
            content["truncated"] = {
                "reason": "declared_size_mismatch",
                "declared_size": declared_size,
                "bytes_read": actual,
            }
        return content

    def _handle_ole_payloads(self, container, stream_record, data, member_path,
                             parts):
        stream_name = parts[-1]
        lower_name = stream_name.lower()
        candidates = []

        if lower_name == "\x01ole10native":
            parsed = _parse_ole10native(data)
            if parsed is None:
                self._warning("ole10native", "could not parse OLE native stream",
                              container, member_path)
            else:
                candidates.append(("package-payload", parsed))
        elif lower_name == "\x01ole":
            parsed = _parse_ole1(data)
            if parsed is not None:
                candidates.append(("ole1-payload", parsed))
        elif lower_name in ("package", "contents"):
            candidates.append(("package-stream", {
                "payload": data,
                "offset": 0,
                "declared_size": len(data),
                "complete": True,
            }))

        handled = False
        for kind, parsed in candidates:
            if self.stop_reason is not None:
                break
            payload = parsed.get("payload")
            if not payload:
                continue
            handled = True
            offset = parsed.get("offset", 0)
            declared_size = parsed.get("declared_size", len(payload))
            complete = parsed.get("complete", True)
            content = self._content_from_payload(payload, declared_size, complete)
            location = self._location(
                container, member_path, offset, len(payload), parts=parts,
                is_payload=True,
                extra={"is_payload": True, "payload_member": member_path})
            record = self._new_record(kind, location,
                                      self._ownership(container, member_path))
            record["content"] = content
            record["ownership"]["owner_member_sha256"] = \
                stream_record["content"].get("sha256")
            if not container["member_chain"]:
                record["ownership"]["input_member_sha256"] = \
                    stream_record["content"].get("sha256")
            payload_meta = {}
            for meta_key in ("filename", "source_path", "temp_path",
                             "class_name", "native_size"):
                if parsed.get(meta_key) is not None:
                    payload_meta[meta_key] = parsed[meta_key]
            payload_meta["declared_size"] = declared_size
            record["payload"] = payload_meta
            if content["complete"]:
                key = "sha256:" + content["sha256"]
                self._index.setdefault(key, []).append(record["record_id"])
                self._maybe_recurse(container, record, payload, member_path,
                                    "ole-payload", offset, len(payload))
            else:
                container["status"] = "partial"
        return handled

    def _maybe_recurse(self, container, record, data, member_path,
                       locator_kind, offset, length):
        if self.stop_reason is not None:
            record["recursion"] = {"status": self.stop_reason}
            return
        fmt = _sniff_format(data)
        if fmt is None:
            return
        if container["depth"] + 1 > self.limits.max_depth:
            record["recursion"] = {"status": "depth_limit", "format": fmt}
            return
        if len(self.containers) >= self.limits.max_containers:
            if self.stop_reason is None:
                self.stop_reason = "max_containers"
            record["recursion"] = {"status": "container_limit", "format": fmt}
            self._note_skipped(container, member_path, "max_containers", length)
            return
        if self._at_record_limit():
            record["recursion"] = {"status": "record_limit", "format": fmt}
            self._note_skipped(container, member_path, "max_records", length)
            return

        digest = _sha256(data)
        key = (fmt, digest)
        if key in container.get("_ancestry", set()):
            record["recursion"] = {"status": "cycle", "format": fmt,
                                   "sha256": digest}
            return

        locator = {
            "kind": locator_kind,
            "parent_container_id": container["container_id"],
            "member_path": member_path,
            "offset": offset,
            "length": length,
        }
        child = self._new_container(container, fmt, locator,
                                    container["depth"] + 1, record)
        child["_ancestry"] = set(container.get("_ancestry", set()))
        child["_ancestry"].add(key)
        record["recursion"] = {
            "status": "scanned",
            "format": fmt,
            "container_id": child["container_id"],
        }
        record["child_container_id"] = child["container_id"]
        self._scan_container(child, fmt, io.BytesIO(data))

    def _reference_chains(self, container, target):
        reverse = container.get("_reverse_rels", {})
        results = []

        def walk(part, chain, rel_chain, depth, visited):
            for relationship in reverse.get(part, []):
                source = relationship["source_part"]
                if source in visited:
                    continue
                new_chain = ([source] if source else []) + chain
                new_rel_chain = [relationship] + rel_chain
                if depth >= MAX_REFERENCE_DEPTH:
                    results.append({
                        "root_part": new_chain[0] if new_chain else "(package)",
                        "chain": new_chain,
                        "relationships": list(reversed(new_rel_chain)),
                        "truncated": True,
                    })
                    continue
                if reverse.get(source):
                    walk(source, new_chain, new_rel_chain, depth + 1,
                         visited | {source})
                else:
                    results.append({
                        "root_part": new_chain[0] if new_chain else "(package)",
                        "chain": new_chain,
                        "relationships": list(reversed(new_rel_chain)),
                    })

        walk(target, [target], [], 0, {target})
        unique = []
        seen = set()
        for item in results:
            key = tuple(item["chain"])
            if key not in seen:
                seen.add(key)
                unique.append(item)
            if len(unique) >= MAX_REFERENCE_CHAINS:
                break
        return unique

    def _finalize_references(self):
        for container in self.containers:
            if container["format"] != "zip":
                continue
            reverse = {}
            for relationship in container["_relationships"]:
                reverse.setdefault(relationship["target_part"], []).append(relationship)
            container["_reverse_rels"] = reverse

        for container in self.containers:
            locator = container.get("locator", {})
            if locator.get("kind") == "zip-member":
                parent = self.containers_by_id.get(container["parent_container_id"])
                if parent is not None and parent["format"] == "zip":
                    container["references"] = self._reference_chains(
                        parent, locator["member_path"])

        for record in self.records:
            container = self.containers_by_id.get(record["container_id"])
            if container is None or container["format"] != "zip":
                continue
            if record["kind"] == "zip-member":
                record["references"] = self._reference_chains(
                    container, record["location"]["member_path"])

        for container in self.containers:
            if container["references"]:
                continue
            parent = self.containers_by_id.get(container["parent_container_id"])
            if parent is not None and parent["references"]:
                container["references"] = parent["references"]
                container["references_inherited_from"] = parent["container_id"]

        for record in self.records:
            if record["references"]:
                continue
            container = self.containers_by_id.get(record["container_id"])
            while container is not None:
                if container["references"]:
                    record["references"] = container["references"]
                    record["references_inherited_from"] = container["container_id"]
                    break
                container = self.containers_by_id.get(
                    container.get("parent_container_id"))

    def collect(self):
        try:
            self.input_size = os.path.getsize(self.path)
        except (IOError, OSError) as exc:
            self._error("stat_input", exc)
            self.input_format = "unknown"
            return self._build_report()

        self.input_format = _detect_format(self.path)
        root = self._new_container(None, self.input_format,
                                   {"kind": "input", "path": self.path}, 0)
        if self.input_format == "unknown":
            root["status"] = "error"
            self._error("detect_format",
                        "input is neither an OLE nor a ZIP container", root)
            return self._build_report()

        if (self.input_size <= self.limits.max_member_bytes and
                self.input_size <= self.content_budget.available()):
            whole = self._read_whole_path(self.input_size)
            if whole is not None:
                data, digest = whole
                self.input_sha256 = digest
                self.input_sha256_complete = True
                root["_ancestry"].add((self.input_format, digest))
                self._scan_container(root, self.input_format, io.BytesIO(data))
            else:
                self._scan_container_from_path(root, self.input_format)
        else:
            self._scan_container_from_path(root, self.input_format)

        if self.input_sha256 is None:
            if self.input_size <= self.content_budget.available():
                whole = self._read_whole_path(self.input_size)
                if whole is not None:
                    _data, digest = whole
                    self.input_sha256 = digest
                    self.input_sha256_complete = True
                else:
                    self.input_digest_note = "input digest read failed"
            else:
                self.input_digest_note = (
                    "input digest skipped: remaining content budget is smaller "
                    "than the input file")

        self._finalize_references()
        return self._build_report()

    def _build_report(self):
        containers = []
        for container in self.containers:
            containers.append(dict((key, value) for key, value in container.items()
                                   if not key.startswith("_")))

        content_index = {}
        for key in sorted(self._index):
            content_index[key] = list(self._index[key])

        duplicates = []
        for key, record_ids in sorted(content_index.items()):
            if len(record_ids) < 2:
                continue
            records = [self.records_by_id[record_id] for record_id in record_ids]
            if records[0]["content"].get("size", 0) == 0:
                continue
            location_keys = [
                (record["location"]["container_id"],
                 record["location"]["member_path"],
                 record["location"].get("member_index"),
                 record["location"]["offset"],
                 record["location"]["length"])
                for record in records]
            distinct_locations = len(set(location_keys)) == len(location_keys)
            independent = distinct_locations
            providers = []
            for record in records:
                providers.append({
                    "record_id": record["record_id"],
                    "kind": record["kind"],
                    "display_path": record["location"]["display_path"],
                    "member_chain": record["ownership"]["member_chain"],
                    "offset": record["location"]["offset"],
                    "length": record["location"]["length"],
                    "member_index": record["location"].get("member_index"),
                    "input_member_sha256": record["ownership"].get(
                        "input_member_sha256"),
                    "owner_member_sha256": record["ownership"].get(
                        "owner_member_sha256"),
                    "reference_chains": [item["chain"] for item in
                                         record.get("references", [])],
                })
            duplicates.append({
                "sha256": key.split(":", 1)[1],
                "size": records[0]["content"].get("size"),
                "occurrence_count": len(records),
                "distinct_locations": distinct_locations,
                "independent_provenance": independent,
                "records": list(record_ids),
                "providers": providers,
            })

        truncated = sum(1 for record in self.records
                        if not record["content"].get("complete", False))
        complete = len(self.records) - truncated
        summary = {
            "containers": len(self.containers),
            "records": len(self.records),
            "complete_records": complete,
            "truncated_records": truncated,
            "duplicate_groups": len(duplicates),
            "duplicate_extra_occurrences": sum(
                item["occurrence_count"] - 1 for item in duplicates),
            "errors": len(self.errors),
            "warnings": len(self.warnings),
        }

        return {
            "schema": SCHEMA,
            "tool": {
                "name": "oleevidence",
                "version": __version__,
                "engine": "olefile %s" % getattr(olefile, "__version__", "unknown"),
                "execution": "read-only; Office is not started",
            },
            "input": {
                "path": self.path,
                "size": self.input_size,
                "format": self.input_format,
                "sha256": self.input_sha256,
                "sha256_complete": self.input_sha256_complete,
                "sha256_note": self.input_digest_note,
                "access": "read-only",
            },
            "policy": self.limits.to_dict(),
            "read": {
                "content_bytes": self.content_budget.used,
                "content_limit": self.content_budget.limit,
                "metadata_bytes": self.metadata_meter.used,
                "metadata_limit": self.metadata_meter.limit,
                "metadata_note": "container-layer reads; may overlap content bytes",
                "exhausted": bool(self.content_budget.exhausted or
                                  self.stop_reason in ("total_budget",
                                                       "metadata_budget")),
                "content_exhausted": bool(self.content_budget.exhausted),
                "metadata_exhausted": self.stop_reason == "metadata_budget",
                "stop_reason": self.stop_reason,
            },
            "summary": summary,
            "containers": containers,
            "records": self.records,
            "content_index": content_index,
            "duplicates": duplicates,
            "errors": self.errors,
            "warnings": self.warnings,
        }


def collect_evidence(path, limits=None):
    """Collect occurrence evidence for one input file."""
    return EvidenceCollector(path, limits).collect()


def _parse_size(value):
    match = re.match(r"^\s*(\d+)\s*([kmgt]?i?b?)?\s*$", str(value),
                     re.IGNORECASE)
    if not match:
        raise argparse.ArgumentTypeError("invalid size: %s" % value)
    number = int(match.group(1))
    suffix = (match.group(2) or "").lower()
    factors = {
        "": 1, "b": 1,
        "k": 1024, "kb": 1024, "ki": 1024, "kib": 1024,
        "m": 1024 ** 2, "mb": 1024 ** 2, "mi": 1024 ** 2, "mib": 1024 ** 2,
        "g": 1024 ** 3, "gb": 1024 ** 3, "gi": 1024 ** 3, "gib": 1024 ** 3,
        "t": 1024 ** 4, "tb": 1024 ** 4, "ti": 1024 ** 4, "tib": 1024 ** 4,
    }
    if suffix not in factors:
        raise argparse.ArgumentTypeError("invalid size suffix: %s" % value)
    return number * factors[suffix]


def _format_summary(report):
    lines = []
    input_info = report.get("input", {})
    lines.append("File: %s (%s, %d bytes)" % (
        _printable(input_info.get("path")), input_info.get("format", "unknown"),
        input_info.get("size", 0)))
    read_info = report.get("read")
    if read_info is None:
        for error in report.get("errors", []):
            lines.append("Error: %s: %s" % (error.get("stage", "error"),
                                             _printable(error.get("message"))))
        return "\n".join(lines)
    lines.append(
        "Read: %d/%d content bytes, %d/%d metadata bytes, exhausted=%s%s" % (
            read_info["content_bytes"], read_info["content_limit"],
            read_info["metadata_bytes"], read_info["metadata_limit"],
            "yes" if read_info["exhausted"] else "no",
            " (%s)" % read_info["stop_reason"] if read_info["stop_reason"] else ""))
    summary = report.get("summary", {})
    lines.append(
        "Containers: %d; records: %d (%d complete, %d truncated); "
        "duplicate groups: %d" % (
            summary.get("containers", 0), summary.get("records", 0),
            summary.get("complete_records", 0),
            summary.get("truncated_records", 0),
            summary.get("duplicate_groups", 0)))
    for index, duplicate in enumerate(report.get("duplicates", []), 1):
        lines.append("")
        lines.append("Duplicate %d: sha256=%s size=%s occurrences=%d independent=%s" % (
            index, duplicate["sha256"], duplicate["size"],
            duplicate["occurrence_count"],
            "yes" if duplicate["independent_provenance"] else "no"))
        for provider in duplicate["providers"]:
            lines.append("  - %s [%s]" % (
                _printable(provider["display_path"]), provider["kind"]))
            for chain in provider["reference_chains"]:
                if len(chain) > 1:
                    lines.append("    provenance: %s" % " -> ".join(
                        _printable(part) for part in chain))
    if report.get("errors"):
        lines.append("")
        lines.append("Errors: %d" % len(report["errors"]))
        for error in report["errors"][:5]:
            lines.append("  - %s: %s" % (error["stage"],
                                          _printable(error["message"])))
    return "\n".join(lines)


def _json_dump(report, stream):
    json.dump(report, stream, indent=2, ensure_ascii=False, sort_keys=False)
    stream.write("\n")


def main(cmd_line_args=None):
    try:
        from oletools.common.io_encoding import ensure_stdout_handles_unicode
        ensure_stdout_handles_unicode()
    except Exception:
        pass
    parser = argparse.ArgumentParser(
        description="Read-only occurrence evidence for nested OLE/OOXML content")
    parser.add_argument("filename", nargs="+",
                        help="input OLE or OOXML file (read-only)")
    parser.add_argument("-j", "--json", action="store_true",
                        help="write the full evidence report as JSON")
    parser.add_argument("-o", "--output", metavar="FILE",
                        help="write JSON evidence to FILE (or '-' for stdout)")
    parser.add_argument("--max-total-bytes", type=_parse_size,
                        default=16 * 1024 * 1024,
                        help="cumulative content read limit (default 16M)")
    parser.add_argument("--max-member-bytes", type=_parse_size,
                        default=4 * 1024 * 1024,
                        help="per-member content read limit (default 4M)")
    parser.add_argument("--max-metadata-bytes", type=_parse_size,
                        default=None,
                        help="container-layer read limit (default: total limit)")
    parser.add_argument("--max-depth", type=int, default=8,
                        help="maximum nested container depth (default 8)")
    parser.add_argument("--max-containers", type=int, default=64,
                        help="maximum containers to scan (default 64)")
    parser.add_argument("--max-records", type=int, default=20000,
                        help="maximum content records (default 20000)")
    parser.add_argument("--chunk-size", type=_parse_size, default=64 * 1024,
                        help="read chunk size (default 64K)")
    parser.add_argument("--fail-on-exhausted", action="store_true",
                        help="return exit code 3 if a content budget is exhausted")
    parser.add_argument("--version", action="version",
                        version="oleevidence %s" % __version__)
    args = parser.parse_args(cmd_line_args)

    if args.output and args.output != "-":
        output_path = os.path.realpath(args.output)
        for filename in args.filename:
            if output_path == os.path.realpath(filename):
                parser.error("output file must not overwrite an input file")

    try:
        limits = EvidenceLimits(
            max_total_bytes=args.max_total_bytes,
            max_member_bytes=args.max_member_bytes,
            max_metadata_bytes=args.max_metadata_bytes,
            max_depth=args.max_depth,
            max_containers=args.max_containers,
            max_records=args.max_records,
            chunk_size=args.chunk_size)
    except ValueError as exc:
        parser.error(str(exc))

    reports = []
    exit_code = 0
    for filename in args.filename:
        if not os.path.isfile(filename):
            report = {
                "schema": SCHEMA,
                "input": {"path": os.path.abspath(filename), "format": "unknown"},
                "errors": [{"stage": "arguments",
                            "message": "not a file: %s" % filename}],
            }
            reports.append(report)
            exit_code = max(exit_code, 2)
            continue
        try:
            report = collect_evidence(filename, limits)
        except Exception as exc:
            report = {
                "schema": SCHEMA,
                "input": {"path": os.path.abspath(filename),
                          "format": "unknown"},
                "errors": [{"stage": "collect", "message": str(exc)}],
            }
            exit_code = max(exit_code, 2)
        reports.append(report)
        if args.fail_on_exhausted and report.get("read", {}).get("exhausted"):
            exit_code = max(exit_code, 3)

    if args.output or args.json:
        payload = reports[0] if len(reports) == 1 else reports
        if args.output and args.output != "-":
            with open(args.output, "w") as stream:
                _json_dump(payload, stream)
        else:
            _json_dump(payload, sys.stdout)
    else:
        for index, report in enumerate(reports):
            if index:
                print("")
            print(_format_summary(report))
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
