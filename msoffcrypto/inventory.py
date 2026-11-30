"""Read-only structural inventory of Office files.

The functions in this module deliberately stop at the container boundary.
They hash the source file, describe the structures that are needed to identify
the format, and record the byte ranges that were *not* parsed.  They never
load a key, never attempt decryption, and never try a password.

The result is a plain dictionary (JSON-serialisable) so it can be handed to an
archive without exposing the protected payload.
"""

from __future__ import annotations

import hashlib
import io
import os
import struct
import sys
import types
import zipfile
from xml.dom.minidom import parseString

OLE_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
ZIP_MAGICS = (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")

MAXREGSECT = 0xFFFFFFFA

SCHEMA = "msoffcrypto.inventory/v1"
MAX_CONTENT_TYPES = 4 * 1024 * 1024


def _range(start, length, reason, **extra):
    """Return a JSON-friendly half-open byte range."""
    item = {
        "offset": int(start),
        "start": int(start),
        "length": int(length),
        "end": int(start + length),
        "reason": reason,
    }
    item.update(extra)
    return item


def _evidence(kind, detail, **extra):
    item = {"kind": kind, "detail": detail}
    item.update(extra)
    return item


def _merge_ranges(ranges):
    """Merge overlapping/touching ranges; input items are dicts."""
    clipped = []
    for item in ranges:
        if item["length"] <= 0:
            continue
        clipped.append((item["offset"], item["end"], item))
    clipped.sort(key=lambda value: (value[0], value[1]))

    merged = []
    for start, end, item in clipped:
        if not merged or start > merged[-1][1]:
            merged.append([start, end, [item]])
        else:
            merged[-1][1] = max(merged[-1][1], end)
            merged[-1][2].append(item)
    return merged


def _complement_ranges(read_ranges, size, annotations=None):
    """Return byte ranges in ``[0, size)`` not covered by ``read_ranges``."""
    annotations = annotations or []
    merged = _merge_ranges(read_ranges)
    gaps = []
    cursor = 0
    for start, end, _items in merged:
        if start > cursor:
            gaps.append((cursor, start))
        cursor = max(cursor, end)
    if cursor < size:
        gaps.append((cursor, size))

    result = []
    for start, end in gaps:
        overlapping = [a for a in annotations if a["offset"] < end and a["end"] > start]
        cursor = start
        for note in sorted(overlapping, key=lambda value: (value["offset"], value["end"])):
            note_start = max(cursor, note["offset"])
            note_end = min(end, note["end"])
            if cursor < note_start:
                result.append(_range(cursor, note_start - cursor, "container_bytes_not_parsed", classification="unparsed"))
            if note_start < note_end:
                item = dict(note)
                item["offset"] = note_start
                item["start"] = note_start
                item["length"] = note_end - note_start
                item["end"] = note_end
                result.append(item)
            cursor = max(cursor, note_end)
        if cursor < end:
            result.append(_range(cursor, end - cursor, "container_bytes_not_parsed", classification="unparsed"))
    return result


class _Source:
    """Bounded, read-only view of a seekable (or bufferable) input file."""

    def __init__(self, file, filename=None):
        self._buffer = None
        self._handle = file
        self.name = filename or getattr(file, "name", None)
        if isinstance(self.name, int):  # file descriptor, not a useful name
            self.name = None
        try:
            file.seek(0, os.SEEK_END)
            self.size = file.tell()
            file.seek(0)
        except (AttributeError, OSError, io.UnsupportedOperation):
            data = file.read()
            self._buffer = io.BytesIO(data)
            self._handle = self._buffer
            self.size = len(data)

    def read_at(self, offset, length):
        if offset < 0 or length <= 0 or offset >= self.size:
            return b""
        length = min(length, self.size - offset)
        self._handle.seek(offset)
        return self._handle.read(length)

    def digest(self, algorithm):
        try:
            hasher = hashlib.new(algorithm)
        except ValueError as exc:
            raise ValueError("Unsupported digest algorithm: {}".format(algorithm)) from exc
        self._handle.seek(0)
        while True:
            chunk = self._handle.read(1024 * 1024)
            if not chunk:
                break
            hasher.update(chunk)
        self._handle.seek(0)
        return hasher.hexdigest()


def _u32(buf, offset):
    if offset + 4 > len(buf):
        return None
    return struct.unpack_from("<I", buf, offset)[0]


def _is_special_sector(value):
    return value is None or value >= MAXREGSECT


def _chain(start, table, limit):
    """Follow a FAT/mini-FAT chain, returning sector numbers without cycles."""
    result = []
    seen = set()
    current = start
    while not _is_special_sector(current) and current < limit and current not in seen:
        seen.add(current)
        result.append(current)
        if current >= len(table):
            break
        current = table[current]
    return result, (current if not _is_special_sector(current) and current not in seen else None)


def _merge_file_ranges(offsets, lengths, reason, **extra):
    """Merge (offset, length) pairs that are adjacent in the source file."""
    items = sorted(zip(offsets, lengths))
    result = []
    for offset, length in items:
        if length <= 0:
            continue
        if result and result[-1]["end"] == offset:
            result[-1]["length"] += length
            result[-1]["end"] += length
        else:
            result.append(_range(offset, length, reason, **extra))
    return result


def _looks_encrypted_name(name):
    if not name:
        return None
    lower = str(name).casefold()
    markers = (
        "encrypt",
        "password",
        "passwd",
        "protected",
        "locked",
        "password-protected",
        "密码",
        "加密",
    )
    for marker in markers:
        if marker in lower:
            return marker
    return None


def _base_record(source, algorithm):
    value = source.digest(algorithm)
    sha256 = value if algorithm.lower().replace("-", "") == "sha256" else source.digest("sha256")
    name = os.path.basename(str(source.name)) if source.name else None
    digest = {"algorithm": algorithm, "value": value}
    return {
        "schema": SCHEMA,
        "mode": "read-only",
        "read_only": True,
        "decryption_attempted": False,
        "password_attempted": False,
        "source": {
            "path": str(source.name) if source.name else None,
            "name": name,
            "size": source.size,
            "size_bytes": source.size,
            "digest": digest,
            "sha256": sha256,
            "digests": {algorithm: value, "sha256": sha256},
        },
        "source_digest": digest,
        "format": "unknown",
        "format_detail": None,
        "container_format": None,
        "encrypted": None,
        "record_type": "none",
        "evidence_status": "none",
        "format_evidence": [],
        "evidence": [],
        "encryption": {
            "declared": False,
            "detected": None,
            "method": None,
            "version": None,
            "evidence": [],
            "evidence_status": "none",
        },
        "declaration": None,
        "claim": None,
        "coverage": {
            "digest_scope": "entire source file (streamed, read-only)",
            "note": "unread_ranges are byte ranges that were not structurally parsed or exposed; digest hashing is not counted as parsing",
            "parsed_ranges": [],
            "read_ranges": [],
            "unread_ranges": [],
        },
        "unread_ranges": [],
        "truncation": {
            "truncated": False,
            "header_complete": None,
            "known_bytes": source.size,
            "details": [],
        },
        "streams": [],
        "header": None,
        "partial": False,
        "warnings": [],
    }


def _finish(record, read_ranges, unread_annotations=None, truncated=False, details=None):
    parsed = _merge_ranges(read_ranges)
    record["coverage"]["parsed_ranges"] = [_range(start, end - start, "structurally_parsed") for start, end, _ in parsed]
    record["coverage"]["read_ranges"] = list(record["coverage"]["parsed_ranges"])
    unread = _complement_ranges(read_ranges, record["source"]["size"], unread_annotations)
    record["coverage"]["unread_ranges"] = unread
    record["coverage"]["unread"] = unread
    record["unread_ranges"] = unread
    record["truncation"]["truncated"] = bool(truncated)
    record["partial"] = bool(truncated)
    if details:
        record["truncation"]["details"].extend(details)


def _parse_ole_header(header, record):
    fields = {}
    read = []
    if len(header) >= 8 and header[:8] == OLE_MAGIC:
        record["format_evidence"].append(_evidence("ole_magic", "OLE2 compound-file signature", offset=0, length=8))
        read.append(_range(0, 8, "ole_magic"))
    else:
        return fields, read

    layout = (
        ("minor_version", 24, "<H"),
        ("major_version", 26, "<H"),
        ("byte_order", 28, "<H"),
        ("sector_shift", 30, "<H"),
        ("mini_sector_shift", 32, "<H"),
        ("num_directory_sectors", 40, "<I"),
        ("num_fat_sectors", 44, "<I"),
        ("first_directory_sector", 48, "<I"),
        ("transaction_signature", 52, "<I"),
        ("mini_stream_cutoff", 56, "<I"),
        ("first_mini_fat_sector", 60, "<I"),
        ("num_mini_fat_sectors", 64, "<I"),
        ("first_difat_sector", 68, "<I"),
        ("num_difat_sectors", 72, "<I"),
    )
    for key, offset, fmt in layout:
        size = struct.calcsize(fmt)
        if offset + size <= len(header):
            fields[key] = struct.unpack_from(fmt, header, offset)[0]
            if key not in ("transaction_signature",):
                read.append(_range(offset, size, "ole_header_field", field=key))
    if len(header) >= 512:
        read.append(_range(0, 512, "ole_header"))
    return fields, read


def _read_directory_entries(record, source, fat, header_fields, read_ranges, warnings):
    sector_size = 1 << header_fields["sector_shift"]
    start = header_fields.get("first_directory_sector")
    if _is_special_sector(start):
        return [], None

    entries = []
    directory_chain, tail = _chain(start, fat, (source.size - 512) // sector_size)
    if tail is not None:
        warnings.append("OLE directory chain is incomplete or cyclic")
    for sector in directory_chain:
        offset = 512 + sector * sector_size
        block = source.read_at(offset, sector_size)
        if not block:
            warnings.append("OLE directory sector is outside the file")
            continue
        read_ranges.append(_range(offset, len(block), "ole_directory_sector"))
        for pos in range(0, len(block) - 127, 128):
            name_len = struct.unpack_from("<H", block, pos + 64)[0]
            entry_type = block[pos + 66]
            if name_len == 0 or entry_type == 0:
                continue
            raw_name = block[pos : pos + max(0, min(name_len, 64) - 2)]
            try:
                name = raw_name.decode("utf-16-le").rstrip("\x00")
            except UnicodeDecodeError:
                name = raw_name.decode("utf-16-le", errors="replace").rstrip("\x00")
            entry = {
                "index": len(entries),
                "name": name,
                "type": entry_type,
                "type_name": {1: "storage", 2: "stream", 5: "root"}.get(entry_type, "other"),
                "size": struct.unpack_from("<Q", block, pos + 120)[0],
                "start_sector": struct.unpack_from("<I", block, pos + 116)[0],
                "left": struct.unpack_from("<I", block, pos + 68)[0],
                "right": struct.unpack_from("<I", block, pos + 72)[0],
                "child": struct.unpack_from("<I", block, pos + 76)[0],
            }
            entries.append(entry)
    return entries, directory_chain


def _read_fat(record, source, header_fields, read_ranges, warnings):
    sector_size = 1 << header_fields["sector_shift"]
    sector_count = max(0, (source.size - 512) // sector_size)

    difat = []
    header = source.read_at(0, 512)
    for index in range(109):
        value = _u32(header, 76 + index * 4)
        if value is not None and not _is_special_sector(value):
            difat.append(value)

    first_difat = header_fields.get("first_difat_sector")
    num_difat = header_fields.get("num_difat_sectors") or 0
    current = first_difat
    seen = set()
    for _ in range(min(num_difat, 1_000_000)):
        if _is_special_sector(current) or current >= sector_count or current in seen:
            if num_difat:
                warnings.append("OLE DIFAT chain is incomplete or cyclic")
            break
        seen.add(current)
        offset = 512 + current * sector_size
        block = source.read_at(offset, sector_size)
        if len(block) < sector_size:
            warnings.append("OLE DIFAT sector is truncated")
            break
        read_ranges.append(_range(offset, sector_size, "ole_difat_sector"))
        slots = sector_size // 4
        for index in range(slots - 1):
            value = _u32(block, index * 4)
            if value is not None and not _is_special_sector(value):
                difat.append(value)
        current = _u32(block, (slots - 1) * 4)

    fat_ids = []
    seen_fat = set()
    for sector in difat:
        if sector < sector_count and sector not in seen_fat:
            seen_fat.add(sector)
            fat_ids.append(sector)

    fat = []
    for sector in fat_ids:
        offset = 512 + sector * sector_size
        block = source.read_at(offset, sector_size)
        if len(block) < sector_size:
            warnings.append("OLE FAT sector is truncated")
        read_ranges.append(_range(offset, len(block), "ole_fat_sector"))
        for index in range(0, len(block) - 3, 4):
            fat.append(struct.unpack_from("<I", block, index)[0])
    return fat


def _stream_file_pieces(entry, fat, mini_fat, root_entry, header_fields, source):
    """Return stream pieces in logical stream order, without reading payload."""
    sector_size = 1 << header_fields["sector_shift"]
    mini_size = 1 << header_fields["mini_sector_shift"]
    stream_size = entry["size"]
    start = entry["start_sector"]
    if stream_size <= 0 or _is_special_sector(start):
        return []

    use_mini = stream_size < header_fields.get("mini_stream_cutoff", 0x1000) and root_entry is not None
    if not use_mini:
        chain, _tail = _chain(start, fat, (source.size - 512) // sector_size)
        offsets = [512 + sector * sector_size for sector in chain]
        lengths = [min(sector_size, max(0, stream_size - index * sector_size)) for index in range(len(chain))]
        return [
            _range(offset, length, "stream_payload", stream=entry["name"], location="regular")
            for offset, length in zip(offsets, lengths)
        ]

    mini_chain, _tail = _chain(start, mini_fat, max(0, root_entry["size"] // mini_size + 1))
    mini_stream_chain, _tail = _chain(root_entry["start_sector"], fat, (source.size - 512) // sector_size)
    mini_stream_offsets = [512 + sector * sector_size for sector in mini_stream_chain]
    lengths = [min(mini_size, max(0, stream_size - index * mini_size)) for index in range(len(mini_chain))]
    offsets = []
    for mini_sector in mini_chain:
        position = mini_sector * mini_size
        root_index, intra = divmod(position, sector_size)
        if root_index >= len(mini_stream_offsets):
            break
        offsets.append(mini_stream_offsets[root_index] + intra)
    return [
        _range(offset, length, "stream_payload", stream=entry["name"], location="mini")
        for offset, length in zip(offsets, lengths)
    ]


def _stream_file_ranges(entry, fat, mini_fat, root_entry, header_fields, source):
    """Return merged file-byte ranges for a stream (coverage annotations)."""
    pieces = _stream_file_pieces(entry, fat, mini_fat, root_entry, header_fields, source)
    return _merge_file_ranges(
        [piece["offset"] for piece in pieces],
        [piece["length"] for piece in pieces],
        "stream_payload",
        stream=entry["name"],
        location=pieces[0].get("location") if pieces else None,
    )


def _read_stream_prefix(entry, fat, mini_fat, root_entry, header_fields, source, length):
    pieces = _stream_file_pieces(entry, fat, mini_fat, root_entry, header_fields, source)
    result = bytearray()
    for piece in pieces:
        if len(result) >= length:
            break
        take = min(length - len(result), piece["length"])
        result.extend(source.read_at(piece["offset"], take))
    return bytes(result[:length])


def _read_stream_at(entry, fat, mini_fat, root_entry, header_fields, source, offset, length):
    """Read ``length`` logical bytes starting at ``offset`` in a stream."""
    pieces = _stream_file_pieces(entry, fat, mini_fat, root_entry, header_fields, source)
    skip = offset
    result = bytearray()
    for piece in pieces:
        if skip >= piece["length"]:
            skip -= piece["length"]
            continue
        take = min(piece["length"] - skip, length - len(result))
        result.extend(source.read_at(piece["offset"] + skip, take))
        skip = 0
        if len(result) >= length:
            break
    return bytes(result[:length])


def _stream_prefix_ranges(entry, fat, mini_fat, root_entry, header_fields, source, length, reason):
    """File ranges backing the first ``length`` logical stream bytes."""
    result = []
    remaining = length
    for piece in _stream_file_pieces(entry, fat, mini_fat, root_entry, header_fields, source):
        if remaining <= 0:
            break
        take = min(piece["length"], remaining)
        result.append(_range(piece["offset"], take, reason))
        remaining -= take
    return result


def _xls_encryption(prefix):
    """Inspect only the BIFF Globals record stream for a FilePass record."""
    if len(prefix) < 4:
        return None
    position = 0
    first = True
    while position + 4 <= len(prefix):
        record_type, record_size = struct.unpack_from("<HH", prefix, position)
        if first:
            if record_type != 0x0809:  # BOF
                return None
            first = False
        if record_type == 0x002F:  # FilePass
            if position + 6 <= len(prefix):
                encryption_type = struct.unpack_from("<H", prefix, position + 4)[0]
                return encryption_type in (0x0000, 0x0001)
            return True
        if record_type == 0x000A:  # EOF (end of Globals)
            return False
        if record_size > len(prefix) - position - 4:
            return None
        position += 4 + record_size
    return None


def _ppt_encryption(current_user, powerpoint, fat, mini_fat, root_entry, header_fields, source):
    """Read CurrentUserAtom and one UserEditAtom header; nothing else."""
    current = _read_stream_prefix(current_user, fat, mini_fat, root_entry, header_fields, source, 64)
    if len(current) < 24:
        return None, None, None, None
    _record_ver_instance, record_type, _record_len = struct.unpack_from("<HHI", current, 0)
    if record_type != 0x0FF6:
        return None, None, None, None
    size = struct.unpack_from("<I", current, 8)[0]
    if size != 0x14:
        return None, None, None, None
    offset_to_edit = struct.unpack_from("<I", current, 16)[0]
    edit = _read_stream_at(powerpoint, fat, mini_fat, root_entry, header_fields, source, offset_to_edit, 8)
    if len(edit) < 8:
        return None, current_user, powerpoint, offset_to_edit
    _ver_instance, edit_type, edit_len = struct.unpack_from("<HHI", edit, 0)
    if edit_type != 0x0FF5:
        return None, current_user, None, offset_to_edit
    if edit_len == 0x20:
        return True, current_user, powerpoint, offset_to_edit
    if edit_len == 0x1C:
        return False, current_user, powerpoint, offset_to_edit
    return None, current_user, powerpoint, offset_to_edit


def _stream_logical_ranges(entry, fat, mini_fat, root_entry, header_fields, source, offset, length, reason):
    """File ranges backing ``[offset, offset+length)`` in logical stream order."""
    result = []
    skip = offset
    remaining = length
    for piece in _stream_file_pieces(entry, fat, mini_fat, root_entry, header_fields, source):
        if remaining <= 0:
            break
        if skip >= piece["length"]:
            skip -= piece["length"]
            continue
        take = min(piece["length"] - skip, remaining)
        result.append(_range(piece["offset"] + skip, take, reason))
        skip = 0
        remaining -= take
    return result


def _inspect_ole(record, source):
    header = source.read_at(0, 512)
    header_fields, read_ranges = _parse_ole_header(header, record)
    record["header"] = {"signature": "OLE2"}
    record["header"].update(header_fields)
    record["format"] = "ole"
    record["container_format"] = "ole"
    record["format_evidence"].append(
        _evidence(
            "ole_header",
            "OLE2 compound file",
            major_version=header_fields.get("major_version"),
            minor_version=header_fields.get("minor_version"),
            sector_shift=header_fields.get("sector_shift"),
            header_complete=len(header) >= 512,
            offset=0,
            length=min(len(header), 512),
        )
    )
    record["truncation"]["header_complete"] = len(header) >= 512

    details = []
    if len(header) < 512:
        details.append(
            {
                "scope": "container_header",
                "known_bytes": len(header),
                "missing_bytes": 512 - len(header),
                "reason": "OLE header is truncated; only decoded fields are reported",
            }
        )

    sector_shift = header_fields.get("sector_shift")
    usable_header = (
        len(header) >= 512
        and header_fields.get("byte_order") == 0xFFFE
        and sector_shift is not None
        and 7 <= sector_shift <= 16
    )

    entries = []
    fat = []
    mini_fat = []
    root_entry = None
    directory_chain = []
    if usable_header:
        warnings = record["warnings"]
        fat = _read_fat(record, source, header_fields, read_ranges, warnings)
        entries, directory_chain = _read_directory_entries(record, source, fat, header_fields, read_ranges, warnings)
        root_entry = next((entry for entry in entries if entry["type"] == 5), None)

        sector_size = 1 << sector_shift
        mini_fat_start = header_fields.get("first_mini_fat_sector")
        num_mini_fat = header_fields.get("num_mini_fat_sectors") or 0
        if not _is_special_sector(mini_fat_start) and num_mini_fat:
            mini_chain, tail = _chain(mini_fat_start, fat, (source.size - 512) // sector_size)
            if tail is not None:
                record["warnings"].append("OLE mini-FAT chain is incomplete or cyclic")
            for sector in mini_chain:
                offset = 512 + sector * sector_size
                block = source.read_at(offset, sector_size)
                read_ranges.append(_range(offset, len(block), "ole_mini_fat_sector"))
                for index in range(0, len(block) - 3, 4):
                    mini_fat.append(struct.unpack_from("<I", block, index)[0])

        record["streams"] = [
            {key: entry[key] for key in ("index", "name", "type", "type_name", "size", "start_sector")}
            for entry in entries
        ]

        for entry in entries:
            if entry["type"] != 2:
                continue
            record["format_evidence"].append(
                _evidence(
                    "ole_stream",
                    "stream {!r} present ({} bytes)".format(entry["name"], entry["size"]),
                    name=entry["name"],
                    size=entry["size"],
                )
            )

        names = {entry["name"].casefold(): entry for entry in entries if entry["type"] == 2}
        encryption_info = names.get("encryptioninfo")
        encrypted_package = names.get("encryptedpackage")

        annotations = []
        for entry in entries:
            if entry["type"] != 2 or entry is root_entry:
                continue
            reason = "stream_payload"
            if entry is encrypted_package:
                reason = "encrypted_package_payload"
            elif entry is encryption_info:
                reason = "encryption_info_payload"
            for piece in _stream_file_ranges(entry, fat, mini_fat, root_entry, header_fields, source):
                piece["reason"] = reason
                piece["stream"] = entry["name"]
                piece["classification"] = "opaque" if reason == "encrypted_package_payload" else "unparsed"
                annotations.append(piece)

        if encryption_info is not None:
            record["encryption"]["declared"] = True
            record["encryption"]["evidence"].append(
                _evidence("encryption_info_stream", "EncryptionInfo stream is present", name=encryption_info["name"])
            )
            prefix = _read_stream_prefix(encryption_info, fat, mini_fat, root_entry, header_fields, source, 8)
            if len(prefix) >= 8:
                major, minor = struct.unpack("<HH", prefix[:4])
                method = None
                if (major, minor) == (4, 4):
                    method = "agile"
                elif major in (2, 3, 4) and minor == 2:
                    method = "standard"
                elif major in (3, 4) and minor == 3:
                    method = "extensible"
                record["encryption"]["method"] = method
                record["encryption"]["version"] = {"major": major, "minor": minor}
                record["encryption"]["evidence"].append(
                    _evidence(
                        "encryption_info_header",
                        "EncryptionInfo version {}:{}".format(major, minor),
                        major=major,
                        minor=minor,
                        method=method,
                    )
                )
                info_pieces = _stream_file_ranges(encryption_info, fat, mini_fat, root_entry, header_fields, source)
                if info_pieces:
                    read_ranges.append(_range(info_pieces[0]["offset"], min(8, encryption_info["size"]), "encryption_info_header"))
                if method is None:
                    record["warnings"].append("EncryptionInfo version is not recognised")
            else:
                record["warnings"].append("EncryptionInfo stream is too short to contain a version header")

            if encrypted_package is not None:
                record["encryption"]["evidence"].append(
                    _evidence(
                        "encrypted_package_stream",
                        "EncryptedPackage stream is present ({} bytes, payload not read)".format(encrypted_package["size"]),
                        name=encrypted_package["name"],
                        size=encrypted_package["size"],
                    )
                )
            else:
                record["warnings"].append("EncryptionInfo is present but EncryptedPackage is missing")

            if record["encryption"]["method"] is not None:
                # The version header is external structure and therefore real
                # evidence.  The stream name alone is not.
                record["format"] = "ooxml"
                record["format_detail"] = "ooxml-encrypted"
                record["encryption"]["detected"] = True
            else:
                record["format_detail"] = "ole-encryption-named-stream"
                record["encryption"]["detected"] = None
                record["encryption"]["evidence_status"] = "declaration_only"
                record["encryption"]["declaration"] = {
                    "claim": "encrypted",
                    "source": "stream name",
                    "basis": "EncryptionInfo/EncryptedPackage stream names are present without a readable version header",
                    "verified": False,
                }

            record["encrypted"] = True if record["encryption"]["method"] is not None else None
            record["record_type"] = "evidence" if record["encryption"]["method"] is not None else "declaration"
            if record["encryption"]["method"] is None:
                record["evidence_status"] = "declaration_only"
            elif encrypted_package is not None:
                record["evidence_status"] = "sufficient"
            else:
                record["evidence_status"] = "partial"
            if record["encryption"]["method"] is not None:
                record["encryption"]["evidence_status"] = "sufficient" if encrypted_package is not None else "partial"
        elif encrypted_package is not None:
            record["format_detail"] = "ole-encryption-named-stream"
            record["encryption"]["declared"] = True
            record["encryption"]["detected"] = None
            record["encryption"]["evidence_status"] = "declaration_only"
            record["encryption"]["declaration"] = {
                "claim": "encrypted",
                "source": "stream name",
                "basis": "EncryptedPackage stream name is present without EncryptionInfo",
                "verified": False,
            }
            record["record_type"] = "declaration"
            record["evidence_status"] = "declaration_only"
        elif "worddocument" in names:
            record["format_detail"] = "doc"
            record["evidence_status"] = "sufficient"
            record["record_type"] = "evidence"
            doc_prefix = _read_stream_prefix(
                names["worddocument"], fat, mini_fat, root_entry, header_fields, source, 12
            )
            record["encrypted"] = _doc_fib_encrypted(doc_prefix)
            record["encryption"]["detected"] = record["encrypted"]
            if record["encrypted"] is not None:
                record["encryption"]["evidence_status"] = "sufficient"
                record["encryption"]["evidence"].append(
                    _evidence(
                        "word_fib_encrypted_flag",
                        "Word FIB fEncrypted flag is {}".format(1 if record["encrypted"] else 0),
                    )
                )
        elif "workbook" in names or "book" in names:
            record["format_detail"] = "xls"
            record["evidence_status"] = "sufficient"
            record["record_type"] = "evidence"
            workbook = names.get("workbook") or names.get("book")
            prefix = _read_stream_prefix(workbook, fat, mini_fat, root_entry, header_fields, source, 65536)
            detected = _xls_encryption(prefix)
            if detected is not None:
                record["encrypted"] = detected
                record["encryption"]["detected"] = detected
                record["encryption"]["evidence_status"] = "sufficient"
                record["encryption"]["evidence"].append(
                    _evidence(
                        "xls_biff_filepass",
                        "BIFF Globals was scanned for FilePass; encryption={}".format(detected),
                    )
                )
                read_ranges.extend(
                    _stream_prefix_ranges(
                        workbook, fat, mini_fat, root_entry, header_fields, source, len(prefix), "xls_biff_globals"
                    )
                )
        elif "powerpoint document" in names:
            record["format_detail"] = "ppt"
            record["evidence_status"] = "sufficient"
            record["record_type"] = "evidence"
            current_user = names.get("current user")
            if current_user is not None:
                detected, used_user, used_doc, edit_offset = _ppt_encryption(
                    current_user,
                    names["powerpoint document"],
                    fat,
                    mini_fat,
                    root_entry,
                    header_fields,
                    source,
                )
                if detected is not None:
                    record["encrypted"] = detected
                    record["encryption"]["detected"] = detected
                    record["encryption"]["evidence_status"] = "sufficient"
                    record["encryption"]["evidence"].append(
                        _evidence(
                            "ppt_usereditatom_length",
                            "UserEditAtom record length indicates encryption={}".format(detected),
                        )
                    )
                if used_user is not None:
                    read_ranges.extend(
                        _stream_prefix_ranges(
                            used_user, fat, mini_fat, root_entry, header_fields, source, 64, "ppt_current_user_atom"
                        )
                    )
                if used_doc is not None and edit_offset is not None:
                    read_ranges.extend(
                        _stream_logical_ranges(
                            used_doc,
                            fat,
                            mini_fat,
                            root_entry,
                            header_fields,
                            source,
                            edit_offset,
                            8,
                            "ppt_usereditatom_header",
                        )
                    )
        else:
            record["evidence_status"] = "partial"
            record["record_type"] = "evidence"

        container_incomplete = False
        first_directory = header_fields.get("first_directory_sector")
        if not _is_special_sector(first_directory) and not directory_chain:
            container_incomplete = True
            details.append(
                {
                    "scope": "ole_container",
                    "reason": "directory sector chain cannot be read from the available bytes",
                }
            )
        if header_fields.get("num_fat_sectors") and not fat:
            container_incomplete = True
            details.append({"scope": "ole_container", "reason": "FAT sectors cannot be read from the available bytes"})
        if any("incomplete" in warning or "truncated" in warning or "outside" in warning for warning in record["warnings"]):
            container_incomplete = True
        truncated = bool(details) or container_incomplete or not record["truncation"]["header_complete"]
        if record["evidence_status"] == "partial" and record["encryption"]["detected"]:
            truncated = True
        _finish(record, read_ranges, annotations, truncated=truncated, details=details)
        return

    # Header is present but not usable, or only a short prefix was available.
    if details:
        record["evidence_status"] = "partial"
        record["record_type"] = "evidence"
        _finish(record, read_ranges, [], truncated=True, details=details)
    else:
        record["evidence_status"] = "partial"
        record["record_type"] = "evidence"
        record["warnings"].append("OLE header is malformed; only the signature was accepted")
        _finish(record, read_ranges, [], truncated=True)


def _doc_fib_encrypted(prefix):
    if len(prefix) < 12:
        return None
    ident = struct.unpack_from("<H", prefix, 0)[0]
    if ident != 0xA5EC:
        return None
    flags = struct.unpack_from("<H", prefix, 10)[0]
    return bool(flags & 0x0100)


def _content_types_info(data):
    text = data.decode("utf-8", errors="replace")
    xml = parseString(text)
    root = xml.documentElement
    if root.tagName != "Types":
        return None
    namespace = root.namespaceURI
    if namespace != "http://schemas.openxmlformats.org/package/2006/content-types":
        return None
    overrides = []
    defaults = []
    for node in xml.getElementsByTagName("Override"):
        overrides.append({"part": node.getAttribute("PartName"), "type": node.getAttribute("ContentType")})
    for node in xml.getElementsByTagName("Default"):
        defaults.append({"extension": node.getAttribute("Extension"), "type": node.getAttribute("ContentType")})
    detail = None
    for item in overrides:
        content_type = item["type"]
        if "wordprocessingml" in content_type and "main+xml" in content_type:
            detail = "docx"
        elif "spreadsheetml" in content_type and "sheet.main+xml" in content_type:
            detail = "xlsx"
        elif "presentationml" in content_type and "presentation.main+xml" in content_type:
            detail = "pptx"
    return {"namespace": namespace, "overrides": overrides, "defaults": defaults, "format_detail": detail}


def _zip_member_data_ranges(record, source, zfile, content_types_name):
    annotations = []
    read_ranges = []
    for info in zfile.infolist():
        header = source.read_at(info.header_offset, 30)
        if len(header) < 30:
            continue
        name_len, extra_len = struct.unpack_from("<HH", header, 26)
        data_offset = info.header_offset + 30 + name_len + extra_len
        read_ranges.append(_range(info.header_offset, 30 + name_len + extra_len, "zip_local_header"))
        if info.compress_size:
            reason = "zip_member_payload"
            if content_types_name is not None and info.filename == content_types_name:
                reason = "content_types_xml"
            annotations.append(
                _range(
                    data_offset,
                    info.compress_size,
                    reason,
                    stream=info.filename,
                    classification="parsed" if reason == "content_types_xml" else "unparsed",
                )
            )
    start_dir = getattr(zfile, "start_dir", None)
    if isinstance(start_dir, int) and start_dir < source.size:
        read_ranges.append(_range(start_dir, source.size - start_dir, "zip_central_directory"))
    return read_ranges, annotations


def _inspect_zip(record, source):
    record["format"] = "zip"
    record["container_format"] = "zip"
    record["header"] = {"signature": "ZIP"}
    record["format_evidence"].append(
        _evidence(
            "zip_magic",
            "ZIP local-file or end-of-central-directory signature",
            offset=0,
            length=min(4, source.size),
        )
    )
    read_ranges = [_range(0, min(4, source.size), "zip_magic")]
    annotations = []
    truncated = False
    details = []
    try:
        source._handle.seek(0)
        zfile = zipfile.ZipFile(source._handle)
        names = zfile.namelist()
        record["format_evidence"].append(_evidence("zip_central_directory", "ZIP central directory is readable", members=len(names)))
        content_types_name = None
        for name in names:
            if name.casefold() == "[content_types].xml":
                content_types_name = name
                break
        if content_types_name is not None:
            info = zfile.getinfo(content_types_name)
            if info.file_size <= MAX_CONTENT_TYPES:
                with zfile.open(content_types_name) as stream:
                    data = stream.read(MAX_CONTENT_TYPES + 1)
                content = _content_types_info(data)
                if content is not None:
                    record["format"] = "ooxml"
                    record["format_detail"] = content.get("format_detail")
                    record["format_evidence"].append(
                        _evidence(
                            "content_types_xml",
                            "[Content_Types].xml declares the OOXML package namespace",
                            namespace=content["namespace"],
                            format_detail=content.get("format_detail"),
                        )
                    )
                    record["encrypted"] = False
                    record["record_type"] = "evidence"
                    record["evidence_status"] = "sufficient"
                    if content.get("format_detail"):
                        record["encryption"]["detected"] = False
                        record["encryption"]["evidence_status"] = "sufficient"
                        record["encryption"]["evidence"].append(
                            _evidence(
                                "no_encryption_envelope",
                                "the package is a plain ZIP/OOXML container; no OLE EncryptionInfo/EncryptedPackage streams exist",
                            )
                        )
                else:
                    record["warnings"].append("[Content_Types].xml does not declare the OOXML content-types namespace")
            else:
                record["warnings"].append("[Content_Types].xml exceeds the read-only inspection limit")
        member_ranges, annotations = _zip_member_data_ranges(record, source, zfile, content_types_name)
        read_ranges.extend(member_ranges)
        for annotation in annotations:
            if annotation["reason"] == "content_types_xml":
                read_ranges.append(_range(annotation["offset"], annotation["length"], "content_types_xml"))
        zfile.close()
    except Exception as exc:  # malformed/truncated ZIP structures must not crash the inventory
        truncated = True
        details.append({"scope": "zip_container", "reason": "ZIP structure is truncated or malformed: {}".format(exc)})
        record["warnings"].append(str(exc))
        record["record_type"] = "evidence"
        record["evidence_status"] = "partial"

    if record["record_type"] == "none":
        record["record_type"] = "evidence"
        record["evidence_status"] = "partial" if truncated else "sufficient"
    _finish(record, read_ranges, annotations, truncated=truncated, details=details)


def _attach_declaration(record, source, marker):
    if marker is None:
        return
    declaration = {
        "claim": "encrypted",
        "source": "filename",
        "basis": "file name contains {!r}".format(marker),
        "verified": bool(record.get("encrypted") is True),
    }
    record["declaration"] = declaration
    record["claim"] = declaration
    if record["encrypted"] is True:
        declaration["verified"] = True
    if record["record_type"] == "none":
        record["record_type"] = "declaration"
        record["evidence_status"] = "declaration_only"


def build_inventory(
    file,
    *,
    hash_algorithm="sha256",
    filename=None,
    algorithm=None,
    digest_algorithm=None,
    password=None,
    key=None,
):
    """Return a read-only inventory attestation for ``file``.

    ``file`` must be a binary file-like object.  It is not closed.  The
    function only parses container structure and never decrypts content.
    """
    if algorithm is not None:
        hash_algorithm = algorithm
    if digest_algorithm is not None:
        hash_algorithm = digest_algorithm
    if isinstance(file, (str, os.PathLike)):
        with open(file, "rb") as handle:
            return build_inventory(
                handle,
                hash_algorithm=hash_algorithm,
                filename=filename or os.fspath(file),
                password=password,
                key=key,
            )
    if isinstance(file, (bytes, bytearray)):
        return build_inventory(
            io.BytesIO(bytes(file)),
            hash_algorithm=hash_algorithm,
            filename=filename,
            password=password,
            key=key,
        )
    source = _Source(file, filename=filename)
    record = _base_record(source, hash_algorithm)
    if password is not None or key is not None:
        record["password_supplied_but_ignored"] = True
    header = source.read_at(0, 8)
    marker = _looks_encrypted_name(source.name)

    if header.startswith(OLE_MAGIC):
        try:
            _inspect_ole(record, source)
        except Exception as exc:  # only the known prefix can be reported
            record["format"] = "ole"
            record["format_detail"] = "unreadable-ole-structure"
            record["record_type"] = "evidence"
            record["evidence_status"] = "partial"
            record["warnings"].append("OLE structure could not be fully read: {}".format(exc))
            _finish(
                record,
                [_range(0, min(8, source.size), "ole_magic")],
                [],
                truncated=True,
                details=[{"scope": "ole_container", "reason": "malformed structure: {}".format(exc)}],
            )
    elif header.startswith(ZIP_MAGICS):
        try:
            _inspect_zip(record, source)
        except Exception as exc:
            record["format"] = "zip"
            record["format_detail"] = "unreadable-zip-structure"
            record["record_type"] = "evidence"
            record["evidence_status"] = "partial"
            record["warnings"].append("ZIP structure could not be fully read: {}".format(exc))
            _finish(
                record,
                [_range(0, min(4, source.size), "zip_magic")],
                [],
                truncated=True,
                details=[{"scope": "zip_container", "reason": "malformed structure: {}".format(exc)}],
            )
    elif len(header) >= 4 and OLE_MAGIC.startswith(header):
        record["format_evidence"].append(
            _evidence(
                "partial_ole_magic",
                "prefix matches the OLE2 signature but the header is truncated",
                header=header.hex(),
                offset=0,
                length=len(header),
            )
        )
        _inspect_ole(record, source)
    elif len(header) >= 2 and ZIP_MAGICS[0].startswith(header):
        record["format_evidence"].append(
            _evidence(
                "partial_zip_magic",
                "prefix matches a ZIP signature but the header is truncated",
                header=header.hex(),
                offset=0,
                length=len(header),
            )
        )
        _inspect_zip(record, source)
    else:
        record["format_evidence"].append(
            _evidence(
                "unrecognized_header",
                "no OLE2 or ZIP signature in the first bytes",
                header=header.hex(),
                offset=0,
                length=len(header),
            )
        )
        record["record_type"] = "none"
        record["evidence_status"] = "none"
        _finish(record, [], [], truncated=False)

    record["evidence"] = record["format_evidence"]
    record["structural_evidence"] = record["format_evidence"]
    _attach_declaration(record, source, marker)
    if record["record_type"] == "declaration":
        record["encryption"]["record_type"] = "declaration"
    elif record["encryption"]["detected"] is True:
        record["encryption"]["record_type"] = "evidence"
    else:
        record["encryption"]["record_type"] = "none"
    if record["encryption"]["detected"] is True:
        record["encryption"]["status"] = "encrypted"
    elif record["encryption"]["detected"] is False:
        record["encryption"]["status"] = "not_encrypted"
    elif record["declaration"] is not None or record["encryption"].get("declaration") is not None:
        record["encryption"]["status"] = "declared_encrypted"
    else:
        record["encryption"]["status"] = "unknown"
    record["digest"] = record["source_digest"]
    record["digest_algorithm"] = record["source_digest"]["algorithm"]
    record["digest_value"] = record["source_digest"]["value"]
    record["source_digest_value"] = record["source_digest"]["value"]
    record["sha256"] = record["source"]["sha256"]
    record["source_sha256"] = record["source"]["sha256"]
    record["container"] = record["container_format"]
    record["format_family"] = record["format"].upper() if record["format"] != "unknown" else None
    record["encryption_method"] = record["encryption"]["method"]
    record["unread_intervals"] = record["unread_ranges"]
    record["unread"] = record["unread_ranges"]
    record["evidence_level"] = record["evidence_status"]
    record["declaration_only"] = record["evidence_status"] == "declaration_only"
    record["decrypted"] = False
    record["password_guessed"] = False
    return record


def inventory(file, **kwargs):
    """Alias for :func:`build_inventory`."""
    return build_inventory(file, **kwargs)


def attest(file, **kwargs):
    """Alias for :func:`build_inventory`."""
    return build_inventory(file, **kwargs)


def inspect_file(file, **kwargs):
    """Alias for :func:`build_inventory`."""
    return build_inventory(file, **kwargs)


def inventory_path(path, **kwargs):
    """Convenience wrapper that opens ``path`` in binary read-only mode."""
    with open(path, "rb") as file:
        record = build_inventory(file, filename=kwargs.pop("filename", path), **kwargs)
    return record


def inventory_many(files, **kwargs):
    """Return one record per item, which may be a path or a binary file."""
    records = []
    for item in files:
        if isinstance(item, (str, bytes, os.PathLike)):
            records.append(inventory_path(item, **kwargs))
        else:
            records.append(build_inventory(item, **kwargs))
    return records


class _CallableInventoryModule(types.ModuleType):
    """Let ``msoffcrypto.inventory(file)`` and the module API coexist."""

    def __call__(self, file, **kwargs):
        return build_inventory(file, **kwargs)


sys.modules[__name__].__class__ = _CallableInventoryModule
