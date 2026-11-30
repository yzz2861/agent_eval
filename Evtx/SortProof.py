from __future__ import annotations

import hashlib
import json
import os
import struct
from dataclasses import dataclass

from .BinaryParser import ParseException, parse_filetime

RECORD_MAGIC = 0x2A2A
RECORD_MAGIC_BYTES = struct.pack("<I", RECORD_MAGIC)
RECORD_HEADER_SIZE = 0x18
CHUNK_DATA_OFFSET = 0x200
CHUNK_SIZE = 0x10000
SCHEMA_VERSION = "1.0"


@dataclass(frozen=True)
class PhysicalEntry:
    entry_type: str
    physical_order: int
    chunk_index: int
    offset: int
    relative_offset: int
    length: int
    end_offset: int
    record_number: int | None = None
    filetime_raw: int | None = None
    timestamp: str | None = None
    status: str = "valid"
    error: str | None = None

    def as_dict(self):
        result = {
            "entry_type": self.entry_type,
            "physical_order": self.physical_order,
            "chunk_index": self.chunk_index,
            "offset": self.offset,
            "relative_offset": self.relative_offset,
            "end_offset": self.end_offset,
            "length": self.length,
        }
        if self.entry_type == "record":
            result.update(
                {
                    "record_number": self.record_number,
                    "filetime_raw": self.filetime_raw,
                    "timestamp": self.timestamp,
                    "status": self.status,
                    "error": self.error,
                }
            )
        else:
            result.update({"status": self.status, "error": self.error})
        return result


def _file_metadata(path):
    digest = hashlib.sha256()
    size = 0
    with open(path, "rb") as f:
        while True:
            chunk = f.read(1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
            size += len(chunk)
    return {
        "source_path": os.path.abspath(path),
        "source_name": os.path.basename(path),
        "source_size": size,
        "source_sha256": digest.hexdigest(),
    }


def _candidate_record(buf, offset, data_end):
    if data_end - offset < RECORD_HEADER_SIZE:
        return None, "record_header_truncated"

    magic, size, record_number, filetime_raw = struct.unpack_from("<IIQQ", buf, offset)
    if magic != RECORD_MAGIC:
        return None, "invalid_record_magic"
    if size < RECORD_HEADER_SIZE:
        return None, "record_size_too_small"
    if size > CHUNK_SIZE or offset + size > data_end:
        return None, "record_size_outside_chunk_data"

    duplicated_size = struct.unpack_from("<I", buf, offset + size - 4)[0]
    if duplicated_size != size:
        return None, "record_size_mismatch"

    timestamp_status = "valid"
    timestamp = None
    error = None
    if filetime_raw == 0:
        timestamp_status = "timestamp_missing"
    else:
        parsed = parse_filetime(filetime_raw)
        if parsed.tzinfo is None:
            timestamp_status = "timestamp_invalid"
            error = "FILETIME cannot be converted to a timestamp"
        else:
            timestamp = parsed.isoformat()

    return {
        "record_number": record_number,
        "size": size,
        "filetime_raw": filetime_raw,
        "timestamp": timestamp,
        "timestamp_status": timestamp_status,
        "error": error,
    }, None


def _gap(order, chunk_index, chunk_offset, start, end, error):
    return PhysicalEntry(
        entry_type="gap",
        physical_order=order,
        chunk_index=chunk_index,
        offset=start,
        relative_offset=start - chunk_offset,
        length=end - start,
        end_offset=end,
        status="corrupt",
        error=error,
    )


def scan_physical_entries(evtx):
    entries = []
    order = 1
    file_header = evtx.get_file_header()

    for chunk_index, chunk in enumerate(file_header.chunks()):
        if not chunk.check_magic():
            continue

        chunk_offset = chunk.offset()
        try:
            next_record_offset = chunk.next_record_offset()
        except ParseException as e:
            entries.append(
                _gap(
                    order,
                    chunk_index,
                    chunk_offset,
                    chunk_offset + CHUNK_DATA_OFFSET,
                    chunk_offset + CHUNK_SIZE,
                    str(e),
                )
            )
            order += 1
            continue

        data_start = chunk_offset + CHUNK_DATA_OFFSET
        data_end = min(chunk_offset + max(next_record_offset, CHUNK_DATA_OFFSET), chunk_offset + CHUNK_SIZE)
        cursor = data_start

        while cursor < data_end:
            candidate = evtx._buf.find(RECORD_MAGIC_BYTES, cursor, data_end)
            if candidate == -1:
                entries.append(_gap(order, chunk_index, chunk_offset, cursor, data_end, "no valid record magic found"))
                order += 1
                break

            if candidate > cursor:
                entries.append(
                    _gap(
                        order,
                        chunk_index,
                        chunk_offset,
                        cursor,
                        candidate,
                        "unparseable bytes before next record magic",
                    )
                )
                order += 1

            record, error = _candidate_record(evtx._buf, candidate, data_end)
            if error is not None:
                next_candidate = evtx._buf.find(RECORD_MAGIC_BYTES, candidate + len(RECORD_MAGIC_BYTES), data_end)
                gap_end = data_end if next_candidate == -1 else next_candidate
                entries.append(_gap(order, chunk_index, chunk_offset, candidate, gap_end, error))
                order += 1
                cursor = gap_end
                continue

            entries.append(
                PhysicalEntry(
                    entry_type="record",
                    physical_order=order,
                    chunk_index=chunk_index,
                    offset=candidate,
                    relative_offset=candidate - chunk_offset,
                    length=record["size"],
                    end_offset=candidate + record["size"],
                    record_number=record["record_number"],
                    filetime_raw=record["filetime_raw"],
                    timestamp=record["timestamp"],
                    status=record["timestamp_status"],
                    error=record["error"],
                )
            )
            order += 1
            cursor = candidate + record["size"]

    return entries


def _proof_metadata(path, proof_name, ordering, ordering_key, selection, tie_break, tie_break_key):
    metadata = _file_metadata(path)
    metadata.update(
        {
            "schema_version": SCHEMA_VERSION,
            "proof": proof_name,
            "ordering_rule": ordering,
            "ordering_key": ordering_key,
            "selection_rule": selection,
            "selection": {
                "entry_type": ["record"],
                "included_status": ["valid"],
                "excluded_entry_type": ["gap"],
                "excluded_status": ["timestamp_missing", "timestamp_invalid"],
                "timestamp_field": "record-header FILETIME at relative offset 0x10",
            },
            "tie_break_rule": tie_break,
            "tie_break_key": tie_break_key,
        }
    )
    return metadata


def build_sort_proofs(path):
    from .Evtx import Evtx

    with Evtx(path) as evtx:
        physical_entries = scan_physical_entries(evtx)

    physical_proof = {
        "metadata": _proof_metadata(
            path,
            "physical_order",
            "chunk_index ascending, then physical offset ascending",
            ["chunk_index", "offset"],
            "all structurally parseable records and all corrupt physical gaps",
            "not applicable; physical scan order is retained",
            [],
        ),
        "entries": [entry.as_dict() for entry in physical_entries],
    }

    physical_records = [entry for entry in physical_entries if entry.entry_type == "record"]
    timestamp_records = [
        entry for entry in physical_records if entry.status == "valid" and entry.filetime_raw is not None
    ]
    timestamp_records = sorted(timestamp_records, key=lambda entry: (entry.filetime_raw, entry.physical_order))

    selected_orders = {entry.physical_order for entry in timestamp_records}
    excluded_entries = [entry.as_dict() for entry in physical_entries if entry.physical_order not in selected_orders]
    timestamp_entries = []
    timestamp_order = 1
    index = 0
    while index < len(timestamp_records):
        current = timestamp_records[index]
        end = index + 1
        while end < len(timestamp_records) and timestamp_records[end].filetime_raw == current.filetime_raw:
            end += 1

        for tie_order, entry in enumerate(timestamp_records[index:end], start=1):
            item = entry.as_dict()
            item.update(
                {
                    "timestamp_order": timestamp_order,
                    "tie_group_size": end - index,
                    "tie_order": tie_order,
                }
            )
            timestamp_entries.append(item)
            timestamp_order += 1
        index = end

    timestamp_proof = {
        "metadata": _proof_metadata(
            path,
            "timestamp_order",
            "raw record-header FILETIME ascending; no second-level truncation",
            ["filetime_raw", "physical_order"],
            "structurally parseable records with a nonzero, convertible FILETIME only",
            "for equal FILETIME values, physical_order ascending from the physical-order proof",
            ["filetime_raw", "physical_order"],
        ),
        "entries": timestamp_entries,
        "excluded_entries": excluded_entries,
    }
    return physical_proof, timestamp_proof


def write_sort_proofs(path, output_dir=None, physical_path=None, timestamp_path=None):
    physical_proof, timestamp_proof = build_sort_proofs(path)
    stem = os.path.splitext(os.path.basename(path))[0]
    output_dir = output_dir or os.path.dirname(os.path.abspath(path))
    physical_path = physical_path or os.path.join(output_dir, stem + ".physical-order.json")
    timestamp_path = timestamp_path or os.path.join(output_dir, stem + ".timestamp-order.json")

    os.makedirs(os.path.dirname(os.path.abspath(physical_path)), exist_ok=True)
    os.makedirs(os.path.dirname(os.path.abspath(timestamp_path)), exist_ok=True)
    with open(physical_path, "w", encoding="utf-8") as f:
        json.dump(physical_proof, f, indent=2, sort_keys=True)
        f.write("\n")
    with open(timestamp_path, "w", encoding="utf-8") as f:
        json.dump(timestamp_proof, f, indent=2, sort_keys=True)
        f.write("\n")
    return physical_path, timestamp_path
