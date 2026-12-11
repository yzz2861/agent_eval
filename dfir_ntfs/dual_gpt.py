"""Read-only reconciliation for primary and backup GPT tables.

Each side has a reserved array of 256 128-byte partition entries.  The
implementation reads the header prefix and entry array once, validates the
entry-array CRC over that same buffer, and decodes partition details from it.
Thus producing the report does not require another read of the image.
"""

from __future__ import annotations

import argparse
import binascii
import json
import os
import struct
import sys
import uuid
from dataclasses import dataclass
from typing import Any, BinaryIO

MAX_ENTRY_COUNT = 256
PARTITION_ENTRY_SIZE = 128
RESERVED_ENTRY_ARRAY_SIZE = MAX_ENTRY_COUNT * PARTITION_ENTRY_SIZE
DEFAULT_SECTOR_SIZE = 512
DEFAULT_READ_LIMIT_BYTES = 72 * 1024
HEADER_PREFIX_SIZE = 92
GPT_SIGNATURE = b"EFI PART"
HEADER_STRUCT = struct.Struct("<8sLLLLQQQQ16sQLLL")
ENTRY_STRUCT = struct.Struct("<16s16sQQQ72s")

STATUS_CONSISTENT = "consistent"
STATUS_CONFLICT = "conflict"
STATUS_PARTIAL = "partial"
STATUS_UNAVAILABLE = "unavailable"


class DualGPTError(ValueError):
    """Base class for dual-GPT inspection errors."""


class ReadBudgetExceeded(DualGPTError):
    """The cumulative read budget was exceeded."""


@dataclass
class ReadMeter:
    """Count bytes returned by image reads."""

    limit_bytes: int
    bytes_read: int = 0
    read_calls: int = 0

    def record(self, data: bytes) -> None:
        self.read_calls += 1
        self.bytes_read += len(data)
        if self.bytes_read > self.limit_bytes:
            raise ReadBudgetExceeded(
                "Cumulative read limit exceeded: {} > {} bytes".format(
                    self.bytes_read, self.limit_bytes
                )
            )


@dataclass
class TableInspection:
    side: str
    status: str
    valid: bool
    header_offset: int | None
    header_lba: int | None
    header: dict[str, Any] | None
    entry_array: dict[str, Any] | None
    entries: list[dict[str, Any]]
    failure: dict[str, Any] | None
    read_bytes: int
    read_calls: int
    entry_bytes: bytes | None = None

    def to_dict(self) -> dict[str, Any]:
        result = self.__dict__.copy()
        result.pop("entry_bytes", None)
        return result


def crc32_bytes(data: bytes | bytearray) -> int:
    return binascii.crc32(data) & 0xFFFFFFFF


def _seek(stream: BinaryIO, offset: int, whence: int = os.SEEK_SET) -> int:
    result = stream.seek(offset, whence)
    if isinstance(result, int):
        return result
    return offset


def _read_exact(stream: BinaryIO, size: int, meter: ReadMeter) -> bytes:
    """Read exactly ``size`` bytes, returning a short buffer at EOF."""
    chunks: list[bytes] = []
    remaining = size

    while remaining > 0:
        chunk = stream.read(remaining)
        if chunk is None:
            raise DualGPTError("The image stream returned None from read()")
        if not isinstance(chunk, bytes):
            raise DualGPTError("The image stream must return bytes from read()")
        if not chunk:
            break

        meter.record(chunk)
        chunks.append(chunk)
        remaining -= len(chunk)

    return b"".join(chunks)


def _guid_string(raw: bytes) -> str:
    return str(uuid.UUID(bytes_le=raw))


def _partition_name(raw: bytes) -> str:
    try:
        name = raw.decode("utf-16le")
    except UnicodeDecodeError:
        return ""
    null_position = name.find("\x00")
    if null_position != -1:
        name = name[:null_position]
    return name


def _failure(
    code: str,
    stage: str,
    message: str,
    *,
    offset: int | None = None,
    length: int | None = None,
    **details: Any,
) -> dict[str, Any]:
    failure: dict[str, Any] = {
        "code": code,
        "stage": stage,
        "message": message,
    }
    if offset is not None:
        failure["offset"] = offset
    if length is not None:
        failure["length"] = length
    failure.update(details)
    return failure


def _parse_partition_entries(
    array_bytes: bytes,
    entry_count: int,
    entry_size: int,
    array_offset: int,
    sector_size: int,
) -> list[dict[str, Any]]:
    entries: list[dict[str, Any]] = []

    for index in range(entry_count):
        entry_offset = index * entry_size
        raw_entry = array_bytes[entry_offset : entry_offset + PARTITION_ENTRY_SIZE]
        if len(raw_entry) < PARTITION_ENTRY_SIZE:
            break

        (
            type_guid_raw,
            unique_guid_raw,
            starting_lba,
            ending_lba,
            attributes,
            name_raw,
        ) = ENTRY_STRUCT.unpack(raw_entry)

        if type_guid_raw == b"\x00" * 16:
            continue

        entries.append(
            {
                "index": index,
                "entry_offset": array_offset + entry_offset,
                "partition_type_guid": _guid_string(type_guid_raw),
                "unique_partition_guid": _guid_string(unique_guid_raw),
                "starting_lba": starting_lba,
                "ending_lba": ending_lba,
                "start_byte": starting_lba * sector_size,
                "end_byte": (ending_lba + 1) * sector_size,
                "attributes": attributes,
                "partition_name": _partition_name(name_raw),
            }
        )

    return entries


def inspect_table(
    stream: BinaryIO,
    *,
    side: str,
    volume_size: int,
    sector_size: int,
    meter: ReadMeter,
) -> TableInspection:
    """Inspect and validate one fixed-location GPT table."""
    reads_before = meter.bytes_read
    calls_before = meter.read_calls

    if side == "primary":
        header_offset = sector_size
    elif side == "backup":
        header_offset = volume_size - sector_size
    else:
        raise DualGPTError("Unknown table side: {}".format(side))

    def report(
        status: str,
        valid: bool,
        *,
        header: dict[str, Any] | None = None,
        entry_array: dict[str, Any] | None = None,
        entries: list[dict[str, Any]] | None = None,
        failure: dict[str, Any] | None = None,
        entry_bytes: bytes | None = None,
        header_lba: int | None = None,
    ) -> TableInspection:
        return TableInspection(
            side=side,
            status=status,
            valid=valid,
            header_offset=header_offset,
            header_lba=header_lba,
            header=header,
            entry_array=entry_array,
            entries=entries or [],
            failure=failure,
            read_bytes=meter.bytes_read - reads_before,
            read_calls=meter.read_calls - calls_before,
            entry_bytes=entry_bytes,
        )

    if sector_size < 512 or sector_size % 512 != 0:
        return report(
            "invalid",
            False,
            failure=_failure(
                "invalid_sector_size",
                "configuration",
                "Invalid sector size: {}".format(sector_size),
            ),
        )

    if header_offset < 0 or header_offset + HEADER_PREFIX_SIZE > volume_size:
        return report(
            "invalid",
            False,
            failure=_failure(
                "header_out_of_bounds",
                "header",
                "{} header is outside the image".format(side),
                offset=max(header_offset, 0),
                length=HEADER_PREFIX_SIZE,
                image_size=volume_size,
            ),
        )

    _seek(stream, header_offset)
    prefix = _read_exact(stream, HEADER_PREFIX_SIZE, meter)
    if len(prefix) < HEADER_PREFIX_SIZE:
        return report(
            "short_read",
            False,
            failure=_failure(
                "short_gpt_header",
                "header",
                "Short GPT header read: {} of {} bytes".format(
                    len(prefix), HEADER_PREFIX_SIZE
                ),
                offset=header_offset,
                length=len(prefix),
                requested_length=HEADER_PREFIX_SIZE,
            ),
        )

    if prefix[:8] != GPT_SIGNATURE:
        return report(
            "invalid_signature",
            False,
            header={"signature_hex": prefix[:8].hex()},
            failure=_failure(
                "invalid_gpt_signature",
                "header",
                "Invalid GPT signature: {!r}".format(prefix[:8]),
                offset=header_offset,
                length=8,
                expected_signature=GPT_SIGNATURE.decode("ascii"),
                actual_signature_hex=prefix[:8].hex(),
            ),
        )

    (
        signature,
        revision,
        header_size,
        stored_header_crc,
        _reserved,
        my_lba,
        alternate_lba,
        first_usable_lba,
        last_usable_lba,
        disk_guid_raw,
        entry_lba,
        entry_count,
        entry_size,
        stored_entry_crc,
    ) = HEADER_STRUCT.unpack(prefix)

    header_info: dict[str, Any] = {
        "signature": signature.decode("ascii", errors="replace"),
        "revision": revision,
        "header_size": header_size,
        "header_crc32": stored_header_crc,
        "my_lba": my_lba,
        "alternate_lba": alternate_lba,
        "first_usable_lba": first_usable_lba,
        "last_usable_lba": last_usable_lba,
        "disk_guid": _guid_string(disk_guid_raw),
        "partition_entry_lba": entry_lba,
        "number_of_partition_entries": entry_count,
        "size_of_partition_entry": entry_size,
        "partition_entry_crc32": stored_entry_crc,
    }

    if header_size < HEADER_PREFIX_SIZE or header_size > sector_size:
        return report(
            "invalid_header_size",
            False,
            header=header_info,
            header_lba=my_lba,
            failure=_failure(
                "invalid_header_size",
                "header",
                "Invalid GPT header size: {}".format(header_size),
                offset=header_offset,
                length=header_size,
                sector_size=sector_size,
            ),
        )

    if header_size > HEADER_PREFIX_SIZE:
        header_tail = _read_exact(
            stream, header_size - HEADER_PREFIX_SIZE, meter
        )
        if len(header_tail) < header_size - HEADER_PREFIX_SIZE:
            return report(
                "short_read",
                False,
                header=header_info,
                header_lba=my_lba,
                failure=_failure(
                    "short_gpt_header",
                    "header",
                    "Short GPT header extension read",
                    offset=header_offset + HEADER_PREFIX_SIZE,
                    length=len(header_tail),
                    requested_length=header_size - HEADER_PREFIX_SIZE,
                ),
            )
        header_bytes = prefix + header_tail
    else:
        header_bytes = prefix

    crc_buffer = bytearray(header_bytes[:header_size])
    crc_buffer[16:20] = b"\x00\x00\x00\x00"
    calculated_header_crc = crc32_bytes(crc_buffer)
    header_info["calculated_header_crc32"] = calculated_header_crc
    header_info["header_checksum_valid"] = (
        calculated_header_crc == stored_header_crc
    )

    if calculated_header_crc != stored_header_crc:
        return report(
            "checksum_failed",
            False,
            header=header_info,
            header_lba=my_lba,
            failure=_failure(
                "header_crc32_mismatch",
                "header_checksum",
                "GPT header CRC32 mismatch: stored {:#010x}, calculated {:#010x}".format(
                    stored_header_crc, calculated_header_crc
                ),
                offset=header_offset,
                length=header_size,
                checksum_field_offset=header_offset + 16,
                stored_crc32=stored_header_crc,
                calculated_crc32=calculated_header_crc,
            ),
        )

    if revision == 0:
        return report(
            "invalid_revision",
            False,
            header=header_info,
            header_lba=my_lba,
            failure=_failure(
                "invalid_revision",
                "header",
                "Invalid GPT revision: {}".format(revision),
                offset=header_offset + 8,
                length=4,
            ),
        )

    expected_header_lba = header_offset // sector_size
    if my_lba != expected_header_lba:
        return report(
            "invalid_header_lba",
            False,
            header=header_info,
            header_lba=my_lba,
            failure=_failure(
                "invalid_header_lba",
                "header",
                "Header LBA {} does not match physical LBA {}".format(
                    my_lba, expected_header_lba
                ),
                offset=header_offset + 24,
                length=8,
                actual_lba=my_lba,
                expected_lba=expected_header_lba,
            ),
        )

    if alternate_lba == 0 or alternate_lba == my_lba:
        return report(
            "invalid_alternate_lba",
            False,
            header=header_info,
            header_lba=my_lba,
            failure=_failure(
                "invalid_alternate_lba",
                "header",
                "Invalid alternate GPT header LBA: {}".format(alternate_lba),
                offset=header_offset + 32,
                length=8,
                alternate_lba=alternate_lba,
            ),
        )

    if entry_size != PARTITION_ENTRY_SIZE:
        return report(
            "unsupported_entry_size",
            False,
            header=header_info,
            header_lba=my_lba,
            failure=_failure(
                "unsupported_partition_entry_size",
                "partition_entries",
                "This inspector requires 128-byte entries; header says {}".format(
                    entry_size
                ),
                offset=header_offset + 84,
                length=4,
                actual_entry_size=entry_size,
                required_entry_size=PARTITION_ENTRY_SIZE,
            ),
        )

    if entry_count > MAX_ENTRY_COUNT:
        return report(
            "too_many_entries",
            False,
            header=header_info,
            header_lba=my_lba,
            failure=_failure(
                "partition_entry_count_exceeds_reserved_capacity",
                "partition_entries",
                "Entry count {} exceeds reserved capacity {}".format(
                    entry_count, MAX_ENTRY_COUNT
                ),
                offset=header_offset + 80,
                length=4,
                entry_count=entry_count,
                maximum_entry_count=MAX_ENTRY_COUNT,
            ),
        )

    array_offset = entry_lba * sector_size
    array_length = entry_count * entry_size
    array_end = array_offset + array_length

    if entry_lba <= 1:
        return report(
            "invalid_entry_lba",
            False,
            header=header_info,
            header_lba=my_lba,
            failure=_failure(
                "invalid_partition_entry_lba",
                "partition_entries",
                "Invalid partition entry LBA: {}".format(entry_lba),
                offset=header_offset + 72,
                length=8,
                entry_lba=entry_lba,
            ),
        )

    if array_offset < 0 or array_end > volume_size:
        return report(
            "entry_array_out_of_bounds",
            False,
            header=header_info,
            header_lba=my_lba,
            failure=_failure(
                "partition_entry_array_out_of_bounds",
                "partition_entries",
                "Entry array [{}, {}) is outside image size {}".format(
                    array_offset, array_end, volume_size
                ),
                offset=array_offset,
                length=array_length,
                image_size=volume_size,
            ),
        )

    if side == "primary" and array_offset < header_offset + sector_size:
        return report(
            "entry_array_overlaps_header",
            False,
            header=header_info,
            header_lba=my_lba,
            failure=_failure(
                "partition_entry_array_overlaps_primary_header",
                "partition_entries",
                "Primary entry array starts before the header sector ends",
                offset=array_offset,
                length=array_length,
                header_end=header_offset + sector_size,
            ),
        )

    if side == "backup" and array_end > header_offset:
        return report(
            "entry_array_overlaps_header",
            False,
            header=header_info,
            header_lba=my_lba,
            failure=_failure(
                "partition_entry_array_overlaps_backup_header",
                "partition_entries",
                "Backup entry array extends into or past the backup header",
                offset=array_offset,
                length=array_length,
                header_offset=header_offset,
            ),
        )

    _seek(stream, array_offset)
    array_bytes = _read_exact(stream, array_length, meter)
    if len(array_bytes) < array_length:
        return report(
            "short_read",
            False,
            header=header_info,
            header_lba=my_lba,
            entry_array={
                "offset": array_offset,
                "lba": entry_lba,
                "requested_length": array_length,
                "read_length": len(array_bytes),
            },
            failure=_failure(
                "short_partition_entry_array",
                "partition_entries",
                "Short entry array read: {} of {} bytes".format(
                    len(array_bytes), array_length
                ),
                offset=array_offset,
                length=len(array_bytes),
                requested_length=array_length,
            ),
        )

    calculated_entry_crc = crc32_bytes(array_bytes)
    entry_array_info: dict[str, Any] = {
        "offset": array_offset,
        "lba": entry_lba,
        "length": array_length,
        "entry_count": entry_count,
        "entry_size": entry_size,
        "crc32": stored_entry_crc,
        "calculated_crc32": calculated_entry_crc,
        "checksum_valid": calculated_entry_crc == stored_entry_crc,
    }
    entries = _parse_partition_entries(
        array_bytes, entry_count, entry_size, array_offset, sector_size
    )

    if calculated_entry_crc != stored_entry_crc:
        return report(
            "checksum_failed",
            False,
            header=header_info,
            header_lba=my_lba,
            entry_array=entry_array_info,
            entries=entries,
            entry_bytes=array_bytes,
            failure=_failure(
                "partition_entry_crc32_mismatch",
                "partition_entry_checksum",
                "Partition entry array CRC32 mismatch: stored {:#010x}, calculated {:#010x}".format(
                    stored_entry_crc, calculated_entry_crc
                ),
                offset=array_offset,
                length=array_length,
                checksum_field_offset=header_offset + 88,
                stored_crc32=stored_entry_crc,
                calculated_crc32=calculated_entry_crc,
            ),
        )

    return report(
        "valid",
        True,
        header=header_info,
        header_lba=my_lba,
        entry_array=entry_array_info,
        entries=entries,
        entry_bytes=array_bytes,
    )


def _group_byte_ranges(
    primary_bytes: bytes | None,
    backup_bytes: bytes | None,
    primary_array_offset: int | None,
    backup_array_offset: int | None,
    entry_size: int,
) -> list[dict[str, Any]]:
    if primary_bytes is None or backup_bytes is None:
        return []

    ranges: list[dict[str, Any]] = []
    common_length = min(len(primary_bytes), len(backup_bytes))
    run_start: int | None = None

    def add_run(start: int, end: int) -> None:
        first_entry = start // entry_size
        last_entry = max(first_entry, (end - 1) // entry_size)
        ranges.append(
            {
                "array_start_offset": start,
                "array_end_offset": end,
                "length": end - start,
                "primary_image_offset": (
                    None
                    if primary_array_offset is None
                    else primary_array_offset + start
                ),
                "backup_image_offset": (
                    None
                    if backup_array_offset is None
                    else backup_array_offset + start
                ),
                "first_entry_index": first_entry,
                "last_entry_index": last_entry,
                "entry_indices": list(range(first_entry, last_entry + 1)),
            }
        )

    for position in range(common_length + 1):
        different = (
            position < common_length and primary_bytes[position] != backup_bytes[position]
        )
        if different and run_start is None:
            run_start = position
        elif not different and run_start is not None:
            add_run(run_start, position)
            run_start = None

    if len(primary_bytes) != len(backup_bytes):
        longer_side = "primary" if len(primary_bytes) > len(backup_bytes) else "backup"
        start = common_length
        end = max(len(primary_bytes), len(backup_bytes))
        ranges.append(
            {
                "array_start_offset": start,
                "array_end_offset": end,
                "length": end - start,
                "primary_image_offset": primary_array_offset + start,
                "backup_image_offset": backup_array_offset + start,
                "first_entry_index": start // entry_size,
                "last_entry_index": (end - 1) // entry_size,
                "entry_indices": list(
                    range(start // entry_size, (end - 1) // entry_size + 1)
                ),
                "length_difference_side": longer_side,
            }
        )

    return ranges


def _symmetric_difference_ranges(
    primary_range: tuple[int, int], backup_range: tuple[int, int]
) -> list[dict[str, int]]:
    """Return byte intervals present in exactly one half-open layout range."""
    intervals: list[tuple[int, int]] = []
    p_start, p_end = primary_range
    b_start, b_end = backup_range

    for own_start, own_end, other_start, other_end in (
        (p_start, p_end, b_start, b_end),
        (b_start, b_end, p_start, p_end),
    ):
        if own_end <= other_start or own_start >= other_end:
            intervals.append((own_start, own_end))
            continue
        if own_start < other_start:
            intervals.append((own_start, other_start))
        if own_end > other_end:
            intervals.append((other_end, own_end))

    intervals.sort()
    return [
        {"start_byte": start, "end_byte": end, "length_bytes": end - start}
        for start, end in intervals
    ]


def _entry_difference_range(
    primary_entry: dict[str, Any], backup_entry: dict[str, Any]
) -> dict[str, Any]:
    primary_range = (primary_entry["start_byte"], primary_entry["end_byte"])
    backup_range = (backup_entry["start_byte"], backup_entry["end_byte"])
    envelope_start = min(primary_range[0], backup_range[0])
    envelope_end = max(primary_range[1], backup_range[1])
    return {
        "start_lba": min(primary_entry["starting_lba"], backup_entry["starting_lba"]),
        "end_lba_exclusive": max(
            primary_entry["ending_lba"] + 1, backup_entry["ending_lba"] + 1
        ),
        "start_byte": envelope_start,
        "end_byte": envelope_end,
        "length_bytes": envelope_end - envelope_start,
        "symmetric_difference": _symmetric_difference_ranges(
            primary_range, backup_range
        ),
    }


def compare_tables(
    primary: TableInspection, backup: TableInspection, sector_size: int
) -> dict[str, Any]:
    """Compare two checksum-valid tables and mark all layout differences."""
    primary_array = primary.entry_array or {}
    backup_array = backup.entry_array or {}
    entry_size = int(primary_array.get("entry_size", PARTITION_ENTRY_SIZE))
    raw_ranges = _group_byte_ranges(
        primary.entry_bytes,
        backup.entry_bytes,
        primary_array.get("offset"),
        backup_array.get("offset"),
        entry_size,
    )

    primary_by_index = {entry["index"]: entry for entry in primary.entries}
    backup_by_index = {entry["index"]: entry for entry in backup.entries}
    compared_fields = (
        "partition_type_guid",
        "unique_partition_guid",
        "starting_lba",
        "ending_lba",
        "attributes",
        "partition_name",
    )

    entry_conflicts: list[dict[str, Any]] = []
    difference_ranges: list[dict[str, Any]] = []

    for index in sorted(set(primary_by_index) | set(backup_by_index)):
        primary_entry = primary_by_index.get(index)
        backup_entry = backup_by_index.get(index)

        if primary_entry is None or backup_entry is None:
            present_entry = primary_entry or backup_entry
            assert present_entry is not None
            missing_side = "backup" if primary_entry is not None else "primary"
            range_info = {
                "start_lba": present_entry["starting_lba"],
                "end_lba_exclusive": present_entry["ending_lba"] + 1,
                "start_byte": present_entry["start_byte"],
                "end_byte": present_entry["end_byte"],
                "length_bytes": present_entry["end_byte"]
                - present_entry["start_byte"],
                "symmetric_difference": [
                    {
                        "start_byte": present_entry["start_byte"],
                        "end_byte": present_entry["end_byte"],
                        "length_bytes": present_entry["end_byte"]
                        - present_entry["start_byte"],
                    }
                ],
            }
            conflict = {
                "entry_index": index,
                "conflict_type": "entry_presence",
                "missing_side": missing_side,
                "entry": present_entry,
                "difference_range": range_info,
            }
            entry_conflicts.append(conflict)
            for interval in range_info["symmetric_difference"]:
                difference_ranges.append(
                    {
                        "entry_index": index,
                        "conflict_type": "entry_presence",
                        **interval,
                    }
                )
            continue

        changed_fields: dict[str, dict[str, Any]] = {}
        for field_name in compared_fields:
            if primary_entry[field_name] != backup_entry[field_name]:
                changed_fields[field_name] = {
                    "primary": primary_entry[field_name],
                    "backup": backup_entry[field_name],
                }

        if not changed_fields:
            continue

        range_changed = any(
            field_name in changed_fields
            for field_name in ("starting_lba", "ending_lba")
        )
        range_info = _entry_difference_range(primary_entry, backup_entry)
        conflict = {
            "entry_index": index,
            "conflict_type": "partition_range" if range_changed else "partition_metadata",
            "changed_fields": changed_fields,
            "primary_entry": primary_entry,
            "backup_entry": backup_entry,
            "difference_range": range_info,
        }
        entry_conflicts.append(conflict)

        for interval in range_info["symmetric_difference"]:
            difference_ranges.append(
                {
                    "entry_index": index,
                    "conflict_type": conflict["conflict_type"],
                    **interval,
                }
            )

    return {
        "layout_identical": not entry_conflicts,
        "byte_identical": not raw_ranges,
        "entry_conflict_count": len(entry_conflicts),
        "raw_difference_byte_count": sum(item["length"] for item in raw_ranges),
        "raw_entry_difference_ranges": raw_ranges,
        "entry_conflicts": entry_conflicts,
        "difference_ranges": difference_ranges,
    }


def _open_source(source: str | os.PathLike[str] | BinaryIO) -> tuple[BinaryIO, bool]:
    if hasattr(source, "read") and hasattr(source, "seek"):
        return source, False
    return open(os.fspath(source), "rb"), True


def _stream_size(stream: BinaryIO) -> int | None:
    try:
        _seek(stream, 0, os.SEEK_END)
        size = stream.tell()
        _seek(stream, 0)
    except (OSError, AttributeError):
        return None
    return size if isinstance(size, int) else None


def _usable_layout(table: TableInspection) -> dict[str, Any]:
    return {
        "side": table.side,
        "checksum_valid": True,
        "header": table.header,
        "entry_array": table.entry_array,
        "entries": table.entries,
    }


def inspect_gpt_image(
    source: str | os.PathLike[str] | BinaryIO,
    *,
    sector_size: int = DEFAULT_SECTOR_SIZE,
    read_limit_bytes: int = DEFAULT_READ_LIMIT_BYTES,
) -> dict[str, Any]:
    """Inspect both GPT copies and return a JSON-serializable report."""
    stream, owned = _open_source(source)
    meter = ReadMeter(limit_bytes=read_limit_bytes)

    try:
        image_size = _stream_size(stream)
        if image_size is None:
            raise DualGPTError("Cannot determine the image size")

        primary = inspect_table(
            stream,
            side="primary",
            volume_size=image_size,
            sector_size=sector_size,
            meter=meter,
        )
        backup = inspect_table(
            stream,
            side="backup",
            volume_size=image_size,
            sector_size=sector_size,
            meter=meter,
        )
    finally:
        if owned:
            stream.close()

    if primary.valid and backup.valid:
        comparison = compare_tables(primary, backup, sector_size)
        status = (
            STATUS_CONSISTENT
            if comparison["layout_identical"]
            else STATUS_CONFLICT
        )
        usable_layout = None
        failure_location = None
    else:
        comparison = None
        valid_tables = [table for table in (primary, backup) if table.valid]
        if len(valid_tables) == 1:
            usable_table = valid_tables[0]
            failed_table = backup if usable_table.side == "primary" else primary
            status = STATUS_PARTIAL
            usable_layout = _usable_layout(usable_table)
            failure_location = {
                "side": failed_table.side,
                **(failed_table.failure or {}),
            }
        else:
            status = STATUS_UNAVAILABLE
            usable_layout = None
            failure_location = {
                "primary": primary.failure,
                "backup": backup.failure,
            }

    if isinstance(source, (str, os.PathLike)):
        image_name: str | None = os.fspath(source)
    else:
        image_name = getattr(source, "name", None)
        if not isinstance(image_name, str):
            image_name = None

    return {
        "format": "dfir-ntfs-gpt-dual-table-report/v1",
        "status": status,
        "image": image_name,
        "sector_size": sector_size,
        "image_size": image_size,
        "read_accounting": {
            "bytes_read": meter.bytes_read,
            "read_calls": meter.read_calls,
            "limit_bytes": meter.limit_bytes,
            "within_limit": meter.bytes_read <= meter.limit_bytes,
        },
        "reserved_entry_count": MAX_ENTRY_COUNT,
        "partition_entry_size": PARTITION_ENTRY_SIZE,
        "primary": primary.to_dict(),
        "backup": backup.to_dict(),
        "comparison": comparison,
        "conflicts": comparison["entry_conflicts"] if comparison is not None else [],
        "difference_ranges": (
            comparison["difference_ranges"] if comparison is not None else []
        ),
        "usable_layout": usable_layout,
        "failure_location": failure_location,
    }


# Descriptive aliases for callers that prefer task-oriented names.
inspect_partition_tables = inspect_gpt_image
reconcile_gpt_tables = inspect_gpt_image
check_dual_gpt_tables = inspect_gpt_image


def format_text_report(report: dict[str, Any]) -> str:
    lines = [
        "GPT dual-table inspection: {}".format(report["status"]),
        "Image: {}".format(report.get("image") or "<stream>"),
        "Reads: {} bytes (limit {} bytes)".format(
            report["read_accounting"]["bytes_read"],
            report["read_accounting"]["limit_bytes"],
        ),
    ]

    for side in ("primary", "backup"):
        table = report[side]
        lines.append(
            "[{}] status={} offset={} entries={} read={} bytes".format(
                side,
                table["status"],
                table["header_offset"],
                len(table["entries"]),
                table["read_bytes"],
            )
        )
        failure = table.get("failure")
        if failure:
            lines.append(
                "  failure {} at offset {}: {}".format(
                    failure.get("code"),
                    failure.get("offset"),
                    failure.get("message"),
                )
            )
        for entry in table["entries"]:
            lines.append(
                "  #{index} {type_guid} LBA {start}-{end} {name}".format(
                    index=entry["index"],
                    type_guid=entry["partition_type_guid"],
                    start=entry["starting_lba"],
                    end=entry["ending_lba"],
                    name=entry["partition_name"],
                )
            )

    comparison = report.get("comparison")
    if comparison:
        for conflict in comparison["entry_conflicts"]:
            lines.append(
                "CONFLICT entry #{} ({}) at byte range {}-{}".format(
                    conflict["entry_index"],
                    conflict["conflict_type"],
                    conflict["difference_range"]["start_byte"],
                    conflict["difference_range"]["end_byte"],
                )
            )

    if report.get("usable_layout"):
        usable = report["usable_layout"]
        lines.append(
            "Usable layout: {} ({} entries)".format(
                usable["side"], len(usable["entries"])
            )
        )
    if report.get("failure_location") and report["status"] == STATUS_PARTIAL:
        failure = report["failure_location"]
        lines.append(
            "Failed table: {} {} at offset {}".format(
                failure.get("side"),
                failure.get("code"),
                failure.get("offset"),
            )
        )

    return "\n".join(lines)


def build_argument_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Inspect and reconcile primary/backup GPT partition tables"
    )
    parser.add_argument("image", help="raw disk image or seekable binary stream path")
    parser.add_argument(
        "--sector-size",
        type=int,
        default=DEFAULT_SECTOR_SIZE,
        help="logical sector size in bytes (default: %(default)s)",
    )
    parser.add_argument(
        "--read-limit-bytes",
        type=int,
        default=DEFAULT_READ_LIMIT_BYTES,
        help="cumulative read budget (default: %(default)s)",
    )
    parser.add_argument(
        "--format",
        choices=("json", "text"),
        default="json",
        help="output format (default: json)",
    )
    parser.add_argument("--output", help="write the report to this file instead of stdout")
    parser.add_argument(
        "--strict",
        action="store_true",
        help="return 3 for conflict, 4 for partial, and 1 for unavailable",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_argument_parser()
    args = parser.parse_args(argv)

    try:
        report = inspect_gpt_image(
            args.image,
            sector_size=args.sector_size,
            read_limit_bytes=args.read_limit_bytes,
        )
    except (OSError, DualGPTError) as exc:
        error_report = {
            "status": "error",
            "error": str(exc),
            "image": args.image,
        }
        json.dump(error_report, sys.stderr, ensure_ascii=False, indent=2)
        print(file=sys.stderr)
        return 2

    if args.format == "json":
        output = json.dumps(report, ensure_ascii=False, indent=2, sort_keys=False)
    else:
        output = format_text_report(report)

    if args.output:
        with open(args.output, "w", encoding="utf-8") as output_file:
            output_file.write(output + "\n")
    else:
        print(output)

    if args.strict:
        if report["status"] == STATUS_CONFLICT:
            return 3
        if report["status"] == STATUS_PARTIAL:
            return 4
        if report["status"] == STATUS_UNAVAILABLE:
            return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
