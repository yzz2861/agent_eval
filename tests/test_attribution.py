from __future__ import annotations

import csv
import struct
from datetime import datetime, timedelta, timezone
from io import BytesIO, StringIO

import pytest

from dissect.ntfs.attribution import ATTRIBUTION_FIELDS, UNATTRIBUTED_FIELDS, MftAttribution
from dissect.ntfs.c_ntfs import c_ntfs
from dissect.ntfs.ntfs import NTFS

RECORD_SIZE = 1024
NUM_SEGMENTS = 12

USN_REASON = c_ntfs.USN_REASON

T0 = datetime(2021, 9, 8, 10, 0, 0, tzinfo=timezone.utc)


def filetime(dt: datetime) -> int:
    return int((dt - datetime(1970, 1, 1, tzinfo=timezone.utc)).total_seconds() * 10_000_000) + 116444736000000000


def resident_attribute(type_code: int, value: bytes) -> bytes:
    record_length = (24 + len(value) + 7) & ~7
    header = struct.pack(
        "<IIBBHHH",
        type_code,  # TypeCode
        record_length,  # RecordLength
        0,  # FormCode (resident)
        0,  # NameLength
        0,  # NameOffset
        0,  # Flags
        0,  # Instance
    )
    header += struct.pack("<IHBb", len(value), 24, 0, 0)
    return header + value + bytes(record_length - 24 - len(value))


def nonresident_data_attribute(runs: list[tuple[int, int]], file_size: int = 0) -> bytes:
    mapping_pairs = bytearray()
    offset = 0
    for run_offset, run_length in runs:
        delta = run_offset - offset
        offset = run_offset
        size_bytes = run_length.to_bytes(max(1, (run_length.bit_length() + 7) // 8), "little")
        offset_bytes = delta.to_bytes(max(1, (delta.bit_length() + 7) // 8), "little")
        mapping_pairs += bytes([(len(offset_bytes) << 4) | len(size_bytes)]) + size_bytes + offset_bytes
    mapping_pairs += bytes([0x00])

    record_length = (72 + len(mapping_pairs) + 7) & ~7
    header = struct.pack(
        "<IIBBHHH",
        0x80,  # TypeCode ($DATA)
        record_length,
        1,  # FormCode (non-resident)
        0,  # NameLength
        0,  # NameOffset
        0,  # Flags
        0,  # Instance
    )
    header += struct.pack(
        "<QQHB5sqqqq",
        0,  # LowestVcn
        sum(length for _, length in runs) - 1,  # HighestVcn
        72,  # MappingPairsOffset
        0,  # CompressionUnit
        bytes(5),  # Reserved
        sum(length for _, length in runs) * 4096,  # AllocatedLength
        file_size,  # FileSize
        0,  # ValidDataLength
        0,  # TotalAllocated
    )
    return header + bytes(mapping_pairs) + bytes(record_length - 72 - len(mapping_pairs))


def file_name_attribute(name: str, parent_segment: int = 5, parent_sequence: int = 1) -> bytes:
    encoded = name.encode("utf-16-le")
    value = struct.pack(
        "<IHHQQQQQQIIbb",
        parent_segment,  # SegmentNumberLowPart
        0,  # SegmentNumberHighPart
        parent_sequence,  # SequenceNumber
        0,  # CreationTime
        0,  # LastModificationTime
        0,  # LastChangeTime
        0,  # LastAccessTime
        0,  # AllocatedLength
        0,  # FileSize
        0x20,  # FileAttributes
        0,  # EaSize/ReparsePointTag
        len(name),  # FileNameLength
        1,  # Flags (FILE_NAME_NTFS)
    )
    return resident_attribute(0x30, value + encoded)


def mft_record(
    sequence: int,
    in_use: bool,
    attributes: bytes = b"",
    directory: bool = False,
) -> bytes:
    data = bytearray(RECORD_SIZE)
    data[0:4] = b"FILE"
    struct.pack_into("<H", data, 4, 0x30)  # UpdateSequenceArrayOffset
    struct.pack_into("<H", data, 6, 3)  # UpdateSequenceArraySize
    struct.pack_into("<H", data, 16, sequence)
    struct.pack_into("<H", data, 18, 1)  # ReferenceCount
    struct.pack_into("<H", data, 20, 0x38)  # FirstAttributeOffset
    flags = (0x0001 if in_use else 0x0000) | (0x0002 if directory else 0x0000)
    struct.pack_into("<H", data, 22, flags)
    struct.pack_into("<H", data, 0x30, 0xAAAA)  # fixup sample
    struct.pack_into("<H", data, 0x32, 0xBBBB)
    struct.pack_into("<H", data, 0x34, 0xCCCC)
    struct.pack_into("<H", data, 510, 0xAAAA)
    struct.pack_into("<H", data, 1022, 0xAAAA)
    data[0x38 : 0x38 + len(attributes)] = attributes
    struct.pack_into("<I", data, 0x38 + len(attributes), 0xFFFFFFFF)  # END attribute
    return bytes(data)


def usn_record(
    segment: int,
    sequence: int,
    usn: int,
    timestamp: datetime,
    reason: int,
    filename: str,
) -> bytes:
    encoded = filename.encode("utf-16-le")
    record_length = (60 + len(encoded) + 7) & ~7
    data = bytearray(record_length)
    struct.pack_into("<IHH", data, 0, record_length, 2, 0)
    struct.pack_into("<IHH", data, 8, segment, 0, sequence)  # FileReferenceNumber
    struct.pack_into("<IHH", data, 16, 5, 0, 1)  # ParentFileReferenceNumber
    struct.pack_into("<Q", data, 24, usn)
    struct.pack_into("<Q", data, 32, filetime(timestamp))
    struct.pack_into("<I", data, 40, reason)
    struct.pack_into("<I", data, 44, 0)  # SourceInfo
    struct.pack_into("<I", data, 48, 0)  # SecurityId
    struct.pack_into("<I", data, 52, 0x20)  # FileAttributes
    struct.pack_into("<H", data, 56, len(encoded))
    struct.pack_into("<H", data, 58, 60)  # FileNameOffset
    data[60 : 60 + len(encoded)] = encoded
    return bytes(data)


@pytest.fixture
def ntfs() -> NTFS:
    segments = [bytes(RECORD_SIZE)] * NUM_SEGMENTS
    segments[5] = mft_record(1, True, directory=True)  # root directory
    segments[8] = mft_record(
        2,
        False,
        file_name_attribute("deleted.txt") + nonresident_data_attribute([(100, 4), (200, 2)]),
    )
    segments[9] = mft_record(1, False, file_name_attribute("old.txt"))
    segments[10] = mft_record(4, True, file_name_attribute("reused.txt"))
    segments[11] = mft_record(1, True, file_name_attribute("live.txt"))

    # The $MFT record itself reports the total size of the MFT through its $DATA
    segments[0] = mft_record(1, True, nonresident_data_attribute([(1000, NUM_SEGMENTS)], NUM_SEGMENTS * RECORD_SIZE))

    journal = b"".join(
        [
            usn_record(8, 2, 100, T0, USN_REASON.FILE_CREATE.value, "deleted.txt"),
            usn_record(8, 2, 110, T0 + timedelta(hours=1), USN_REASON.DATA_OVERWRITE.value, "deleted.txt"),
            usn_record(
                8,
                2,
                120,
                T0 + timedelta(hours=2),
                (USN_REASON.FILE_DELETE | USN_REASON.CLOSE).value,
                "deleted.txt",
            ),
            usn_record(10, 2, 130, T0 + timedelta(hours=3), USN_REASON.FILE_DELETE.value, "previous.txt"),
            usn_record(11, 1, 140, T0 + timedelta(hours=4), USN_REASON.FILE_CREATE.value, "live.txt"),
        ]
    )

    return NTFS(mft=BytesIO(b"".join(segments)), usnjrnl=BytesIO(journal))


def test_attributions(ntfs: NTFS) -> None:
    rows = list(MftAttribution(ntfs).attributions())

    assert len(rows) == 1
    row = rows[0]
    assert (row.segment, row.sequence) == (8, 2)
    assert row.filename == "deleted.txt"
    assert row.full_path == "deleted.txt"
    assert row.extents == ((100, 4), (200, 2))
    assert row.event_count == 3
    assert row.first_timestamp == T0
    assert row.last_timestamp == T0 + timedelta(hours=2)
    assert row.last_usn == 120
    assert row.last_reason & USN_REASON.FILE_DELETE
    assert row.deleted
    assert row.deallocated_at == T0 + timedelta(hours=2)


def test_unattributed(ntfs: NTFS) -> None:
    rows = list(MftAttribution(ntfs).unattributed())

    assert [(row.segment, row.sequence, row.kind) for row in rows] == [
        (9, 1, "unallocated_record"),
        (10, 2, "orphaned_event"),
    ]

    record_row, event_row = rows
    assert record_row.filename == "old.txt"
    assert record_row.event_count == 0
    assert record_row.first_timestamp is None

    assert event_row.filename == "previous.txt"
    assert event_row.event_count == 1
    assert event_row.first_timestamp == T0 + timedelta(hours=3)
    assert event_row.last_timestamp == T0 + timedelta(hours=3)


def test_event_window_narrower_than_records(ntfs: NTFS) -> None:
    # A window that cuts into the event history of segment 8 still attributes it,
    # but only with the events inside the window
    rows = list(MftAttribution(ntfs, start=T0 + timedelta(hours=2)).attributions())
    assert len(rows) == 1
    assert rows[0].event_count == 1
    assert rows[0].first_timestamp == T0 + timedelta(hours=2)

    # A window that excludes all events of segment 8 moves it to the unattributed table
    attribution = MftAttribution(ntfs, start=T0 + timedelta(hours=3))
    assert list(attribution.attributions()) == []
    assert [(row.segment, row.sequence, row.kind) for row in attribution.unattributed()] == [
        (8, 2, "unallocated_record"),
        (9, 1, "unallocated_record"),
        (10, 2, "orphaned_event"),
    ]

    # A window ending before the delete event cannot prove deallocation anymore
    rows = list(MftAttribution(ntfs, end=T0 + timedelta(hours=1)).attributions())
    assert len(rows) == 1
    assert rows[0].event_count == 2
    assert not rows[0].deleted
    assert rows[0].deallocated_at is None


def test_no_usnjrnl() -> None:
    segments = [bytes(RECORD_SIZE)] * NUM_SEGMENTS
    segments[0] = mft_record(1, True, nonresident_data_attribute([(1000, NUM_SEGMENTS)], NUM_SEGMENTS * RECORD_SIZE))
    segments[5] = mft_record(1, True, directory=True)
    segments[8] = mft_record(2, False, file_name_attribute("deleted.txt"))
    ntfs = NTFS(mft=BytesIO(b"".join(segments)))

    attribution = MftAttribution(ntfs)
    assert list(attribution.attributions()) == []
    rows = list(attribution.unattributed())
    assert [(row.segment, row.sequence, row.kind) for row in rows] == [(8, 2, "unallocated_record")]


def test_export(ntfs: NTFS) -> None:
    attributions_fh = StringIO()
    unattributed_fh = StringIO()
    MftAttribution(ntfs).export(attributions_fh, unattributed_fh)

    attributions_fh.seek(0)
    rows = list(csv.reader(attributions_fh))
    assert rows[0] == ATTRIBUTION_FIELDS
    assert len(rows) == 2
    row = dict(zip(ATTRIBUTION_FIELDS, rows[1], strict=True))
    assert row["segment"] == "8"
    assert row["sequence"] == "2"
    assert row["filename"] == "deleted.txt"
    assert row["extents"] == "100+4;200+2"
    assert row["event_count"] == "3"
    assert row["last_usn"] == "120"
    assert "FILE_DELETE" in row["last_reason"]
    assert row["deleted"] == "True"
    assert row["deallocated_at"] == (T0 + timedelta(hours=2)).isoformat()

    unattributed_fh.seek(0)
    rows = list(csv.reader(unattributed_fh))
    assert rows[0] == UNATTRIBUTED_FIELDS
    assert len(rows) == 3
    assert [dict(zip(UNATTRIBUTED_FIELDS, row, strict=True))["kind"] for row in rows[1:]] == [
        "unallocated_record",
        "orphaned_event",
    ]
