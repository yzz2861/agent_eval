"""Tests for reconciling MetadataIndex records with physical metadata records."""

from __future__ import annotations

import warnings
from io import BytesIO
from typing import List, Optional, Tuple

import pytest
from mcap.data_stream import RecordBuilder
from mcap.metadata_recovery import MetadataIndexWarning
from mcap.reader import SeekingReader, make_reader
from mcap.records import Footer, MetadataIndex
from mcap.stream_reader import _RECORD_PREFIX_SIZE, MAGIC_SIZE, StreamReader
from mcap.writer import MCAP0_MAGIC, CompressionType, IndexType, Writer

FOOTER_RECORD_SIZE = 9 + 8 + 8 + 4


class CountingStream(BytesIO):
    def __init__(self, data: bytes):
        super().__init__(data)
        self.reads: List[Tuple[int, int]] = []

    def read(self, size: Optional[int] = -1) -> bytes:
        start = self.tell()
        result = super().read(size)
        self.reads.append((start, len(result)))
        return result


def bytes_read_between(reads: List[Tuple[int, int]], start: int, end: int) -> int:
    return sum(
        max(0, min(position + length, end) - max(position, start))
        for position, length in reads
    )


def build_rack_file(
    *,
    chunk_count: int = 8,
    same_name: bool = False,
    large_payload: bool = False,
) -> bytes:
    output = BytesIO()
    writer = Writer(
        output,
        compression=CompressionType.NONE,
        index_types=IndexType.ALL,
    )
    writer.start(library="metadata-recovery-test")
    schema_id = writer.register_schema("rack-schema", "jsonschema", b"{}")
    channel_id = writer.register_channel("/racks", "json", schema_id)

    first_name = "rack" if same_name else "rack-A"
    writer.add_metadata(first_name, {"unit": "A", "position": "start"})

    payload = b"x" * 1024 if large_payload else b"rack-message"
    middle = chunk_count // 2
    for index in range(chunk_count):
        writer.add_message(
            channel_id,
            log_time=index,
            data=payload + bytes([index % 256]),
            publish_time=index,
            sequence=index,
        )
        writer.flush()
        if index == middle and chunk_count > 1:
            second_name = "rack" if same_name else "rack-B"
            writer.add_metadata(second_name, {"unit": "B", "position": "middle"})

    writer.finish()
    return output.getvalue()


def read_summary(data: bytes):
    reader = SeekingReader(BytesIO(data))
    summary = reader.get_summary()
    assert summary is not None
    return summary


def replace_metadata_indexes(
    data: bytes, replacement_indexes: List[MetadataIndex]
) -> bytes:
    footer_start = len(data) - MAGIC_SIZE - FOOTER_RECORD_SIZE
    footer = next(StreamReader(BytesIO(data[footer_start:]), skip_magic=True).records)
    assert isinstance(footer, Footer)

    summary_end = footer_start + FOOTER_RECORD_SIZE
    records = []
    for record in StreamReader(
        BytesIO(data[footer.summary_start : summary_end]), skip_magic=True
    ).records:
        records.append(record)
        if isinstance(record, Footer):
            break

    builder = RecordBuilder()
    replaced = False
    for record in records:
        if isinstance(record, Footer):
            continue
        if isinstance(record, MetadataIndex):
            if not replaced:
                for index in replacement_indexes:
                    index.write(builder)
                replaced = True
            continue
        record.write(builder)

    footer_builder = RecordBuilder()
    Footer(footer.summary_start, 0, 0).write(footer_builder)
    return (
        data[: footer.summary_start]
        + bytes(builder.end())
        + bytes(footer_builder.end())
        + MCAP0_MAGIC
    )


def test_all_correct_indexes_verify_and_keep_data_order() -> None:
    data = build_rack_file(chunk_count=4)
    summary = read_summary(data)
    assert len(summary.metadata_indexes) == 2

    reader = SeekingReader(BytesIO(data))
    report = reader.recover_metadata()

    assert report.is_valid
    assert report.issues == []
    assert report.names() == ["rack-A", "rack-B"]
    assert [located.offset for located in report.located_records] == [
        index.offset for index in summary.metadata_indexes
    ]
    assert [located.length for located in report.located_records] == [
        index.length for index in summary.metadata_indexes
    ]

    fresh_reader = SeekingReader(BytesIO(data))
    with warnings.catch_warnings():
        warnings.simplefilter("error", MetadataIndexWarning)
        assert [record.name for record in fresh_reader.iter_metadata()] == [
            "rack-A",
            "rack-B",
        ]
    assert fresh_reader.metadata_recovery_report is not None
    assert fresh_reader.metadata_recovery_report.is_valid


def test_two_pointers_to_one_record_recover_both_physical_records() -> None:
    data = build_rack_file(chunk_count=8)
    indexes = read_summary(data).metadata_indexes
    first = indexes[0]
    duplicated = [
        first,
        MetadataIndex(
            offset=first.offset,
            length=first.length,
            name=first.name,
        ),
    ]
    corrupted = replace_metadata_indexes(data, duplicated)

    reader = SeekingReader(BytesIO(corrupted))
    report = reader.recover_metadata()

    assert report.names() == ["rack-A", "rack-B"]
    assert [
        located.metadata.metadata["unit"] for located in report.located_records
    ] == [
        "A",
        "B",
    ]
    codes = [issue.code for issue in report.issues]
    assert "duplicate_pointer" in codes
    assert "metadata_index_missing" in codes

    duplicate_issue = next(
        issue for issue in report.issues if issue.code == "duplicate_pointer"
    )
    assert duplicate_issue.index_position == 1
    assert duplicate_issue.duplicate_index_position == 0
    assert duplicate_issue.actual_name == "rack-A"
    assert len(report.bad_indexes) == 1

    with pytest.warns(MetadataIndexWarning, match="repeats the pointer"):
        names = [
            record.name for record in SeekingReader(BytesIO(corrupted)).iter_metadata()
        ]
    assert names == ["rack-A", "rack-B"]


def test_two_genuine_same_name_records_are_both_retained() -> None:
    data = build_rack_file(chunk_count=8, same_name=True)
    summary = read_summary(data)
    assert [index.name for index in summary.metadata_indexes] == ["rack", "rack"]

    report = SeekingReader(BytesIO(data)).recover_metadata()

    assert report.is_valid
    assert report.names() == ["rack", "rack"]
    offsets = [located.offset for located in report.located_records]
    assert len(set(offsets)) == 2
    assert offsets[0] < offsets[1]
    assert [
        located.metadata.metadata["unit"] for located in report.located_records
    ] == ["A", "B"]

    assert [
        record.metadata["unit"]
        for record in SeekingReader(BytesIO(data)).iter_metadata()
    ] == ["A", "B"]


def test_index_name_and_location_mismatch_is_reported_separately() -> None:
    data = build_rack_file(chunk_count=8)
    indexes = read_summary(data).metadata_indexes
    first, second = indexes
    swapped = [
        MetadataIndex(
            offset=second.offset,
            length=second.length,
            name=first.name,
        ),
        MetadataIndex(
            offset=first.offset,
            length=first.length,
            name=second.name,
        ),
    ]
    corrupted = replace_metadata_indexes(data, swapped)

    report = SeekingReader(BytesIO(corrupted)).recover_metadata()

    assert report.names() == ["rack-A", "rack-B"]
    name_issues = [
        issue for issue in report.issues if issue.code == "index_name_mismatch"
    ]
    assert len(name_issues) == 2
    assert {issue.index_position for issue in name_issues} == {0, 1}
    assert {issue.actual_name for issue in name_issues} == {
        "rack-A",
        "rack-B",
    }
    assert all(issue.index is not None for issue in report.bad_indexes)


def test_duplicate_pointer_with_4096_chunks_has_bounded_reads() -> None:
    data = build_rack_file(chunk_count=4096, large_payload=True)
    summary = read_summary(data)
    assert len(summary.chunk_indexes) == 4096
    assert len(summary.metadata_indexes) == 2

    first = summary.metadata_indexes[0]
    corrupted = replace_metadata_indexes(
        data,
        [
            first,
            MetadataIndex(
                offset=first.offset,
                length=first.length,
                name=first.name,
            ),
        ],
    )

    stream = CountingStream(corrupted)
    reader = SeekingReader(stream)
    reader.get_summary()
    stream.reads.clear()

    report = reader.recover_metadata()

    assert report.names() == ["rack-A", "rack-B"]
    assert any(issue.code == "duplicate_pointer" for issue in report.issues)

    # Every physical metadata record's complete byte range is read exactly once overall.
    for located in report.located_records:
        read_bytes = bytes_read_between(
            stream.reads, located.offset, located.offset + located.length
        )
        assert read_bytes == located.length

    # Chunk header prefixes may be inspected, but bytes after the 9-byte prefix (chunk
    # headers, compressed payloads, and message bodies) are never read.
    for chunk_index in summary.chunk_indexes:
        chunk_body_start = chunk_index.chunk_start_offset + _RECORD_PREFIX_SIZE
        chunk_body_end = chunk_index.chunk_start_offset + chunk_index.chunk_length
        assert bytes_read_between(stream.reads, chunk_body_start, chunk_body_end) == 0

    assert sum(length for _, length in stream.reads) < len(corrupted) // 20


def test_make_reader_on_file_path_recovers_data_order(tmp_path) -> None:
    data = build_rack_file(chunk_count=4)
    indexes = read_summary(data).metadata_indexes
    first = indexes[0]
    corrupted = replace_metadata_indexes(
        data,
        [
            first,
            MetadataIndex(offset=first.offset, length=first.length, name=first.name),
        ],
    )
    path = tmp_path / "racks.mcap"
    path.write_bytes(corrupted)

    with path.open("rb") as stream:
        reader = make_reader(stream)
        assert isinstance(reader, SeekingReader)
        report = reader.recover_metadata()

    assert report.names() == ["rack-A", "rack-B"]
    assert any(issue.code == "duplicate_pointer" for issue in report.issues)
