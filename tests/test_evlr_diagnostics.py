import io
from pathlib import Path

import numpy as np

import laspy
from laspy.vlrs.diagnostics import (
    ByteRange,
    EntryStatus,
    MetadataStatus,
    scan_evlr_frames,
)
from laspy.vlrs.vlrlist import VLRList

LONG_PAYLOAD_SIZE = 192 * 1024
SECOND_DECLARED_PAYLOAD_SIZE = 8
SECOND_AVAILABLE_PAYLOAD = b"CALIB"
LONG_RECORD_MAGIC = b"CALIB-LONG-OK:"
LAS_1_4_HEADER_SIZE = 375
EVLR_START_OFFSET_FIELD = 235
EVLR_COUNT_OFFSET_FIELD = 243


def extended_header(
    user_id: str, record_id: int, description: str, length: int
) -> bytes:
    user_bytes = user_id.encode("ascii")[:16].ljust(16, bytes(1))
    description_bytes = description.encode("ascii")[:32].ljust(32, bytes(1))
    return (
        b"\x00\x00"
        + user_bytes
        + record_id.to_bytes(2, byteorder="little", signed=False)
        + length.to_bytes(8, byteorder="little", signed=False)
        + description_bytes
    )


def build_long_then_short_evlr_file(path: Path) -> Path:
    las = laspy.create(point_format=6, file_version="1.4")
    las.X = np.array([0, 1, 2], dtype=np.int32)
    las.Y = np.array([10, 11, 12], dtype=np.int32)
    las.Z = np.array([20, 21, 22], dtype=np.int32)

    long_payload = LONG_RECORD_MAGIC + b"0" * (
        LONG_PAYLOAD_SIZE - len(LONG_RECORD_MAGIC)
    )
    las.evlrs = VLRList(
        [
            laspy.VLR(
                user_id="CALIB",
                record_id=1,
                description="long calibration record",
                record_data=long_payload,
            )
        ]
    )
    las.write(path)

    raw = bytearray(path.read_bytes())
    evlr_start = int.from_bytes(
        raw[EVLR_START_OFFSET_FIELD : EVLR_START_OFFSET_FIELD + 8],
        byteorder="little",
        signed=False,
    )
    assert evlr_start == LAS_1_4_HEADER_SIZE + 3 * las.header.point_format.size

    second_header = extended_header(
        user_id="CALIB",
        record_id=2,
        description="last calibration",
        length=SECOND_DECLARED_PAYLOAD_SIZE,
    )
    assert len(second_header) == 60

    raw[EVLR_COUNT_OFFSET_FIELD : EVLR_COUNT_OFFSET_FIELD + 4] = (2).to_bytes(
        4, byteorder="little", signed=False
    )
    raw.extend(second_header + SECOND_AVAILABLE_PAYLOAD)
    path.write_bytes(raw)
    return path


class CountingStream:
    def __init__(self, path: Path) -> None:
        self._file = path.open("rb")
        self.bytes_read = 0
        self.read_calls = 0

    def read(self, size: int = -1) -> bytes:
        data = self._file.read() if size is None or size < 0 else self._file.read(size)
        self.bytes_read += len(data)
        self.read_calls += 1
        return data

    def seek(self, offset: int, whence: int = io.SEEK_SET) -> int:
        return self._file.seek(offset, whence)

    def tell(self) -> int:
        return self._file.tell()

    def seekable(self) -> bool:
        return True

    def fileno(self) -> int:
        return self._file.fileno()

    def close(self) -> None:
        self._file.close()


def test_header_only_scan_reports_ranges_and_skips_long_payload(tmp_path: Path):
    sample = build_long_then_short_evlr_file(tmp_path / "truncated_evlr.las")
    file_size = sample.stat().st_size
    evlr_start = LAS_1_4_HEADER_SIZE + 3 * laspy.PointFormat(6).size
    first_frame_end = evlr_start + 60 + LONG_PAYLOAD_SIZE
    declared_end = first_frame_end + 60 + SECOND_DECLARED_PAYLOAD_SIZE
    actual_end = file_size

    counting = CountingStream(sample)
    header = laspy.LasHeader.read_from(counting, read_evlrs=False)
    counting.bytes_read = 0
    counting.read_calls = 0

    report = scan_evlr_frames(
        counting,
        start_offset=header.start_of_first_evlr,
        count=header.number_of_evlrs,
        point_range=ByteRange(
            header.offset_to_point_data,
            header.offset_to_point_data + header.point_count * header.point_format.size,
        ),
    )
    counting.close()

    assert report.status is MetadataStatus.TRUNCATED
    assert report.declared_range == ByteRange(evlr_start, declared_end)
    assert report.actual_range == ByteRange(evlr_start, actual_end)
    assert report.point_range == ByteRange(LAS_1_4_HEADER_SIZE, evlr_start)
    assert report.file_size == file_size

    assert [entry.status for entry in report.entries] == [
        EntryStatus.COMPLETE,
        EntryStatus.PAYLOAD_TRUNCATED,
    ]
    first_entry, second_entry = report.entries
    assert first_entry.declared_length == LONG_PAYLOAD_SIZE
    assert first_entry.available_length == LONG_PAYLOAD_SIZE
    assert first_entry.declared_range == ByteRange(evlr_start, first_frame_end)

    assert second_entry.declared_length == SECOND_DECLARED_PAYLOAD_SIZE
    assert second_entry.available_length == len(SECOND_AVAILABLE_PAYLOAD)
    assert second_entry.declared_range.end == declared_end
    assert second_entry.actual_range == ByteRange(first_frame_end, actual_end)

    assert report.header_bytes_read == 120
    assert report.payload_bytes_read == 0
    assert report.bytes_read < 128 * 1024
    assert counting.bytes_read < 128 * 1024
    assert counting.read_calls == 2

    path_report = laspy.inspect_evlrs(sample)
    assert path_report.status is MetadataStatus.TRUNCATED
    assert path_report.declared_range == report.declared_range
    assert path_report.actual_range == report.actual_range


def test_full_decode_keeps_first_valid_calibration_record(tmp_path: Path):
    sample = build_long_then_short_evlr_file(tmp_path / "truncated_evlr.las")

    with laspy.open(sample) as reader:
        report = reader.evlr_report
        assert report is not None
        assert report.status is MetadataStatus.TRUNCATED
        assert reader.evlrs is not None
        assert len(reader.evlrs) == 2

        long_record, short_record = reader.evlrs
        assert long_record.user_id == "CALIB"
        assert long_record.record_id == 1
        assert len(long_record.record_data) == LONG_PAYLOAD_SIZE
        assert long_record.record_data.startswith(LONG_RECORD_MAGIC)
        assert long_record.record_data[len(LONG_RECORD_MAGIC) :] == b"0" * (
            LONG_PAYLOAD_SIZE - len(LONG_RECORD_MAGIC)
        )

        assert short_record.user_id == "CALIB"
        assert short_record.record_id == 2
        assert short_record.record_data == SECOND_AVAILABLE_PAYLOAD
        assert report.truncated_entry is not None
        assert report.truncated_entry.status is EntryStatus.PAYLOAD_TRUNCATED

        points = reader.read_points(-1)
        np.testing.assert_array_equal(points.X, [0, 1, 2])


def test_diagnostic_preserves_point_position_and_reopen_range(tmp_path: Path):
    sample = build_long_then_short_evlr_file(tmp_path / "truncated_evlr.las")

    with laspy.open(sample, read_evlrs=False) as reader:
        assert reader.evlrs is None
        chunk_iterator = reader.chunk_iterator(1)
        first_chunk = next(chunk_iterator)
        np.testing.assert_array_equal(first_chunk.X, [0])
        assert reader.points_read == 1
        assert reader._source.tell() == LAS_1_4_HEADER_SIZE + 30

        report = reader.evlr_diagnostics()
        assert report.status is MetadataStatus.TRUNCATED
        assert reader._source.tell() == LAS_1_4_HEADER_SIZE + 30

        reader.read_evlrs()
        assert reader.evlrs is not None
        assert len(reader.evlrs) == 2
        assert reader.evlr_report is not None
        assert reader.evlr_report.status is MetadataStatus.TRUNCATED
        assert reader._source.tell() == LAS_1_4_HEADER_SIZE + 30

        remaining_chunks = list(chunk_iterator)
        assert [int(chunk.X[0]) for chunk in remaining_chunks] == [1, 2]
        assert reader.points_read == 3

        fresh_report = reader.diagnose_evlrs()
        assert fresh_report.point_range == report.point_range

    with laspy.open(sample, read_evlrs=False) as reader:
        diagnostic = reader.diagnose_evlrs()
        point_count = reader.header.point_count
        point_size = reader.header.point_format.size
        assert diagnostic.point_range is not None
        assert diagnostic.point_range.length == point_count * point_size
        assert reader.point_range == diagnostic.point_range
        assert reader.valid_point_range == diagnostic.point_range

        chunks = list(reader.chunk_iterator(2))
        assert sum(len(chunk) for chunk in chunks) == point_count
        np.testing.assert_array_equal(
            np.concatenate([chunk.X for chunk in chunks]), [0, 1, 2]
        )

    with laspy.open(sample) as reopened:
        reopened_report = reopened.evlr_report
        assert reopened_report is not None
        assert reopened_report.point_range == diagnostic.point_range
        assert reopened.point_range == diagnostic.point_range
        points = reopened.read_points(-1)
        assert len(points) == reader.header.point_count
        np.testing.assert_array_equal(points.X, [0, 1, 2])


def test_absent_evlr_section_is_distinct_from_truncated_tail(tmp_path: Path):
    plain_path = tmp_path / "plain_1_4.las"
    las = laspy.create(point_format=6, file_version="1.4")
    las.X = np.array([42], dtype=np.int32)
    las.Y = np.array([43], dtype=np.int32)
    las.Z = np.array([44], dtype=np.int32)
    las.write(plain_path)

    report = laspy.inspect_evlrs(plain_path)
    assert report.status is MetadataStatus.ABSENT
    assert report.declared_range == ByteRange(0, 0)
    assert report.actual_range == ByteRange(0, 0)
    assert report.entries == []

    with laspy.open(plain_path) as reader:
        assert reader.evlrs == []
        assert reader.evlr_report is not None
        assert reader.evlr_report.status is MetadataStatus.ABSENT
        points = reader.read_points(-1)
        np.testing.assert_array_equal(points.X, [42])
