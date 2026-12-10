import tracemalloc
from pathlib import Path

import numpy as np
import pytest

from nptdms import ChannelObject, TdmsFile, TdmsWriter


SEGMENT_COUNT = 170
SAMPLES_PER_SEGMENT = 2000
TOTAL_SAMPLES = SEGMENT_COUNT * SAMPLES_PER_SEGMENT
TRUNCATED_TAIL_SAMPLES = 1234
HEAP_LIMIT_BYTES = 640 * 1024

GROUP_NAME = "Instrument"
CHANNEL_NAME = "Channel"
CHANNEL_PATH = f"/'{GROUP_NAME}'/'{CHANNEL_NAME}'"


class SourceBodyCounter:
    def __init__(self, path, data_ranges):
        self._file = open(path, "rb")
        self._data_ranges = data_ranges
        self.body_bytes_read = 0
        self.body_intervals = []

    def _count_body_read(self, start, size):
        end = start + size
        for range_start, range_end in self._data_ranges:
            if range_start <= start and end <= range_end:
                self.body_bytes_read += size
                self.body_intervals.append((start, end))
                return

    def seek(self, offset, whence=0):
        return self._file.seek(offset, whence)

    def tell(self):
        return self._file.tell()

    def read(self, size=-1):
        start = self._file.tell()
        data = self._file.read(size)
        if data:
            self._count_body_read(start, len(data))
        return data

    def readinto(self, buffer):
        start = self._file.tell()
        size = self._file.readinto(buffer)
        if size:
            self._count_body_read(start, size)
        return size

    def close(self):
        self._file.close()

    def has_overlapping_body_reads(self):
        intervals = sorted(self.body_intervals)
        return any(
            next_start < previous_end
            for (_, previous_end), (next_start, _) in zip(intervals, intervals[1:])
        )

    def __getattr__(self, name):
        return getattr(self._file, name)


def _write_segmented_source(path, values):
    properties = {
        "wf_increment": 0.001,
        "wf_start_offset": 0.0,
    }
    with TdmsWriter(path) as writer:
        for segment_index in range(SEGMENT_COUNT):
            start = segment_index * SAMPLES_PER_SEGMENT
            stop = start + SAMPLES_PER_SEGMENT
            writer.write_segment([
                ChannelObject(
                    GROUP_NAME,
                    CHANNEL_NAME,
                    values[start:stop],
                    properties,
                )
            ])


def _truncate_final_segment(source_path):
    metadata = TdmsFile.read_metadata(source_path, raw_timestamps=True)
    final_segment = metadata._reader._segments[-1]
    cut_position = (
        final_segment.data_position
        + TRUNCATED_TAIL_SAMPLES * np.dtype(np.int64).itemsize
    )
    truncated_path = source_path.with_name(source_path.stem + "-truncated.tdms")
    with open(source_path, "rb") as source, open(truncated_path, "wb") as destination:
        remaining = cut_position
        while remaining > 0:
            chunk = source.read(min(1 << 20, remaining))
            if not chunk:
                break
            destination.write(chunk)
            remaining -= len(chunk)
    return truncated_path


@pytest.mark.parametrize("truncated_tail", [False, True], ids=["complete", "truncated"])
def test_defragment_streams_many_segments_with_bounded_heap_and_one_body_pass(
        tmp_path, truncated_tail):
    values = np.arange(TOTAL_SAMPLES, dtype=np.int64)
    source_path = tmp_path / "segmented-archive.tdms"
    _write_segmented_source(source_path, values)

    expected_length = TOTAL_SAMPLES
    if truncated_tail:
        source_path = _truncate_final_segment(source_path)
        expected_length = (
            (SEGMENT_COUNT - 1) * SAMPLES_PER_SEGMENT
            + TRUNCATED_TAIL_SAMPLES
        )

    source_metadata = TdmsFile.read_metadata(source_path, raw_timestamps=True)
    data_ranges = [
        (segment.data_position, segment.next_segment_pos)
        for segment in source_metadata._reader._segments
    ]
    expected_body_bytes = sum(end - start for start, end in data_ranges)

    if truncated_tail:
        status = source_metadata.file_status
        assert status.incomplete_final_segment
        channel_status = status.channel_statuses[CHANNEL_PATH]
        assert channel_status.expected_length == SAMPLES_PER_SEGMENT
        assert channel_status.read_length == TRUNCATED_TAIL_SAMPLES

    counter = SourceBodyCounter(source_path, data_ranges)
    output_path = tmp_path / "reorganized-archive.tdms"
    index_path = Path(str(output_path) + "_index")

    tracemalloc.start(25)
    try:
        TdmsWriter.defragment(counter, output_path, index_file=True)
        _, peak_heap = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    counter.close()

    assert peak_heap < HEAP_LIMIT_BYTES
    assert counter.body_bytes_read == expected_body_bytes
    assert not counter.has_overlapping_body_reads()

    reorganized = TdmsFile.read(output_path, raw_timestamps=True)
    channel = reorganized[GROUP_NAME][CHANNEL_NAME]
    assert len(channel) == expected_length
    np.testing.assert_array_equal(
        channel.read_data(scaled=False),
        values[:expected_length],
    )
    assert channel.properties["wf_increment"] == 0.001
    assert channel.properties["wf_start_offset"] == 0.0

    indexed_metadata = TdmsFile.read_metadata(index_path, raw_timestamps=True)
    indexed_channel = indexed_metadata[GROUP_NAME][CHANNEL_NAME]
    assert len(indexed_channel) == expected_length
    assert indexed_channel.properties["wf_increment"] == 0.001

    reorganized.close()
    indexed_metadata.close()
    source_metadata.close()
