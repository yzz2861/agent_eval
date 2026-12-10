import io
import tracemalloc

import numpy as np

from nptdms import TdmsFile
from nptdms.test import scenarios
from nptdms.test.util import (
    GeneratedFile,
    channel_metadata,
    hexlify_value,
    segment_objects_metadata,
    string_hexlify,
)


GROUP_NAME = "QC"
CHANNEL_NAME = "samples"
CHANNEL_PATH = f"/'{GROUP_NAME}'/'{CHANNEL_NAME}'"
SEGMENT_COUNT = 4
SAMPLES_PER_SEGMENT = 18_000
TOTAL_SAMPLES = SEGMENT_COUNT * SAMPLES_PER_SEGMENT
SPARSE_STRIDE = SAMPLES_PER_SEGMENT // 5
SLICE_START = TOTAL_SAMPLES - 10
SLICE_STOP = 100
EXPECTED_INDICES = np.arange(SLICE_START, SLICE_STOP, -SPARSE_STRIDE, dtype=np.int64)
EXPECTED_RAW = EXPECTED_INDICES.astype(np.int32)
HEAP_LIMIT_BYTES = 320 * 1024


class CountingBytesIO(io.BytesIO):
    def __init__(self, content):
        super().__init__(content)
        self.bytes_read = 0
        self.read_calls = 0
        self.requested_sizes = []

    def read(self, size=-1):
        data = super().read(size)
        self.bytes_read += len(data)
        self.read_calls += 1
        self.requested_sizes.append(size)
        return data


def linear_scaling_properties(slope=2.0, intercept=10.0):
    scale_type = hexlify_value("<I", len("Linear")) + string_hexlify("Linear")
    return {
        "NI_Number_Of_Scales": (3, hexlify_value("<I", 1)),
        "NI_Scale[0]_Scale_Type": (0x20, scale_type),
        "NI_Scale[0]_Linear_Slope": (10, hexlify_value("<d", slope)),
        "NI_Scale[0]_Linear_Y_Intercept": (10, hexlify_value("<d", intercept)),
    }


def build_four_segment_file(properties=None):
    test_file = GeneratedFile()
    for segment_index in range(SEGMENT_COUNT):
        values = np.arange(
            segment_index * SAMPLES_PER_SEGMENT,
            (segment_index + 1) * SAMPLES_PER_SEGMENT,
            dtype=np.int32,
        )
        metadata = segment_objects_metadata(
            channel_metadata(CHANNEL_PATH, 3, SAMPLES_PER_SEGMENT, properties)
        )
        test_file.add_segment(
            ("kTocMetaData", "kTocRawData", "kTocNewObjList"),
            metadata,
            values.tobytes(),
            binary_data=True,
        )
    return test_file


def test_reverse_sparse_slice_is_bounded_and_reads_only_requested_samples():
    source = CountingBytesIO(build_four_segment_file()._get_contents())

    with TdmsFile.open(source) as tdms_file:
        channel = tdms_file[GROUP_NAME][CHANNEL_NAME]
        source.bytes_read = 0
        source.read_calls = 0
        source.requested_sizes.clear()

        tracemalloc.start(25)
        tracemalloc.reset_peak()
        try:
            actual = channel[SLICE_START:SLICE_STOP:-SPARSE_STRIDE]
            _, peak_bytes = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()

    np.testing.assert_array_equal(actual, EXPECTED_RAW)
    assert actual.dtype == np.int32
    assert len(actual) == 20
    assert peak_bytes < HEAP_LIMIT_BYTES
    assert source.read_calls == 20 + SEGMENT_COUNT
    assert source.bytes_read == 20 * np.dtype(np.int32).itemsize + SEGMENT_COUNT * 4
    assert all(requested_size == 4 for requested_size in source.requested_sizes)


def test_scaled_sparse_slice_matches_full_logical_slice():
    test_file = build_four_segment_file(linear_scaling_properties())

    with test_file.get_bytes_io_file() as stream, TdmsFile.open(stream) as tdms_file:
        channel = tdms_file[GROUP_NAME][CHANNEL_NAME]
        actual = channel[SLICE_START:SLICE_STOP:-SPARSE_STRIDE]
        full_scaled = channel[:]
        expected_scaled = EXPECTED_RAW.astype(np.float64) * 2.0 + 10.0

        np.testing.assert_allclose(actual, expected_scaled)
        np.testing.assert_array_equal(
            actual, full_scaled[SLICE_START:SLICE_STOP:-SPARSE_STRIDE]
        )

        direct_raw = channel._reader.read_channel_indices(channel.path, EXPECTED_INDICES)
        full_raw = channel.read_data(scaled=False)
        np.testing.assert_array_equal(direct_raw, EXPECTED_RAW)
        np.testing.assert_array_equal(direct_raw, full_raw[EXPECTED_INDICES])


def test_forward_sparse_slice_uses_same_direct_path():
    source = CountingBytesIO(build_four_segment_file()._get_contents())
    expected_indices = np.arange(SLICE_STOP, SLICE_START, SPARSE_STRIDE, dtype=np.int64)

    with TdmsFile.open(source) as tdms_file:
        channel = tdms_file[GROUP_NAME][CHANNEL_NAME]
        actual = channel[SLICE_STOP:SLICE_START:SPARSE_STRIDE]

    np.testing.assert_array_equal(actual, expected_indices.astype(np.int32))
    assert len(actual) == 20


def test_sparse_slice_across_chunked_contiguous_layout():
    test_file, expected_data = scenarios.chunked_segment().values
    expected_channel = expected_data[("group", "channel1")]

    with test_file.get_bytes_io_file() as stream, TdmsFile.open(stream) as tdms_file:
        channel = tdms_file["group"]["channel1"]
        for slice_index in (slice(0, 8, 2), slice(7, None, -2), slice(6, 0, -2)):
            np.testing.assert_array_equal(
                channel[slice_index], expected_channel[slice_index]
            )


def test_sparse_slice_in_interleaved_layout():
    channel_count = 2
    sample_count = 12
    channel_one = np.arange(sample_count, dtype=np.int32)
    channel_two = np.arange(100, 100 + sample_count, dtype=np.int32)
    interleaved = np.empty(sample_count * channel_count, dtype=np.int32)
    interleaved[0::2] = channel_one
    interleaved[1::2] = channel_two

    test_file = GeneratedFile()
    metadata = segment_objects_metadata(
        channel_metadata("/'group'/'channel1'", 3, sample_count),
        channel_metadata("/'group'/'channel2'", 3, sample_count),
    )
    test_file.add_segment(
        ("kTocMetaData", "kTocRawData", "kTocNewObjList", "kTocInterleavedData"),
        metadata,
        interleaved.tobytes(),
        binary_data=True,
    )

    with test_file.get_bytes_io_file() as stream, TdmsFile.open(stream) as tdms_file:
        actual_one = tdms_file["group"]["channel1"][0:sample_count:3]
        actual_two = tdms_file["group"]["channel2"][0:sample_count:3]

    np.testing.assert_array_equal(actual_one, channel_one[0::3])
    np.testing.assert_array_equal(actual_two, channel_two[0::3])


def test_truncated_tail_reports_defect_range_and_keeps_verified_samples(tmp_path):
    source_path = tmp_path / "sparse-four-segments.tdms"
    source_path.write_bytes(build_four_segment_file()._get_contents())

    metadata = TdmsFile.read_metadata(source_path)
    final_segment = metadata._reader._segments[-1]
    retained_samples = 1234
    cut_position = (
        final_segment.data_position
        + retained_samples * np.dtype(np.int32).itemsize
    )
    truncated_path = tmp_path / "sparse-four-segments-truncated.tdms"
    truncated_path.write_bytes(source_path.read_bytes()[:cut_position])

    with TdmsFile.open(truncated_path) as tdms_file:
        channel = tdms_file[GROUP_NAME][CHANNEL_NAME]
        status = tdms_file.file_status.channel_statuses[CHANNEL_PATH]

        assert status.expected_length == SAMPLES_PER_SEGMENT
        assert status.read_length == retained_samples
        assert len(channel) == (SEGMENT_COUNT - 1) * SAMPLES_PER_SEGMENT + retained_samples
        assert (
            (SEGMENT_COUNT - 1) * SAMPLES_PER_SEGMENT + status.read_length,
            SEGMENT_COUNT * SAMPLES_PER_SEGMENT,
        ) == (
            (SEGMENT_COUNT - 1) * SAMPLES_PER_SEGMENT + retained_samples,
            TOTAL_SAMPLES,
        )

        actual = channel[SLICE_START:SLICE_STOP:-SPARSE_STRIDE]
        full_data = channel[:]
        np.testing.assert_array_equal(
            actual, full_data[SLICE_START:SLICE_STOP:-SPARSE_STRIDE]
        )

        available_requested = EXPECTED_INDICES[
            EXPECTED_INDICES < len(channel)
        ]
        direct_raw = channel._reader.read_channel_indices(channel.path, available_requested)
        np.testing.assert_array_equal(
            direct_raw, available_requested.astype(np.int32)
        )
