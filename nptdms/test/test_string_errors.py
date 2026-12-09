"""Diagnostics and recovery for malformed string offsets."""

import struct
import tracemalloc
from io import BytesIO

import pytest

from nptdms import TdmsFile, TdmsReadError
from nptdms import types
from nptdms.errors import ReadErrorCollector, StringReadContext
from nptdms.test.util import GeneratedFile, channel_metadata, segment_objects_metadata


TDS_STRING = 0x20
CHANNEL = "/'group'/'notes'"
OTHER_CHANNEL = "/'group'/'other'"


def test_tolerant_string_read_reports_bad_range_and_continues():
    test_file = GeneratedFile()
    bad_data, expected_good_data = _bad_string_segment()
    good_data, good_values = _good_string_segment(123)

    test_file.add_segment(
        ("kTocMetaData", "kTocRawData", "kTocNewObjList"),
        segment_objects_metadata(channel_metadata(CHANNEL, TDS_STRING, 4, data_size=len(bad_data))),
        bad_data,
        binary_data=True)
    test_file.add_segment(
        ("kTocMetaData", "kTocRawData", "kTocNewObjList"),
        segment_objects_metadata(channel_metadata(CHANNEL, TDS_STRING, 2, data_size=len(good_data))),
        good_data,
        binary_data=True)

    tdms_file = test_file.load()

    assert list(tdms_file["group"]["notes"].data) == expected_good_data + good_values
    read_error = tdms_file.file_status.read_errors[0]
    assert read_error.channel_path == CHANNEL
    assert read_error.segment_index == 0
    assert read_error.chunk_index == 0
    assert read_error.record_range == (1, 2)
    assert read_error.string_byte_range == (4, 3)
    assert read_error.file_byte_range == (
        _string_payload_start() + 4,
        _string_payload_start() + 3)


def test_strict_string_read_raises_diagnostic_error():
    test_file = GeneratedFile()
    bad_data, _expected = _bad_string_segment()
    test_file.add_segment(
        ("kTocMetaData", "kTocRawData", "kTocNewObjList"),
        segment_objects_metadata(channel_metadata(CHANNEL, TDS_STRING, 4, data_size=len(bad_data))),
        bad_data,
        binary_data=True)

    with pytest.raises(TdmsReadError) as exc_info:
        test_file.load(strict=True)

    read_error = exc_info.value.read_error
    assert read_error.channel_path == CHANNEL
    assert read_error.segment_index == 0
    assert read_error.record_range == (1, 2)


def test_bad_string_block_does_not_disrupt_later_channel():
    test_file = GeneratedFile()
    bad_data, expected_good_data = _bad_string_segment()
    integer_data = struct.pack("<ii", 41, 42)
    test_file.add_segment(
        ("kTocMetaData", "kTocRawData", "kTocNewObjList"),
        segment_objects_metadata(
            channel_metadata(CHANNEL, TDS_STRING, 4, data_size=len(bad_data)),
            channel_metadata(OTHER_CHANNEL, 3, 2)),
        bad_data + integer_data,
        binary_data=True)

    tdms_file = test_file.load()

    assert list(tdms_file["group"]["notes"].data) == expected_good_data
    assert list(tdms_file["group"]["other"].data) == [41, 42]
    assert len(tdms_file.file_status.read_errors) == 1

    with test_file.get_tempfile() as temp_file:
        with TdmsFile.open(temp_file.file) as opened_file:
            channel = opened_file["group"]["notes"]
            assert list(channel.read_data()) == expected_good_data
            assert len(channel) == len(expected_good_data)


def test_large_bad_string_block_has_bounded_diagnostic_heap_usage():
    number_values = 2000
    values = [b"x"] * number_values
    offsets = list(range(1, number_values + 1))
    offsets[1000] = offsets[999] - 1
    bad_data = struct.pack("<%dI" % number_values, *offsets) + b"".join(values)
    test_file = GeneratedFile()
    test_file.add_segment(
        ("kTocMetaData", "kTocRawData", "kTocNewObjList"),
        segment_objects_metadata(channel_metadata(CHANNEL, TDS_STRING, number_values, data_size=len(bad_data))),
        bad_data,
        binary_data=True)

    good_offsets = list(range(1, number_values + 1))
    good_data = struct.pack("<%dI" % number_values, *good_offsets) + b"".join(values)
    good_context = StringReadContext(CHANNEL, 0, 0, len(good_data), len(good_data))
    good_peak = _measure_string_read_peak(good_data, number_values, good_context, ReadErrorCollector())

    context = StringReadContext(CHANNEL, 0, 0, len(bad_data), len(bad_data))
    collector = ReadErrorCollector()
    bad_peak = _measure_string_read_peak(bad_data, number_values, context, ReadErrorCollector())
    values = types.String.read_values(BytesIO(bad_data), number_values, context=context, error_collector=collector)
    peak_memory = bad_peak - good_peak

    assert len(values) == 1000
    assert all(len(value) == 1 for value in values)
    assert peak_memory < 16 * 1024
    assert collector.errors[0].record_range == (1000, 1001)

    with test_file.get_tempfile() as temp_file:
        tdms_file = TdmsFile.open(temp_file.file)
        data = tdms_file["group"]["notes"].read_data()
        assert len(data) == 1000
        assert max(map(len, data)) == 1
        assert len(tdms_file["group"]["notes"]) == 1000
        tdms_file.close()


def _bad_string_segment():
    values = [b"good", b"ignored", b"also", b"tail"]
    offsets = [4, 3, 8, 19]
    data = struct.pack("<4I", *offsets) + b"".join(values)
    return data, ["good"]


def _good_string_segment(first_value):
    values = [str(first_value).encode(), "second".encode()]
    offsets = [len(values[0]), len(values[0]) + len(values[1])]
    return struct.pack("<2I", *offsets) + b"".join(values), [v.decode() for v in values]


def _measure_string_read_peak(data, number_values, context, collector):
    tracemalloc.start()
    try:
        baseline = tracemalloc.get_traced_memory()[0]
        types.String.read_values(BytesIO(data), number_values, context=context, error_collector=collector)
        return tracemalloc.get_traced_memory()[1] - baseline
    finally:
        tracemalloc.stop()


def _string_payload_start():
    return 100
