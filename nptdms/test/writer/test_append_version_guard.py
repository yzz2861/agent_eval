import builtins
import os
from pathlib import Path

import numpy as np
import pytest

from nptdms import ChannelObject, TdmsFile, TdmsWriter
from nptdms.test.util import (
    GeneratedFile,
    basic_segment,
    channel_metadata,
    segment_objects_metadata,
)
from nptdms.writer import TdmsSegment, _read_segment_headers


SEGMENT_COUNT = 90
OLD_VERSION = 4712
UPGRADED_VERSION = 4713


def write_old_archive(path, segment_count=SEGMENT_COUNT, version=OLD_VERSION):
    index_path = Path(str(path) + "_index")
    with TdmsWriter(path, version=version, index_file=True) as writer:
        for segment_index in range(segment_count):
            writer.write_segment([
                ChannelObject(
                    "Group",
                    "Channel",
                    np.array([segment_index], dtype=np.float64),
                )
            ])
    return index_path


def test_mismatched_append_fails_without_writing(tmp_path, monkeypatch):
    data_path = tmp_path / "archive.tdms"
    index_path = write_old_archive(data_path)
    data_before = data_path.read_bytes()
    index_before = index_path.read_bytes()

    segment_write_count = 0
    original_segment_write = TdmsSegment.write

    def counting_segment_write(self, stream):
        nonlocal segment_write_count
        segment_write_count += 1
        return original_segment_write(self, stream)

    monkeypatch.setattr(TdmsSegment, "write", counting_segment_write)

    with pytest.raises(ValueError, match="Cannot append TDMS version 4713.*has version 4712"):
        with TdmsWriter(
                data_path,
                mode="a",
                version=UPGRADED_VERSION,
                index_file=True) as writer:
            writer.write_segment([
                ChannelObject("Group", "Channel", np.array([900.0], dtype=np.float64))
            ])

    assert segment_write_count == 0
    assert data_path.read_bytes() == data_before
    assert index_path.read_bytes() == index_before
    assert data_path.stat().st_size == len(data_before)
    assert index_path.stat().st_size == len(index_before)


def test_matching_version_tail_can_be_reopened_and_read(tmp_path):
    data_path = tmp_path / "archive.tdms"
    write_old_archive(data_path)
    tail_values = np.array([900.0], dtype=np.float64)

    with TdmsWriter(
            data_path,
            mode="a",
            version=OLD_VERSION,
            index_file=True) as writer:
        writer.write_segment([ChannelObject("Group", "Channel", tail_values)])

    with TdmsFile.read(data_path) as tdms_file:
        assert tdms_file.tdms_version == OLD_VERSION
        assert tdms_file.segment_versions == [OLD_VERSION] * (SEGMENT_COUNT + 1)
        values = tdms_file["Group"]["Channel"][:]

    expected = np.arange(SEGMENT_COUNT, dtype=np.float64)
    assert len(values) == SEGMENT_COUNT + 1
    np.testing.assert_array_equal(values, np.concatenate([expected, tail_values]))


def test_version_audit_reads_only_lead_in_headers(tmp_path, monkeypatch):
    data_path = tmp_path / "archive.tdms"
    index_path = write_old_archive(data_path)
    real_open = builtins.open
    read_counts = {}

    class CountingFile(object):
        def __init__(self, stream):
            self._stream = stream
            self.read_sizes = []
            self.read_bytes = 0

        def read(self, size=-1):
            chunk = self._stream.read(size)
            self.read_sizes.append(size)
            self.read_bytes += len(chunk)
            return chunk

        def seek(self, offset, whence=os.SEEK_SET):
            return self._stream.seek(offset, whence)

        def tell(self):
            return self._stream.tell()

        def close(self):
            self._stream.close()

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc_value, traceback):
            self.close()

    def counting_open(path, *args, **kwargs):
        stream = real_open(path, *args, **kwargs)
        if Path(path) in (data_path, index_path):
            counted_stream = CountingFile(stream)
            read_counts[str(path)] = counted_stream
            return counted_stream
        return stream

    monkeypatch.setattr(builtins, "open", counting_open)

    data_headers = _read_segment_headers(data_path)
    index_headers = _read_segment_headers(index_path, is_index_file=True)

    assert len(data_headers) == SEGMENT_COUNT
    assert len(index_headers) == SEGMENT_COUNT
    assert [header.version for header in data_headers] == [OLD_VERSION] * SEGMENT_COUNT
    assert [header.version for header in index_headers] == [OLD_VERSION] * SEGMENT_COUNT
    for counted_stream in read_counts.values():
        assert counted_stream.read_sizes == [28] * SEGMENT_COUNT
        assert counted_stream.read_bytes == 28 * SEGMENT_COUNT


def test_existing_mixed_tail_is_detected_from_last_segment(tmp_path):
    data_path = tmp_path / "mixed.tdms"
    index_path = write_old_archive(data_path)
    tail_object = ChannelObject(
        "Group", "Channel", np.array([900.0], dtype=np.float64))

    with open(data_path, "ab") as stream:
        TdmsSegment([tail_object], version=UPGRADED_VERSION).write(stream)
    with open(index_path, "ab") as stream:
        TdmsSegment(
            [tail_object], is_index_file=True, version=UPGRADED_VERSION).write(stream)

    data_before = data_path.read_bytes()
    index_before = index_path.read_bytes()

    with pytest.raises(ValueError, match="segment 90 at byte offset.*has version 4713"):
        with TdmsWriter(
                data_path,
                mode="a",
                version=OLD_VERSION,
                index_file=True) as writer:
            writer.write_segment([tail_object])

    assert data_path.read_bytes() == data_before
    assert index_path.read_bytes() == index_before


def test_reader_reports_version_from_each_segment():
    test_file = GeneratedFile()
    toc, metadata, data = basic_segment()
    test_file.add_segment(toc, metadata, data, version=UPGRADED_VERSION)
    test_file.add_segment(toc, metadata, data, version=OLD_VERSION)

    with test_file.get_tempfile() as temp_file:
        tdms_file = TdmsFile.read_metadata(temp_file.file)

    assert tdms_file.tdms_version == UPGRADED_VERSION
    assert tdms_file.segment_versions == [UPGRADED_VERSION, OLD_VERSION]


def test_mismatched_index_layout_is_rejected_without_writes(tmp_path):
    data_file = GeneratedFile()
    for _ in range(2):
        data_file.add_segment(
            ("kTocMetaData", "kTocRawData", "kTocNewObjList"),
            segment_objects_metadata(
                channel_metadata("/'Group'/'Channel1'", 3, 2),
                channel_metadata("/'Group'/'Channel2'", 3, 2),
            ),
            "01 00 00 00 02 00 00 00 03 00 00 00 04 00 00 00",
            version=OLD_VERSION,
        )

    index_file = GeneratedFile()
    for _ in range(2):
        index_file.add_segment(
            ("kTocMetaData", "kTocRawData", "kTocNewObjList"),
            segment_objects_metadata(
                channel_metadata("/'Group'/'Channel1'", 3, 3),
                channel_metadata("/'Group'/'Channel2'", 3, 3),
            ),
            "01 00 00 00 02 00 00 00 03 00 00 00 04 00 00 00"
            " 05 00 00 00 06 00 00 00",
            version=OLD_VERSION,
        )

    data_path = tmp_path / "archive.tdms"
    index_path = Path(str(data_path) + "_index")
    data_path.write_bytes(data_file._get_contents())
    index_path.write_bytes(index_file._get_index_contents())
    data_before = data_path.read_bytes()
    index_before = index_path.read_bytes()

    with pytest.raises(ValueError, match="does not match data file"):
        with TdmsWriter(
                data_path,
                mode="a",
                version=OLD_VERSION,
                index_file=True) as writer:
            writer.write_segment([
                ChannelObject("Group", "Channel1", np.array([1], dtype=np.int32))
            ])

    assert data_path.read_bytes() == data_before
    assert index_path.read_bytes() == index_before
