import json
import struct
import sys
from io import BytesIO
from unittest.mock import patch

import numpy as np

from nptdms import TdmsFile, audit_tdms_metadata
from nptdms.metadata_audit import format_metadata_audit
from nptdms.tdms_segment import TdmsSegment
from nptdms.test.util import (
    GeneratedFile,
    basic_segment,
    channel_metadata,
    segment_objects_metadata,
)


CHANNEL = "/'repair'/'sensor'"
TOC = ("kTocMetaData", "kTocRawData", "kTocNewObjList")


def build_fifty_segment_file():
    test_file = GeneratedFile()
    complete_values = 8
    for segment_index in range(49):
        data = b"".join(
            struct.pack("<i", segment_index * 100 + value_index)
            for value_index in range(complete_values)
        )
        test_file.add_segment(
            TOC,
            segment_objects_metadata(channel_metadata(CHANNEL, 3, complete_values)),
            data.hex(),
        )

    tail_landed = b"".join(
        struct.pack("<i", 1000 + value_index) for value_index in range(5)
    ) + bytes((1, 0, 0))
    test_file.add_segment(
        TOC,
        segment_objects_metadata(channel_metadata(CHANNEL, 3, 10)),
        tail_landed.hex(),
        incomplete=True,
    )
    return test_file.get_bytes_io_file().getvalue()


def test_metadata_audit_counts_complete_segments_and_tail_separately():
    data = build_fifty_segment_file()
    tdms_file = TdmsFile.read_metadata(BytesIO(data))
    audit = tdms_file.metadata_audit()

    assert audit.segment_count == 50
    assert audit.complete_segment_count == 49
    assert audit.incomplete_segment_count == 1
    assert audit.tail.index == 49

    summary = audit.channels[0]
    assert summary.path == CHANNEL
    assert summary.preceding_segment_count == 49
    assert summary.complete_declared_values == 392
    assert summary.complete_readable_values == 392
    assert summary.tail_declared_values == 10
    assert summary.tail_readable_values == 5
    assert summary.tail_missing_values == 5
    assert summary.declared_values == 402
    assert summary.readable_values == 397
    assert audit.complete_channel_counts[CHANNEL] == 392

    tail = audit.tail_channel_statuses[CHANNEL]
    assert tail.has_data_index
    assert tail.declares_samples
    assert tail.has_readable_samples
    assert tail.declared_chunk_values == 10
    assert tail.declared_values == 10
    assert tail.readable_values == 5
    assert tail.missing_values == 5
    assert tail.missing_index_range == [5, 10]
    assert audit.tail.actual_data_bytes == 23
    assert audit.tail.missing_data_bytes == 17
    assert audit.tail.missing_byte_range == [audit.tail.data_position + 23,
                                              audit.tail.data_position + 40]

    report = audit.to_dict()
    assert json.loads(json.dumps(report))["segment_count"] == 50
    assert "declared samples: 10" in format_metadata_audit(audit)
    assert "readable samples: 5" in format_metadata_audit(audit)


def test_tail_can_declare_samples_without_any_readable_sample():
    test_file = GeneratedFile()
    test_file.add_segment(
        TOC,
        segment_objects_metadata(channel_metadata(CHANNEL, 3, 4)),
        "",
        incomplete=True,
    )
    data = test_file.get_bytes_io_file().getvalue()

    audit = TdmsFile.read_metadata(BytesIO(data)).metadata_audit()
    tail = audit.tail_channel_statuses[CHANNEL]

    assert tail.has_data_index
    assert tail.declares_samples
    assert tail.declared_values == 4
    assert tail.readable_values == 0
    assert not tail.has_readable_samples
    assert tail.missing_values == 4
    assert tail.missing_index_range == [0, 4]
    assert audit.complete_channel_counts == {}
    assert audit.channels[0].complete_readable_values == 0


def test_complete_file_audit_reports_every_declared_sample_as_readable():
    test_file = GeneratedFile()
    test_file.add_segment(*basic_segment())

    with test_file.get_tempfile() as temp_file:
        audit = audit_tdms_metadata(temp_file.name)

    assert audit.segment_count == 1
    assert audit.incomplete_segment_count == 0
    assert audit.tail.status == "complete"
    channel = audit.tail_channel_statuses["/'Group'/'Channel1'"]
    assert channel.declared_values == 2
    assert channel.readable_values == 2
    assert channel.missing_values == 0


def test_audit_does_not_scan_metadata_again_or_parse_sample_bytes(monkeypatch):
    data = build_fifty_segment_file()
    real_read_segment_objects = TdmsSegment.read_segment_objects
    metadata_scans = 0

    def counting_read_segment_objects(self, *args, **kwargs):
        nonlocal metadata_scans
        metadata_scans += 1
        return real_read_segment_objects(self, *args, **kwargs)

    monkeypatch.setattr(
        TdmsSegment, "read_segment_objects", counting_read_segment_objects
    )

    import nptdms.tdms_segment as segment_module

    real_fromfile = segment_module.fromfile
    sample_body_bytes = 0

    def counting_fromfile(file, dtype, count, *args, **kwargs):
        nonlocal sample_body_bytes
        sample_body_bytes += int(count) * np.dtype(dtype).itemsize
        return real_fromfile(file, dtype, count, *args, **kwargs)

    monkeypatch.setattr(segment_module, "fromfile", counting_fromfile)

    tdms_file = TdmsFile.read_metadata(BytesIO(data))
    assert metadata_scans == 50

    audit = tdms_file.metadata_audit()
    audit.to_dict()
    format_metadata_audit(audit)

    assert metadata_scans == 50
    assert sample_body_bytes == 0


def test_tdmsinfo_prints_tail_audit_by_default(capsys, tmp_path):
    path = tmp_path / "repair.tdms"
    path.write_bytes(build_fifty_segment_file())

    from nptdms import tdmsinfo

    with patch.object(sys, "argv", ["tdmsinfo.py", str(path)]):
        tdmsinfo.main()

    output = capsys.readouterr().out
    assert "/'repair'/'sensor'" in output
    assert "Metadata reading list" in output
    assert "49 complete; 1 incomplete" in output
    assert "392 readable samples" in output
    assert "declared samples: 10" in output
    assert "readable samples: 5" in output


def test_tdmsinfo_json_audit(capsys, tmp_path):
    path = tmp_path / "repair.tdms"
    path.write_bytes(build_fifty_segment_file())

    from nptdms import tdmsinfo

    with patch.object(sys, "argv", ["tdmsinfo.py", str(path), "--json"]):
        tdmsinfo.main()

    report = json.loads(capsys.readouterr().out)
    assert report["segment_count"] == 50
    assert report["complete_segment_count"] == 49
    assert report["incomplete_segment_count"] == 1
    assert report["channels"][0]["complete_readable_values"] == 392
    assert report["tail"]["channels"][0]["readable_values"] == 5
