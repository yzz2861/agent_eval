import io

import pytest

from pcapng import FileWriter, OfflineSamplingReader, format_sampling_report
from pcapng.blocks import EnhancedPacket, InterfaceDescription
from pcapng.blocks import InterfaceStatistics, SectionHeader, SimplePacket


def _timestamp(value):
    raw = int(value / 1e-6)
    return raw >> 32, raw & 0xFFFFFFFF


def _write_capture(stream, interfaces=None, packets=None, statistics=None,
                   section_notes=None):
    shb = SectionHeader(
        endianness="<",
        options={"opt_comment": section_notes} if section_notes else {},
    )
    interface_ids = {}
    for name in interfaces or ():
        interface = shb.new_member(
            InterfaceDescription,
            options={"if_name": name, "opt_comment": "idb note for " + name},
        )
        interface_ids[name] = interface.interface_id

    writer = FileWriter(stream, shb)

    for interface_name, timestamp, data, note in packets or ():
        high, low = _timestamp(timestamp)
        options = {"opt_comment": note} if note else {}
        packet = shb.new_member(
            EnhancedPacket,
            interface_id=interface_ids[interface_name],
            timestamp_high=high,
            timestamp_low=low,
            packet_data=data,
            options=options,
        )
        writer.write_block(packet)

    for interface_name, values in statistics or ():
        high, low = _timestamp(values.get("timestamp", 0.0))
        options = dict(values["options"])
        if "isb_starttime" not in options and "start" in values:
            options["isb_starttime"] = int(values["start"] / 1e-6)
        if "isb_endtime" not in options and "end" in values:
            options["isb_endtime"] = int(values["end"] / 1e-6)
        block = shb.new_member(
            InterfaceStatistics,
            interface_id=interface_ids[interface_name],
            timestamp_high=high,
            timestamp_low=low,
            options=options,
        )
        writer.write_block(block)

    stream.seek(0)
    return shb, interface_ids


def test_report_counts_captured_packets_per_interface_and_segment():
    stream = io.BytesIO()
    _, ids = _write_capture(
        stream,
        interfaces=("eth0", "eth1"),
        packets=(
            ("eth0", 1.0, b"abc", None),
            ("eth0", 2.0, b"de", None),
            ("eth1", 3.0, b"f", None),
        ),
    )

    report = OfflineSamplingReader(stream).read_report()

    assert [item.interface_id for item in report.interfaces] == [0, 1]
    assert report.interfaces[0].interface_name == "eth0"
    segment = report.interfaces[0].segments[0]
    assert segment.start_time == 1.0
    assert segment.end_time == 2.0
    assert segment.captured_packet_count == 2
    assert segment.captured_byte_count == 5
    assert segment.sampling_ratio is None
    assert report.interfaces[1].segments[0].captured_packet_count == 1
    assert len(report.unavailable_intervals) == 2
    assert all(
        item.reason == "sampling ratio unknown"
        for item in report.unavailable_intervals
    )
    assert ids == {"eth0": 0, "eth1": 1}


def test_interface_without_packets_or_statistics_has_no_invented_segment():
    stream = io.BytesIO()
    _write_capture(stream, interfaces=("eth0",))

    report = OfflineSamplingReader(stream).read_report()

    assert report.interfaces[0].interface_name == "eth0"
    assert report.interfaces[0].segments == ()
    assert report.unavailable_intervals == ()


def test_statistics_window_verifies_boundary_and_packet_count():
    stream = io.BytesIO()
    _write_capture(
        stream,
        interfaces=("eth0",),
        packets=(
            ("eth0", 1.0, b"a", None),
            ("eth0", 1.5, b"bc", None),
            ("eth0", 3.0, b"d", None),
        ),
        statistics=(
            (
                "eth0",
                {
                    "start": 1.0,
                    "end": 2.0,
                    "options": {
                        "isb_ifrecv": 42,
                        "isb_usrdeliv": 2,
                        "opt_comment": "sampling description changed",
                    },
                },
            ),
        ),
    )

    report = OfflineSamplingReader(stream).read_report()
    segments = report.interfaces[0].segments

    assert [item.source for item in segments] == [
        "interface_statistics",
        "packet_blocks",
    ]
    assert segments[0].start_time == 1.0
    assert segments[0].end_time == 2.0
    assert segments[0].captured_packet_count == 2
    assert segments[0].captured_byte_count == 3
    assert segments[0].statistics["isb_ifrecv"] == 42
    assert segments[0].statistics["isb_usrdeliv"] == 2
    assert segments[0].text_notes == ("sampling description changed",)
    assert segments[1].captured_packet_count == 1
    assert report.unavailable_intervals[0].start_time == 1.0
    assert report.unavailable_intervals[0].end_time == 2.0


def test_interface_counters_are_retained_without_treating_sampling_as_conflict():
    stream = io.BytesIO()
    _write_capture(
        stream,
        interfaces=("eth0",),
        packets=(("eth0", 1.0, b"a", None),),
        statistics=(
            (
                "eth0",
                {
                    "start": 1.0,
                    "end": 2.0,
                    "options": {"isb_usrdeliv": 7},
                },
            ),
        ),
    )

    report = OfflineSamplingReader(stream, {0: 0.5}).read_report()
    segment = report.interfaces[0].segments[0]

    assert segment.sampling_ratio == 0.5
    assert segment.statistics_mismatches == ()
    assert segment.statistics["isb_usrdeliv"] == 7
    assert report.unavailable_intervals == ()


def test_sampling_ratio_windows_split_observations_and_keep_changed_part_unknown():
    stream = io.BytesIO()
    _write_capture(
        stream,
        interfaces=("eth0",),
        packets=(
            ("eth0", 1.0, b"a", None),
            ("eth0", 2.0, b"b", None),
            ("eth0", 3.0, b"c", None),
        ),
    )

    report = OfflineSamplingReader(
        stream, {0: ((1.0, 1.999999, 0.5), (2.0, 2.999999, 0.25))}
    ).read_report()
    segments = report.interfaces[0].segments

    assert [item.sampling_ratio for item in segments] == [0.5, 0.25, None]
    assert [item.captured_packet_count for item in segments] == [1, 1, 1]
    assert [item.sampling_ratio_source for item in segments] == [
        "configured",
        "configured",
        "unknown",
    ]
    assert report.unavailable_intervals == ((0, 0, 3.0, 3.0, "sampling ratio unknown"),)


def test_unconfigured_gap_between_sampling_ratio_windows_is_unknown():
    stream = io.BytesIO()
    _write_capture(
        stream,
        interfaces=("eth0",),
        packets=(("eth0", 2.5, b"a", None),),
    )

    report = OfflineSamplingReader(
        stream, {0: ((1.0, 2.0, 0.5), (3.0, 4.0, 0.25))}
    ).read_report()
    segment = report.interfaces[0].segments[0]

    assert segment.sampling_ratio is None
    assert segment.sampling_ratio_source == "unknown"
    assert report.unavailable_intervals == (
        (0, 0, 2.5, 2.5, "sampling ratio unknown"),
    )


def test_adjacent_sampling_ratio_windows_share_boundary():
    stream = io.BytesIO()
    _write_capture(
        stream,
        interfaces=("eth0",),
        packets=(
            ("eth0", 1.5, b"a", None),
            ("eth0", 2.0, b"b", None),
        ),
    )

    report = OfflineSamplingReader(
        stream, {0: ((1.0, 1.999999, 0.5), (2.0, 3.0, 0.25))}
    ).read_report()
    segments = report.interfaces[0].segments

    assert [item.sampling_ratio for item in segments] == [0.5, 0.25]
    assert report.unavailable_intervals == ()


def test_text_notes_are_retained_but_do_not_set_sampling_ratio():
    stream = io.BytesIO()
    _write_capture(
        stream,
        interfaces=("eth0",),
        packets=(("eth0", 1.0, b"a", "packet says 1:100"),),
        section_notes=("section says ratio changed",),
    )

    report = OfflineSamplingReader(stream).read_report()
    text = format_sampling_report(report)

    assert report.text_notes == ("section says ratio changed",)
    assert report.interfaces[0].text_notes == ("idb note for eth0",)
    assert report.interfaces[0].segments[0].text_notes == (
        "packet says 1:100",
    )
    assert report.interfaces[0].segments[0].sampling_ratio is None
    assert "cannot infer total traffic" in text
    assert "packet says 1:100" in text


def test_missing_statistics_boundary_is_note_not_invented_interval():
    stream = io.BytesIO()
    _write_capture(
        stream,
        interfaces=("eth0",),
        packets=(("eth0", 1.0, b"a", None),),
        statistics=(
            (
                "eth0",
                {
                    "timestamp": 1.0,
                    "options": {"isb_ifrecv": 3},
                },
            ),
        ),
    )

    stream.seek(0)
    report = OfflineSamplingReader(stream, {0: 0.5}).read_report()
    interface = report.interfaces[0]

    assert interface.text_notes == (
        "idb note for eth0",
        "interface statistics block missing observation boundary",
    )
    assert len(interface.segments) == 1
    assert interface.segments[0].source == "packet_blocks"
    assert report.unavailable_intervals == ()


def test_invalid_sampling_ratio_configuration_is_rejected():
    stream = io.BytesIO()
    _write_capture(stream, interfaces=("eth0",))

    with pytest.raises(ValueError, match="sampling ratio"):
        OfflineSamplingReader(stream, {0: 0})


def test_invalid_sampling_ratio_window_is_rejected():
    stream = io.BytesIO()
    _write_capture(stream, interfaces=("eth0",))

    with pytest.raises(ValueError, match="reversed boundaries"):
        OfflineSamplingReader(stream, {0: ((2.0, 1.0, 0.5),)})


def test_overlapping_sampling_ratio_windows_are_rejected():
    stream = io.BytesIO()
    _write_capture(stream, interfaces=("eth0",))

    with pytest.raises(ValueError, match="must not overlap"):
        OfflineSamplingReader(stream, {0: ((1.0, 2.1, 0.5), (2.0, 3.0, 0.25))})


def test_overlapping_statistics_boundaries_are_marked_unavailable():
    stream = io.BytesIO()
    _write_capture(
        stream,
        interfaces=("eth0",),
        packets=(("eth0", 1.0, b"a", None),),
        statistics=(
            (
                "eth0",
                {
                    "start": 1.0,
                    "end": 2.0,
                    "options": {"isb_usrdeliv": 1},
                },
            ),
            (
                "eth0",
                {
                    "start": 1.5,
                    "end": 2.5,
                    "options": {"isb_usrdeliv": 1},
                },
            ),
        ),
    )

    report = OfflineSamplingReader(stream, {0: 0.5}).read_report()
    segments = report.interfaces[0].segments

    assert len(segments) == 2
    assert all(
        "overlapping statistics boundaries" in item.statistics_mismatches
        for item in segments
    )
    assert len(report.unavailable_intervals) == 2


def test_multiple_sections_keep_independent_section_indices():
    first = io.BytesIO()
    _write_capture(
        first,
        interfaces=("eth0",),
        packets=(("eth0", 1.0, b"a", None),),
    )
    combined = io.BytesIO()
    combined.write(first.getvalue())
    second = io.BytesIO()
    _write_capture(
        second,
        interfaces=("eth0",),
        packets=(("eth0", 2.0, b"bc", None),),
    )
    combined.write(second.getvalue())
    combined.seek(0)

    report = OfflineSamplingReader(combined).read_report()

    assert [item.section_index for item in report.interfaces] == [0, 1]
    assert [item.segments[0].captured_byte_count for item in report.interfaces] == [
        1,
        2,
    ]
    assert [item.section_index for item in report.unavailable_intervals] == [0, 1]


def test_simple_packet_without_timestamp_is_warned_and_excluded():
    shb = SectionHeader(endianness="<")
    interface = shb.new_member(
        InterfaceDescription, options={"if_name": "eth0"}
    )
    stream = io.BytesIO()
    writer = FileWriter(stream, shb)
    writer.write_block(
        shb.new_member(SimplePacket, packet_data=b"abc")
    )
    stream.seek(0)

    with pytest.warns(UserWarning, match="no timestamp"):
        report = OfflineSamplingReader(stream).read_report()

    observation = report.interfaces[0]
    assert observation.segments == ()
    assert observation.warnings == (
        "simple packet block on interface 0 has no timestamp and was excluded "
        "from observation segments",
    )
    assert report.warnings == observation.warnings
    assert "warning:" in format_sampling_report(report)
