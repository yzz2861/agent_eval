import io
import struct
import tracemalloc

from pcapng import FileScanner, FileWriter
from pcapng import blocks
from pcapng.statistics import (
    INCOMPLETE,
    MISSING,
    ZERO,
    IncompleteOptionValue,
    iter_option_entries,
)


def _section_with_stats(options_list):
    shb = blocks.SectionHeader(endianness="<")
    shb.new_member(blocks.InterfaceDescription, link_type=1, snaplen=65535)
    stats = [
        shb.new_member(blocks.InterfaceStatistics, interface_id=0, options=options)
        for options in options_list
    ]
    stream = io.BytesIO()
    writer = FileWriter(stream, shb)
    for block in stats:
        writer.write_block(block)
    stream.seek(0)
    return shb, list(FileScanner(stream))


def test_missing_zero_and_present_are_distinct():
    _, found = _section_with_stats(
        [
            {"isb_ifrecv": 15},
            {"isb_ifrecv": 15, "isb_ifdrop": 0},
        ]
    )

    missing = found[2].get_statistic("isb_ifdrop")
    assert missing.state is MISSING
    assert missing.value is None
    assert missing.is_missing
    assert found[2].options.get("isb_ifdrop") is None

    explicit_zero = found[3].get_statistic("isb_ifdrop")
    assert explicit_zero.state is ZERO
    assert explicit_zero.value == 0
    assert explicit_zero.is_zero
    assert explicit_zero.complete


def test_short_statistic_value_is_incomplete_and_round_trips():
    short = IncompleteOptionValue(
        5, b"\x00\x00\x00\x01", expected_length=8, reason="short value"
    )
    _, found = _section_with_stats([{"isb_ifrecv": 15, "isb_ifdrop": short}])

    record = found[2].get_statistic("isb_ifdrop")
    assert record.state is INCOMPLETE
    assert record.value is None
    assert record.raw == b"\x00\x00\x00\x01"
    assert record.expected_length == 8
    assert record.actual_length == 4

    # Write the parsed block again; the deliberately short payload, the
    # unknown option after it and the later complete option must survive.
    found[2].options[0x1234] = b"unknown"
    found[2].options["isb_usrdeliv"] = 9
    out = io.BytesIO()
    writer = FileWriter(out, found[0])
    writer.write_block(found[2])
    out.seek(0)
    _, _, rewritten = list(FileScanner(out))

    again = rewritten.get_statistic("isb_ifdrop")
    assert again.state is INCOMPLETE
    assert again.raw == b"\x00\x00\x00\x01"
    assert rewritten.options[0x1234] == b"unknown"
    assert rewritten.get_statistic("isb_usrdeliv").value == 9


def test_correcting_one_statistic_preserves_other_records():
    _, found = _section_with_stats([{"isb_ifrecv": 15, "isb_ifdrop": 2}])
    block = found[2]
    block.options[0x1234] = b"keep me"
    block.options["isb_usrdeliv"] = 11

    # Correct only the drop counter.
    block.options["isb_ifdrop"] = 0

    out = io.BytesIO()
    writer = FileWriter(out, found[0])
    writer.write_block(block)
    out.seek(0)
    _, _, rewritten = list(FileScanner(out))

    assert rewritten.get_statistic("isb_ifdrop").state is ZERO
    assert rewritten.get_statistic("isb_ifrecv").value == 15
    assert rewritten.get_statistic("isb_usrdeliv").value == 11
    assert rewritten.options[0x1234] == b"keep me"


def test_streaming_options_keep_earlier_items_on_truncated_tail():
    stream = io.BytesIO(
        struct.pack(">HH", 4, 8)
        + b"RECEIVED"
        + struct.pack(">HH", 5, 4)
        + b"DROP"
        + struct.pack(">HH", 6, 8)
        + b"\x01\x02"
    )

    entries = list(iter_option_entries(stream, ">"))

    assert entries[0].code == 4
    assert entries[0].data == b"RECEIVED"
    assert entries[0].complete
    assert entries[1].code == 5
    assert entries[1].data == b"DROP"
    assert entries[1].complete
    assert entries[2].code == 6
    assert entries[2].data == b"\x01\x02"
    assert not entries[2].complete
    assert entries[2].error == "truncated value"


def test_block_with_cut_off_option_header_keeps_earlier_options():
    payload = (
        struct.pack("<I", 0)  # interface id
        + struct.pack("<II", 0, 0)  # timestamp
        + struct.pack("<HH", 4, 8)
        + struct.pack("<Q", 15)
        + struct.pack("<H", 5)  # only half of the next option header
    )
    shb = blocks.SectionHeader(endianness="<")
    shb.new_member(blocks.InterfaceDescription)
    stat = shb.new_member(blocks.InterfaceStatistics, raw=payload)
    assert stat.get_statistic("isb_ifrecv").value == 15
    assert stat.get_statistic("isb_ifdrop").state is MISSING
    assert stat.options.truncated_tail is not None


def test_truncated_tail_keeps_completed_blocks_and_their_states():
    shb = blocks.SectionHeader(endianness="<")
    shb.new_member(blocks.InterfaceDescription)
    complete = shb.new_member(
        blocks.InterfaceStatistics,
        options={"isb_ifrecv": 15, "isb_ifdrop": 2},
    )
    cut = shb.new_member(
        blocks.InterfaceStatistics,
        options={"isb_ifrecv": 20, "isb_ifdrop": 0},
    )

    stream = io.BytesIO()
    writer = FileWriter(stream, shb)
    writer.write_block(complete)
    writer.write_block(cut)
    raw = stream.getvalue()

    scanner = FileScanner(io.BytesIO(raw[:-8]))
    parsed = list(scanner)

    assert len(parsed) == 4
    assert parsed[2].get_statistic("isb_ifdrop").value == 2
    assert parsed[3].truncated
    assert parsed[3].get_statistic("isb_ifrecv").value == 20
    assert parsed[3].get_statistic("isb_ifdrop").state is ZERO


def test_streaming_ten_thousand_options_uses_bounded_memory():
    stream = io.BytesIO()
    for value in range(10000):
        stream.write(struct.pack(">HHQ", 4, 8, value))
    stream.write(struct.pack(">HH", 4, 8))
    stream.write(struct.pack(">Q", 10000))
    stream.seek(0)

    tracemalloc.start()
    baseline = tracemalloc.get_traced_memory()[0]
    count = 0
    last = None
    for entry in iter_option_entries(stream, ">"):
        count += 1
        last = entry
    current, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    assert count == 10001
    assert last.data == struct.pack(">Q", 10000)
    assert peak - baseline < 1024 * 1024
    assert current - baseline < 1024 * 1024
