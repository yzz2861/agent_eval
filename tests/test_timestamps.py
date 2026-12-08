import io
import os
import tempfile
from fractions import Fraction

import pcapng.blocks as blocks
from pcapng import (
    FileScanner,
    FileWriter,
    TimestampOrderTable,
    iter_timestamp_samples,
)


def _capture(ticks_by_interface, options_by_interface):
    shb = blocks.SectionHeader(endianness="<")
    for interface_id in sorted(options_by_interface):
        shb.new_member(
            blocks.InterfaceDescription,
            link_type=1,
            snaplen=0,
            options=options_by_interface[interface_id],
        )

    stream = io.BytesIO()
    writer = FileWriter(stream, shb)
    for interface_id, ticks in ticks_by_interface:
        for tick in ticks:
            writer.write_block(
                shb.new_member(
                    blocks.EnhancedPacket,
                    interface_id=interface_id,
                    timestamp_high=tick >> 32,
                    timestamp_low=tick & 0xFFFFFFFF,
                    packet_data=b"x",
                    packet_len=1,
                )
            )
    stream.seek(0)
    return stream


def test_exact_ticks_and_offsets_survive_reopen():
    ticks = [1234567890000000001, 1234567890000000002]
    stream = _capture(
        [(0, ticks)],
        {0: {"if_tsresol": b"\x09", "if_tsoffset": -7}},
    )

    samples = list(iter_timestamp_samples(FileScanner(stream)))

    assert [sample.tick for sample in samples] == ticks
    assert [sample.offset for sample in samples] == [-7, -7]
    assert [sample.value_numerator for sample in samples] == [
        1234567883000000001,
        617283941500000001,
    ]
    assert [sample.value_denominator for sample in samples] == [
        1000000000,
        500000000,
    ]
    assert [sample.resolution_base for sample in samples] == [10, 10]
    assert [sample.resolution_exponent for sample in samples] == [9, 9]
    assert samples[0].value_numerator * samples[1].value_denominator < (
        samples[1].value_numerator * samples[0].value_denominator
    )

    stream.seek(0)
    reopened = list(iter_timestamp_samples(stream))
    assert reopened == samples


def test_decimal_and_binary_resolutions_are_ordered_exactly():
    decimal_tick = 2000000001
    binary_tick = 1
    stream = _capture(
        [(0, [decimal_tick]), (1, [binary_tick])],
        {
            0: {"if_tsresol": b"\x09"},
            1: {"if_tsresol": b"\x80"},
        },
    )
    table = TimestampOrderTable(tolerance=1)
    emitted = []
    for sample in iter_timestamp_samples(stream):
        emitted.extend(table.add_sample(sample))
    emitted.extend(table.flush())

    assert [sample.interface_id for sample, _ in emitted] == [1, 0]
    first = emitted[0][0]
    second = emitted[1][0]
    assert Fraction(first.value_numerator, first.value_denominator) < Fraction(
        second.value_numerator, second.value_denominator
    )


def test_full_unsigned_tick_range_is_ordered():
    stream = _capture(
        [(0, [2**64 - 1, 0, 1])],
        {0: {"if_tsresol": b"\x09", "if_tsoffset": -100}},
    )
    table = TimestampOrderTable(tolerance=2**64)
    samples = []
    for sample in iter_timestamp_samples(stream):
        samples.extend(table.add_sample(sample))
    samples = [sample for sample, _ in table.flush()]

    assert [sample.tick for sample in samples] == [0, 1, 2**64 - 1]
    assert samples[0].offset == -100


def test_truncated_clock_parameters_are_unknown():
    shb = blocks.SectionHeader(endianness=">")
    shb.new_member(
        blocks.InterfaceDescription,
        link_type=1,
        snaplen=0,
        options={"if_tsresol": b"\x09"},
    )
    stream = io.BytesIO()
    FileWriter(stream, shb)
    data = bytearray(stream.getvalue())
    data[47] = 0x00
    stream = io.BytesIO(bytes(data))
    stream.seek(0)

    section, interface = list(FileScanner(stream))
    assert section is not None
    assert interface.timestamp_resolution_info.known is False
    assert interface.timestamp_resolution is None
    assert interface.timestamp_offset == 0


def test_truncated_timestamp_offset_is_unknown():
    shb = blocks.SectionHeader(endianness="<")
    shb.new_member(
        blocks.InterfaceDescription,
        link_type=1,
        snaplen=0,
        options={"if_tsoffset": 3},
    )
    stream = io.BytesIO()
    FileWriter(stream, shb)
    data = bytearray(stream.getvalue())
    option_header = data.find(b"\x00\x0e\x00\x08")
    data[option_header + 2] = 0
    data[option_header + 3] = 0

    interface = list(FileScanner(io.BytesIO(bytes(data))))[1]
    assert interface.timestamp_offset is None
    assert interface.timestamp_resolution_info.known is True


def test_equal_timestamps_keep_input_order():
    shb = blocks.SectionHeader(endianness="<")
    shb.new_member(
        blocks.InterfaceDescription,
        link_type=1,
        snaplen=0,
        options={"if_tsresol": b"\x09"},
    )
    table = TimestampOrderTable()
    emitted = []
    for _ in range(3):
        block = shb.new_member(
            blocks.EnhancedPacket,
            timestamp_high=0,
            timestamp_low=10,
            packet_data=b"x",
            packet_len=1,
        )
        emitted.extend(table.add_block(block))
    assert not emitted
    emitted.extend(table.flush())
    assert [sample.sequence for sample, _ in emitted] == [0, 1, 2]


def test_nearby_order_table_is_single_pass_and_bounded():
    record_count = 1000000
    table = TimestampOrderTable()
    shb = blocks.SectionHeader(endianness="<")
    shb.new_member(
        blocks.InterfaceDescription,
        link_type=1,
        snaplen=0,
        options={"if_tsresol": b"\x09"},
    )
    emitted_count = 0
    temporary = tempfile.NamedTemporaryFile(delete=False, dir=os.environ["TMPDIR"])
    temporary.close()

    try:
        with open(temporary.name, "wb") as output:
            writer = FileWriter(output, shb)
            for index in range(record_count):
                writer.write_block(
                    shb.new_member(
                        blocks.EnhancedPacket,
                        timestamp_high=index >> 32,
                        timestamp_low=index & 0xFFFFFFFF,
                        packet_data=b"x",
                        packet_len=1,
                    )
                )

        with open(temporary.name, "rb") as original, open(
            temporary.name, "rb"
        ) as precise:
            original_packets = (
                block
                for block in FileScanner(original)
                if isinstance(block, blocks.EnhancedPacket)
            )
            precise_samples = iter_timestamp_samples(precise)
            for index, (block, sample) in enumerate(
                zip(original_packets, precise_samples)
            ):
                assert sample.tick == block.timestamp_tick == index

        with open(temporary.name, "rb") as ordered:
            for sample in iter_timestamp_samples(ordered):
                emitted = table.add_sample(sample)
                emitted_count += len(emitted)
                assert table.memory_size < 2 * 1024 * 1024

        emitted_count += len(table.flush())
        assert emitted_count == record_count
    finally:
        os.remove(temporary.name)
