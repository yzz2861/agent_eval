import io
import os
import struct
import tempfile

import pytest

from pcapng import FileScanner, FileWriter
from pcapng.blocks import EnhancedPacket, UnknownBlock
from pcapng.exceptions import CorruptedFile, PcapngDumpError, TruncatedFile


BLOCK_TYPE_UNKNOWN = 0x00001001
EXTENDED_BLOCK_SIZE = 16 * 1024 * 1024


def section_header(endianness):
    length = 28
    return (
        struct.pack(endianness + "I", 0x0A0D0D0A)
        + struct.pack(endianness + "I", length)
        + struct.pack(endianness + "I", 0x1A2B3C4D)
        + struct.pack(endianness + "HH", 1, 0)
        + struct.pack(endianness + "q", -1)
        + struct.pack(endianness + "I", length)
    )


def interface_description(endianness):
    length = 20
    return (
        struct.pack(endianness + "I", 1)
        + struct.pack(endianness + "I", length)
        + struct.pack(endianness + "HH", 1, 0)
        + struct.pack(endianness + "I", 65535)
        + struct.pack(endianness + "I", length)
    )


def unknown_block(endianness, size, marker):
    payload = bytes([marker]) * (size - 12)
    return (
        struct.pack(endianness + "II", BLOCK_TYPE_UNKNOWN, size)
        + payload
        + struct.pack(endianness + "I", size)
    )


def enhanced_packet(endianness, payload):
    padded_length = len(payload) + ((4 - (len(payload) % 4)) % 4)
    size = 32 + padded_length
    return (
        struct.pack(endianness + "II", 6, size)
        + struct.pack(
            endianness + "IIIII", 0, 0, 0, len(payload), len(payload)
        )
        + payload.ljust(padded_length, b"\x00")
        + struct.pack(endianness + "I", size)
    )


class NonSeekableReader(object):
    def __init__(self, stream):
        self.stream = stream

    def read(self, size=-1):
        return self.stream.read(size)


def test_unknown_block_roundtrip_preserves_order_and_section():
    source = io.BytesIO(
        section_header(">")
        + interface_description(">")
        + unknown_block(">", 28, 7)
        + enhanced_packet(">", b"packet")
    )

    shb, idb, unknown, packet = list(FileScanner(source))

    assert isinstance(unknown, UnknownBlock)
    assert unknown.section is shb
    assert unknown.data == bytes([7]) * 16
    assert isinstance(packet, EnhancedPacket)
    assert packet.packet_data == b"packet"

    source.seek(0)
    shb, idb, unknown, packet = list(FileScanner(source))
    output = io.BytesIO()
    writer = FileWriter(output, shb)
    writer.write_block(unknown)
    writer.write_block(packet)

    output.seek(0)
    copied = list(FileScanner(output))
    assert [type(block) for block in copied] == [
        type(shb),
        type(idb),
        UnknownBlock,
        EnhancedPacket,
    ]
    assert copied[2].data == unknown.data
    assert copied[3].packet_data == b"packet"


def test_large_unknown_blocks_stream_across_endiannesses():
    pytest.importorskip("tracemalloc")
    import tracemalloc

    data = (
        section_header(">")
        + interface_description(">")
        + unknown_block(">", EXTENDED_BLOCK_SIZE, 7)
        + enhanced_packet(">", b"first")
        + section_header("<")
        + interface_description("<")
        + unknown_block("<", EXTENDED_BLOCK_SIZE, 9)
        + enhanced_packet("<", b"second")
    )

    tmpdir = os.environ.get("TMPDIR") or tempfile.gettempdir()
    source_path = tempfile.mktemp(dir=tmpdir, prefix="pcapng-source-", suffix=".pcapng")
    output_path = tempfile.mktemp(dir=tmpdir, prefix="pcapng-output-", suffix=".pcapng")

    try:
        with open(source_path, "wb") as stream:
            stream.write(data)

            tracemalloc.start()
            with open(source_path, "rb") as source, open(output_path, "wb") as output:
                scanner = FileScanner(source)
                iterator = iter(scanner)

                shb = next(iterator)
                writer = FileWriter(output, shb, auto_interfaces=False)
                for block in iterator:
                    writer.write_block(block)

                output.flush()

            with open(output_path, "rb") as reread:
                blocks = list(FileScanner(reread))

                current, peak = tracemalloc.get_traced_memory()
                assert peak - current < 1024 * 1024

                assert len(blocks) == 8
                assert blocks[0].endianness == ">"
                assert blocks[4].endianness == "<"
                assert blocks[2].raw_data == unknown_block(">", EXTENDED_BLOCK_SIZE, 7)
                assert blocks[6].raw_data == unknown_block("<", EXTENDED_BLOCK_SIZE, 9)
                assert blocks[3].packet_data == b"first"
                assert blocks[7].packet_data == b"second"

            tracemalloc.stop()
    finally:
        for path in (source_path, output_path):
            if os.path.exists(path):
                os.remove(path)


def test_truncated_unknown_block_keeps_verifiable_prefix():
    complete = unknown_block(">", 40, 7)
    source = io.BytesIO(section_header(">") + complete[:24])
    scanner = FileScanner(source)
    iterator = iter(scanner)
    next(iterator)

    with pytest.raises(TruncatedFile) as context:
        next(iterator)

    partial = context.value.partial_block
    assert isinstance(partial, UnknownBlock)
    assert partial.complete is False
    assert partial.declared_length == 40
    assert partial.raw_length == 24
    assert partial.missing_bytes == 16
    assert partial.missing_items == ("block payload", "trailing block length")
    assert partial.raw_data == complete[:24]

    output = io.BytesIO()
    valid_shb = next(iter(FileScanner(io.BytesIO(section_header(">")))))
    writer = FileWriter(output, valid_shb)
    with pytest.raises(PcapngDumpError, match="cannot write incomplete block"):
        writer.write_block(partial)


def test_truncated_unknown_block_without_length():
    prefix = struct.pack(">I", BLOCK_TYPE_UNKNOWN)
    source_data = b"".join([section_header(">"), prefix])
    source = io.BytesIO(source_data)
    iterator = iter(FileScanner(source))
    next(iterator)

    with pytest.raises(TruncatedFile) as context:
        next(iterator)

    partial = context.value.partial_block
    assert partial.raw_data == prefix
    assert partial.declared_length is None
    assert partial.missing_items == ("block length",)


def test_truncated_unknown_block_from_nonseekable_stream():
    complete = unknown_block("<", 32, 7)
    source = NonSeekableReader(io.BytesIO(section_header("<") + complete[:18]))
    scanner = FileScanner(source)
    iterator = iter(scanner)
    next(iterator)

    with pytest.raises(TruncatedFile) as context:
        next(iterator)

    partial = context.value.partial_block
    assert partial.raw_data == complete[:18]
    assert partial.missing_items == ("block payload", "trailing block length")


def test_corrupted_unknown_block_lengths_are_rejected():
    corrupted = bytearray(unknown_block(">", 28, 7))
    corrupted[-4:] = struct.pack(">I", 29)
    source = io.BytesIO(section_header(">") + bytes(corrupted))
    scanner = FileScanner(source)
    iterator = iter(scanner)
    next(iterator)

    with pytest.raises(CorruptedFile, match="Mismatching block lengths"):
        next(iterator)


def test_corrupted_reserved_block_type_is_rejected():
    corrupted_type = 0x0A0D0A01
    source_data = b"".join(
        [section_header(">"), struct.pack(">II", corrupted_type, 12)]
    )
    source = io.BytesIO(source_data)
    iterator = iter(FileScanner(source))
    next(iterator)

    with pytest.raises(CorruptedFile, match="reserved to detect a corrupted file"):
        next(iterator)


def test_unknown_block_without_section_cannot_be_written():
    block = UnknownBlock(BLOCK_TYPE_UNKNOWN, b"data")
    shb = next(iter(FileScanner(io.BytesIO(section_header(">")))))
    writer = FileWriter(io.BytesIO(), shb)

    with pytest.raises(PcapngDumpError, match="not from current section"):
        writer.write_block(block)
