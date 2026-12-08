import io
import struct
import tracemalloc

import pytest

from pcapng.blocks import EnhancedPacket, InterfaceDescription, SectionHeader
from pcapng.exceptions import CorruptedFile
from pcapng.scanner import FileScanner
from pcapng.writer import FileWriter


def _make_capture(bodies):
    shb = SectionHeader(endianness="<")
    shb.new_member(InterfaceDescription, link_type=1, snaplen=0)
    blocks = []
    for index, body in enumerate(bodies):
        blocks.append(
            shb.new_member(
                EnhancedPacket,
                interface_id=0,
                timestamp_high=index,
                timestamp_low=index + 1,
                packet_len=len(body),
                packet_data=body,
            )
        )

    stream = io.BytesIO()
    writer = FileWriter(stream, shb)
    for block in blocks:
        writer.write_block(block)
    return stream.getvalue()


def _record_offsets(data):
    offsets = []
    position = 0
    while position < len(data):
        block_length = struct.unpack("<I", data[position + 4 : position + 8])[0]
        offsets.append((position, block_length))
        position += block_length
    return offsets


class _TrackingFile(object):
    def __init__(self, fp):
        self.fp = fp
        self.read_sizes = []

    def read(self, size=-1):
        self.read_sizes.append(size)
        return self.fp.read(size)

    def tell(self):
        return self.fp.tell()

    def seek(self, *args):
        return self.fp.seek(*args)

    def seekable(self):
        return self.fp.seekable()


def test_metadata_scan_of_large_record_is_bounded(tmp_path):
    body = b"p" * (1024 * 1024)
    data = _make_capture([body, b"short"])
    path = tmp_path / "large.pcapng"
    path.write_bytes(data)

    with path.open("rb") as fp:
        stream = _TrackingFile(fp)
        tracemalloc.start()
        blocks = list(FileScanner(stream))
        _current, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()

        # Metadata-only consumption must not retain the 1 MiB body.
        assert peak <= 512 * 1024
        assert max(stream.read_sizes) <= 32 * 1024

        # The original body is still available from the same input stream.
        assert blocks[2].packet_data == body

    assert len(blocks) == 4
    packet, following = blocks[2:]
    assert packet.record_length == 32 + len(body)
    assert packet.packet_len == len(body)
    assert packet.timestamp > 0
    assert packet.fields_read is True
    assert packet.record_confirmed is True
    assert following.timestamp > 0
    assert following.packet_data == b"short"


def test_non_seekable_input_body_can_be_consumed_later(tmp_path):
    body = b"a" * (1024 * 1024)
    data = _make_capture([body, b"end"])
    path = tmp_path / "non_seekable.pcapng"
    path.write_bytes(data)

    class NonSeekable(object):
        def __init__(self, fp):
            self.fp = fp
            self.position = 0
            self.read_sizes = []

        def read(self, size=-1):
            self.read_sizes.append(size)
            data = self.fp.read(size)
            self.position += len(data)
            return data

        def tell(self):
            return self.position

        def seekable(self):
            return False

    with path.open("rb") as fp:
        stream = NonSeekable(fp)
        blocks = list(FileScanner(stream))
        assert max(stream.read_sizes) <= 32 * 1024

    assert blocks[2].packet_data == body
    assert blocks[3].packet_data == b"end"


def test_corrupt_trailer_keeps_fields_and_advances_to_next_header():
    data = bytearray(_make_capture([b"first", b"second", b"third"]))
    offsets = _record_offsets(data)
    packet_start, packet_length = offsets[2]
    data[packet_start + packet_length - 4 : packet_start + packet_length] = struct.pack(
        "<I", 0xDEADBEEF
    )

    scanner = FileScanner(io.BytesIO(bytes(data)))
    assert scanner.read_next_block().__class__ is SectionHeader
    assert scanner.read_next_block().__class__ is InterfaceDescription
    with pytest.raises(CorruptedFile) as ctx:
        scanner.read_next_block()

    error = ctx.value
    assert error.fields_read is True
    assert error.record_confirmed is False
    assert error.complete is False
    assert error.block is not None
    assert error.block.timestamp > 0

    # The header after the damaged trailer is still at the expected offset.
    following = scanner.read_next_block()
    assert isinstance(following, EnhancedPacket)
    assert following.packet_data == b"second"
    assert following.record_confirmed is True


def test_metadata_only_leaves_small_bodies_deferred():
    data = _make_capture([b"small"])
    blocks = list(FileScanner(io.BytesIO(data), metadata_only=True))
    packet = blocks[2]
    assert packet.record_length == 40
    assert packet.fields_read is True
    assert packet.record_confirmed is True
    assert packet.data_fragment is not None
    assert packet.packet_data == b"small"
