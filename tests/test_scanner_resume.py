"""
Tests for resumable scanning: confirmed file positions, distinct
end-of-stream states, and reopening an interrupted capture.
"""

import io
import struct

import pytest

from pcapng import FileScanner
from pcapng.blocks import SectionHeader, UnknownBlock
from pcapng.exceptions import CorruptedFile, TruncatedBlock, TruncatedFile
from pcapng.scanner import RESUME_LOOKBACK_LIMIT, ScanStatus

SHB_MAGIC = 0x0A0D0D0A
BYTE_ORDER_MAGIC = 0x1A2B3C4D

BODY_BLOCK_TYPE = 0x00000101
TAIL_BLOCK_TYPE = 0x00000102

BODY_BLOCK_COUNT = 1024
BODY_BLOCK_SIZE = 64 * 1024  # x 1024 blocks = 64 MiB of existing data
TAIL_BLOCK_SIZE = 1024  # 1 KiB tail record


def make_block(block_type, payload, endianness="<"):
    total = 12 + len(payload)
    assert total % 4 == 0
    return (
        struct.pack(endianness + "II", block_type, total)
        + payload
        + struct.pack(endianness + "I", total)
    )


def make_shb(endianness="<"):
    payload = struct.pack(endianness + "IHHq", BYTE_ORDER_MAGIC, 1, 0, -1)
    return make_block(SHB_MAGIC, payload, endianness)


def build_capture(endianness="<", body_blocks=BODY_BLOCK_COUNT):
    data = make_shb(endianness)
    block = make_block(BODY_BLOCK_TYPE, b"\x55" * (BODY_BLOCK_SIZE - 12), endianness)
    data += block * body_blocks
    data += make_block(TAIL_BLOCK_TYPE, b"\xee" * (TAIL_BLOCK_SIZE - 12), endianness)
    return data


def tail_offset(content):
    return len(content) - TAIL_BLOCK_SIZE


class ReadMeter(object):
    """Wrap a stream and count the bytes read through it."""

    def __init__(self, stream):
        self.stream = stream
        self.bytes_read = 0

    def read(self, size=-1):
        data = self.stream.read(size)
        self.bytes_read += len(data)
        return data

    def seek(self, *args):
        return self.stream.seek(*args)

    def tell(self):
        return self.stream.tell()


def test_poll_distinguishes_three_states():
    content = build_capture(body_blocks=2)
    truncated = content[:-2]  # tail record trailer is two bytes short

    scanner = FileScanner(io.BytesIO(truncated))
    results = []
    while True:
        result = scanner.poll()
        results.append(result)
        if result.status is not ScanStatus.BLOCK_COMPLETE:
            break

    # 1 SHB + 2 body blocks fully delivered...
    assert [r.status for r in results] == [ScanStatus.BLOCK_COMPLETE] * 3 + [
        ScanStatus.TAIL_TRUNCATED
    ]
    # ...then the tail record is reported incomplete, with the last
    # confirmed position pointing at its start.
    assert results[-1].offset == tail_offset(content)
    assert scanner.confirmed_offset == tail_offset(content)

    # A complete stream ends cleanly on a block boundary instead.
    scanner = FileScanner(io.BytesIO(content))
    while True:
        result = scanner.poll()
        if result.status is not ScanStatus.BLOCK_COMPLETE:
            break
    assert result.status is ScanStatus.END_OF_STREAM
    assert result.offset == len(content)
    assert scanner.confirmed_offset == len(content)


def test_iterator_raises_truncated_block_with_resume_offset():
    content = build_capture()
    truncated = content[:-2]

    scanner = FileScanner(io.BytesIO(truncated))
    delivered = 0
    with pytest.raises(TruncatedBlock) as excinfo:
        for _block in scanner:
            delivered += 1

    # Still a TruncatedFile for backwards compatibility...
    assert isinstance(excinfo.value, TruncatedFile)
    # ...but now carrying a confirmable resume position.
    assert excinfo.value.offset == tail_offset(content)
    assert excinfo.value.block_type == TAIL_BLOCK_TYPE
    assert delivered == 1 + BODY_BLOCK_COUNT  # SHB + body, no tail
    assert scanner.confirmed_offset == tail_offset(content)


def test_resume_after_repair_delivers_tail_exactly_once(tmp_path):
    content = build_capture()
    assert len(content) > 64 * 1024 * 1024  # 64 MiB of existing data
    truncated = content[:-2]

    path = tmp_path / "capture.pcapng"
    path.write_bytes(truncated)

    # First pass: the nightly sync hits the truncated tail record.
    with path.open("rb") as fp:
        scanner = FileScanner(fp)
        delivered = 0
        with pytest.raises(TruncatedBlock) as excinfo:
            for _block in scanner:
                delivered += 1
    resume_offset = excinfo.value.offset
    assert delivered == 1 + BODY_BLOCK_COUNT
    assert resume_offset == tail_offset(content)

    # The missing two bytes are appended later.
    with path.open("ab") as fp:
        fp.write(content[-2:])

    # Reopen and resume from the confirmed position.
    meter = ReadMeter(path.open("rb"))
    resumed = FileScanner.resume(meter, resume_offset)

    # Confirming the position reads at most 256 KiB of history,
    # although the file holds 64 MiB of existing data.
    assert meter.bytes_read <= RESUME_LOOKBACK_LIMIT
    assert resumed.confirmed_offset == resume_offset

    # The tail record is delivered exactly once...
    result = resumed.poll()
    assert result.status is ScanStatus.BLOCK_COMPLETE
    assert isinstance(result.block, UnknownBlock)
    assert result.block.block_type == TAIL_BLOCK_TYPE
    assert result.offset == len(content)

    # ...and then the stream ends cleanly: no duplicate delivery.
    result = resumed.poll()
    assert result.status is ScanStatus.END_OF_STREAM
    assert resumed.confirmed_offset == len(content)
    meter.stream.close()


def test_resume_preserves_published_offsets_and_adjacent_readers(tmp_path):
    content = build_capture(body_blocks=8)
    truncated = content[:-2]

    path = tmp_path / "capture.pcapng"
    path.write_bytes(truncated)

    # Publish offsets for all complete blocks before the break.
    published = []
    with path.open("rb") as fp:
        scanner = FileScanner(fp)
        with pytest.raises(TruncatedBlock):
            for _block in scanner:
                published.append(scanner.confirmed_offset)

    with path.open("ab") as fp:
        fp.write(content[-2:])

    # An adjacent reader scans the file independently...
    with path.open("rb") as adjacent_fp:
        adjacent = FileScanner(adjacent_fp)
        first = next(iter(adjacent))
        assert isinstance(first, SectionHeader)

        # ...while another reader resumes from the confirmed offset.
        with path.open("rb") as resume_fp:
            resumed = FileScanner.resume(resume_fp, published[-1])
            tail = next(iter(resumed))
            assert tail.block_type == TAIL_BLOCK_TYPE

        # The adjacent reader is not interrupted by the resume.
        remaining = list(adjacent)
        assert len(remaining) == 8 + 1  # body blocks + tail
        assert adjacent.confirmed_offset == len(content)

    # The offsets published before the repair are still valid: a full
    # rescan confirms the very same positions.
    with path.open("rb") as fp:
        scanner = FileScanner(fp)
        confirmed = []
        for _block in scanner:
            confirmed.append(scanner.confirmed_offset)
    assert confirmed[: len(published)] == published
    assert confirmed[-1] == len(content)


def test_resume_with_section_header_within_lookback():
    content = build_capture(body_blocks=2)
    truncated = content[:-2]
    offset = tail_offset(content)
    assert offset < RESUME_LOOKBACK_LIMIT  # SHB is inside the window

    resumed = FileScanner.resume(io.BytesIO(content), offset)
    assert isinstance(resumed.current_section, SectionHeader)
    assert resumed.current_section.version == (1, 0)
    assert resumed.endianness == "<"

    result = resumed.poll()
    assert result.status is ScanStatus.BLOCK_COMPLETE
    assert result.block.block_type == TAIL_BLOCK_TYPE
    assert resumed.poll().status is ScanStatus.END_OF_STREAM


def test_resume_big_endian_capture():
    content = build_capture(endianness=">", body_blocks=2)
    offset = tail_offset(content)

    resumed = FileScanner.resume(io.BytesIO(content), offset)
    assert resumed.endianness == ">"
    result = resumed.poll()
    assert result.status is ScanStatus.BLOCK_COMPLETE
    assert result.block.block_type == TAIL_BLOCK_TYPE
    assert resumed.poll().status is ScanStatus.END_OF_STREAM


def test_resume_rejects_non_boundary_offset():
    content = build_capture(body_blocks=2)
    with pytest.raises(CorruptedFile):
        FileScanner.resume(io.BytesIO(content), tail_offset(content) + 4)


def test_resume_rejects_offset_beyond_stream_end():
    content = build_capture(body_blocks=2)
    with pytest.raises(CorruptedFile):
        FileScanner.resume(io.BytesIO(content), len(content) + 4096)


def test_resume_fails_when_block_exceeds_lookback_budget():
    # A single 1 MiB block precedes the tail record: no complete block
    # fits in the 256 KiB lookback window, so the position cannot be
    # confirmed.
    content = make_shb()
    content += make_block(BODY_BLOCK_TYPE, b"\x55" * (1024 * 1024 - 12))
    content += make_block(TAIL_BLOCK_TYPE, b"\xee" * (TAIL_BLOCK_SIZE - 12))

    with pytest.raises(CorruptedFile):
        FileScanner.resume(io.BytesIO(content), tail_offset(content))


def test_resume_from_zero_is_a_fresh_scan():
    content = build_capture(body_blocks=1)
    scanner = FileScanner.resume(io.BytesIO(content), 0)
    block = next(iter(scanner))
    assert isinstance(block, SectionHeader)
