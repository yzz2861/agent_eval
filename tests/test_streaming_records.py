from dataclasses import dataclass
from io import BytesIO

import pytest

import betterproto


@dataclass
class Older(betterproto.Message):
    sequence: int = betterproto.uint32_field(1)
    payload: bytes = betterproto.bytes_field(2)


@dataclass
class Newer(betterproto.Message):
    sequence: int = betterproto.uint32_field(1)
    payload: bytes = betterproto.bytes_field(2)
    note: str = betterproto.string_field(3)


def delimited(message: betterproto.Message) -> bytes:
    stream = BytesIO()
    message.dump(stream, betterproto.SIZE_DELIMITED)
    return stream.getvalue()


def test_unknown_field_counts_towards_declared_size():
    first = delimited(Newer(sequence=31, note="new note"))
    second = delimited(Older(sequence=32))
    stream = BytesIO(first + second)

    old_first = Older().load(stream, betterproto.SIZE_DELIMITED)
    assert old_first.sequence == 31
    assert stream.tell() == len(first)
    assert bytes(old_first._unknown_fields) == b"\x1a\x08new note"

    old_second = Older().load(stream, betterproto.SIZE_DELIMITED)
    assert old_second.sequence == 32
    assert stream.tell() == len(first) + len(second)


def test_older_writer_round_trip_keeps_newer_note():
    source = BytesIO(delimited(Newer(sequence=31, note="new note")))
    older = Older().load(source, betterproto.SIZE_DELIMITED)

    rewritten = BytesIO()
    older.dump(rewritten, betterproto.SIZE_DELIMITED)
    rewritten.seek(0)

    newer = Newer().load(rewritten, betterproto.SIZE_DELIMITED)
    assert newer.sequence == 31
    assert newer.note == "new note"


def test_declared_size_failures_are_distinguishable():
    payload = bytes(Newer(sequence=31, note="new note"))

    with pytest.raises(betterproto.MessageBoundaryError) as boundary:
        Older().load(BytesIO(payload), len(payload) - 1)
    assert not isinstance(boundary.value, EOFError)

    with pytest.raises(betterproto.MessageTruncatedError) as truncated:
        Older().load(BytesIO(payload), len(payload) + 1)
    assert isinstance(truncated.value, EOFError)
    assert isinstance(truncated.value, ValueError)


class NonSeekableReader:
    def __init__(self, data: bytes) -> None:
        self._data = data
        self.position = 0
        self.max_request = 0

    def read(self, size: int = -1) -> bytes:
        if size is None or size < 0:
            size = len(self._data) - self.position
        self.max_request = max(self.max_request, size)
        end = min(self.position + size, len(self._data))
        result = self._data[self.position : end]
        self.position = end
        return result


def test_large_unknown_fields_are_streamed_without_read_ahead():
    records = []
    for index in range(4):
        if index % 2:
            records.append(delimited(Newer(sequence=index, note="x" * (1024 * 1024))))
        else:
            records.append(delimited(Older(sequence=index, payload=b"x" * 4096)))

    stream = NonSeekableReader(b"".join(records))
    position = 0
    for index, record in enumerate(records):
        message = Older().load(stream, betterproto.SIZE_DELIMITED)
        assert message.sequence == index
        position += len(record)
        assert stream.position == position

    assert stream.max_request <= 64 * 1024
