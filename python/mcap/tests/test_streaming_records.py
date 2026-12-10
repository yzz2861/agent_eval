"""Single-pass reading from forward-only, short-read sources."""

import struct
from io import BytesIO
from typing import List, Optional, Tuple

import pytest

from mcap.exceptions import EndOfFile
from mcap.reader import NonSeekingReader
from mcap.records import Attachment, Header, Message, Metadata
from mcap.stream_reader import StreamReader
from mcap.writer import IndexType, MCAP0_MAGIC, Writer


class ShortReadStream:
    """A forward-only source that delivers at most 512 bytes per read."""

    def __init__(self, data: bytes):
        self.data = data
        self.position = 0
        self.reads: List[Tuple[int, int]] = []

    def seekable(self) -> bool:
        return False

    def tell(self) -> int:
        return self.position

    def read(self, size: int) -> bytes:
        size = min(size, 512, len(self.data) - self.position)
        result = self.data[self.position : self.position + size]
        self.reads.append((self.position, len(result)))
        self.position += len(result)
        return result


def _write_interleaved(records: int = 4) -> bytes:
    output = BytesIO()
    writer = Writer(
        output,
        use_chunking=False,
        index_types=IndexType.NONE,
        use_statistics=False,
        use_summary_offsets=False,
    )
    writer.start(profile="test-profile")
    schema = writer.register_schema("s", "jsonschema", b"{}")
    channel = writer.register_channel("/a", "raw", schema)
    for i in range(records):
        writer.add_message(channel, i, b"msg%d" % i, i, i)
        writer.add_metadata("meta%d" % i, {"i": str(i)})
        writer.add_attachment(i, i, "att%d" % i, "text/plain", b"att")
    writer.finish()
    return output.getvalue()


def test_get_header_then_stream_messages():
    stream = ShortReadStream(_write_interleaved())
    reader = NonSeekingReader(stream)

    assert reader.get_header().profile == "test-profile"
    messages = [message for _, _, message in reader.iter_messages()]

    assert [message.data for message in messages] == [
        b"msg0",
        b"msg1",
        b"msg2",
        b"msg3",
    ]
    assert reader.last_record_offset > 0


def test_one_record_pass_yields_messages_metadata_and_attachments():
    reader = NonSeekingReader(ShortReadStream(_write_interleaved()))
    assert isinstance(reader.get_header(), Header)

    records = [
        record
        for record in reader.iter_records()
        if isinstance(record, (Message, Metadata, Attachment))
    ]

    assert [type(record) for record in records] == [
        Message,
        Metadata,
        Attachment,
    ] * 4


def test_skipping_records_does_not_hide_a_truncated_record():
    data = MCAP0_MAGIC + struct.pack("<BQ", 0x80, 100) + b"short"
    reader = StreamReader(BytesIO(data))

    with pytest.raises(EndOfFile):
        list(reader.records)


def test_truncation_reports_the_end_of_the_last_delivered_record():
    data = _write_interleaved()
    # Drop the trailing magic only; the footer itself is still complete.
    stream = ShortReadStream(data[:-5])
    reader = NonSeekingReader(stream)
    reader.get_header()

    delivered: List[object] = []
    with pytest.raises(EndOfFile) as raised:
        for record in reader.iter_records():
            delivered.append(record)

    assert delivered
    assert raised.value.last_record_offset == len(data) - 8
    assert reader.last_record_offset == len(data) - 8


def test_resuming_after_one_record_does_not_reread_bytes():
    stream = ShortReadStream(_write_interleaved())
    records = StreamReader(stream).records

    first: Optional[object] = next(records)
    second: Optional[object] = next(records)

    assert first is not None and second is not None
    positions = [position for position, _ in stream.reads]
    assert positions == sorted(positions)
    for before, after in zip(stream.reads, stream.reads[1:]):
        assert before[0] + before[1] == after[0]


def test_a_skipped_large_record_is_discarded_a_block_at_a_time():
    output = BytesIO()
    writer = Writer(output, use_chunking=False, index_types=IndexType.NONE)
    writer.start()
    channel = writer.register_channel("/a", "raw", 0)
    writer.add_message(channel, 0, b"first", 0, 0)
    writer.add_attachment(0, 0, "large", "application/octet-stream", b"x" * 200_000)
    writer.add_message(channel, 1, b"second", 1, 0)
    writer.finish()

    stream = ShortReadStream(output.getvalue())
    reader = NonSeekingReader(stream)
    reader.get_header()
    messages = [
        record.data
        for record in reader.iter_records(skip_types=Attachment)
        if isinstance(record, Message)
    ]

    assert messages == [b"first", b"second"]
    assert max(size for _, size in stream.reads) <= 512
