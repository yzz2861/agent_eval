import hashlib
import zlib
import tracemalloc
from io import BytesIO

import pytest

import fastavro
from fastavro.storage import (
    ControlledShortWriteOutput,
    ShortWriteError,
    inspect_failed_delivery,
    verify_avro_prefix,
    write_resilient_avro,
)

SCHEMA = {
    "type": "record",
    "name": "Sample",
    "fields": [
        {"name": "id", "type": "long"},
        {"name": "body", "type": "string"},
    ],
}

SYNC_MARKER = b"fixture-avro-001"


def make_records(count=1000, start=0):
    for index in range(start, start + count):
        yield {
            "id": index,
            "body": f"body-{index:06d}-abcdefghij",
        }


class PlainShortSink(BytesIO):
    def __init__(self, grant=27):
        super().__init__()
        self.grant = grant
        self.request_sizes = []

    def write(self, data):
        self.request_sizes.append(len(data))
        return super().write(memoryview(data)[: self.grant])


class GrantFileOutput:
    def __init__(self, path, grant=27):
        self.path = path
        self.file = path.open("wb")
        self.grant = grant
        self.call_count = 0
        self.max_request_size = 0

    def write(self, data):
        chunk = memoryview(data)[: self.grant]
        self.call_count += 1
        self.max_request_size = max(self.max_request_size, len(chunk))
        return self.file.write(chunk)

    def flush(self):
        self.file.flush()

    def close(self):
        self.file.close()

    def seekable(self):
        return True

    def tell(self):
        return self.file.tell()


class TrackingSource:
    def __init__(self, count):
        self.count = count
        self.iterations = 0

    def __iter__(self):
        self.iterations += 1
        for index in range(self.count):
            yield {
                "id": index,
                "body": f"body-{index:06d}-abcdefghij",
            }


@pytest.mark.parametrize("codec", ["null", "deflate"])
def test_resilient_delivery_matches_plain_writer(codec):
    expected = BytesIO()
    fastavro.writer(
        expected,
        SCHEMA,
        make_records(1000),
        codec=codec,
        sync_marker=SYNC_MARKER,
        sync_interval=340,
    )
    expected_bytes = expected.getvalue()

    sink = ControlledShortWriteOutput(27)
    checkpoint = write_resilient_avro(
        sink,
        SCHEMA,
        make_records(1000),
        codec=codec,
        sync_marker=SYNC_MARKER,
        sync_interval=340,
        max_write_size=27,
    )
    actual_bytes = sink.getvalue()

    assert actual_bytes == expected_bytes
    assert sink.max_request_size <= 27
    assert checkpoint.status == "complete"

    expected_blocks = list(fastavro.block_reader(BytesIO(expected_bytes)))
    actual_blocks = list(fastavro.block_reader(BytesIO(actual_bytes)))
    assert [
        (block.offset, block.size, block.num_records) for block in actual_blocks
    ] == [(block.offset, block.size, block.num_records) for block in expected_blocks]
    assert checkpoint.completed_block_count == len(expected_blocks)

    last_block = checkpoint.last_completed_block
    assert last_block is not None
    assert last_block.end == len(actual_bytes)
    assert last_block.crc32 == (
        zlib.crc32(actual_bytes[last_block.start : last_block.end]) & 0xFFFFFFFF
    )
    assert list(fastavro.reader(BytesIO(actual_bytes))) == list(make_records(1000))


def test_standard_writer_retries_short_write_returns():
    sink = PlainShortSink(27)

    fastavro.writer(
        sink,
        SCHEMA,
        make_records(30),
        sync_marker=SYNC_MARKER,
        sync_interval=128,
    )
    raw = sink.getvalue()

    assert raw
    assert list(fastavro.block_reader(BytesIO(raw)))
    assert list(fastavro.reader(BytesIO(raw))) == list(make_records(30))


def test_failed_send_checkpoint_and_prefix_verification():
    count = 1000
    sync_interval = 256

    reference = BytesIO()
    fastavro.writer(
        reference,
        SCHEMA,
        make_records(count),
        sync_marker=SYNC_MARKER,
        sync_interval=sync_interval,
    )
    reference.seek(0)
    reference_blocks = list(fastavro.block_reader(reference))
    failed_block = reference_blocks[3]
    failure_offset = failed_block.offset + 43

    source = TrackingSource(count)
    sink = ControlledShortWriteOutput(27, fail_at_offset=failure_offset)

    with pytest.raises(ConnectionError, match="controlled short-write") as exc_info:
        write_resilient_avro(
            sink,
            SCHEMA,
            source,
            sync_marker=SYNC_MARKER,
            sync_interval=sync_interval,
            max_write_size=27,
        )

    checkpoint = exc_info.value.avro_checkpoint
    assert source.iterations == 1
    assert checkpoint.status == "failed"
    assert checkpoint.completed_block_count == 3
    assert checkpoint.last_completed_block.start == reference_blocks[2].offset
    assert checkpoint.active_block.index == 4
    assert checkpoint.active_block.start == failed_block.offset
    assert checkpoint.durable_offset == failure_offset
    assert checkpoint.active_block.durable_end == failure_offset
    assert checkpoint.active_block.valid is False

    verification = verify_avro_prefix(sink, checkpoint)
    assert source.iterations == 1
    assert verification.complete_block_count == 3
    assert verification.checkpoint_match is True
    assert [block.offset for block in verification.blocks if block.valid] == [
        block.offset for block in reference_blocks[:3]
    ]
    assert verification.tail_size == failure_offset - failed_block.offset
    assert verification.reader_error is not None

    verified_prefix = sink.getvalue()[: verification.verified_end]
    prefix_rows = list(fastavro.reader(BytesIO(verified_prefix)))
    expected_prefix_count = sum(block.num_records for block in reference_blocks[:3])
    assert len(prefix_rows) == expected_prefix_count
    assert prefix_rows == list(make_records(expected_prefix_count))

    report = inspect_failed_delivery(sink, checkpoint)
    assert report["checkpoint"]["active_block"]["index"] == 4
    assert report["verification"]["complete_block_count"] == 3


def test_zero_confirmed_write_is_reported_instead_of_silent_truncation():
    class ZeroWriteOutput:
        def write(self, data):
            return 0

        def seekable(self):
            return False

    with pytest.raises(ShortWriteError):
        write_resilient_avro(
            ZeroWriteOutput(),
            SCHEMA,
            make_records(1),
            max_write_size=27,
        )


def test_100000_small_records_use_bounded_memory_and_27_byte_calls(
    tmp_path,
):
    record_count = 100_000
    archive_path = tmp_path / "large-short-write.avro"
    sink = GrantFileOutput(archive_path, grant=27)

    tracemalloc.start()
    try:
        checkpoint = write_resilient_avro(
            sink,
            SCHEMA,
            make_records(record_count),
            sync_marker=SYNC_MARKER,
            sync_interval=1024,
            max_write_size=27,
        )
        _current, peak_memory = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
        sink.close()

    assert checkpoint.status == "complete"
    assert sink.max_request_size <= 27
    assert peak_memory < 512 * 1024
    assert checkpoint.completed_block_count > 100

    digest = hashlib.sha256()
    record_count_read = 0
    first_record = None
    last_record = None

    with archive_path.open("rb") as archive:
        for record in fastavro.reader(archive):
            record_count_read += 1
            if first_record is None:
                first_record = record
            last_record = record
            assert len(record["body"]) < 100
            digest.update(str(record["id"]).encode("ascii"))
            digest.update(record["body"].encode("utf-8"))

    assert record_count_read == record_count
    assert first_record["id"] == 0
    assert last_record["id"] == record_count - 1
    assert digest.hexdigest()
