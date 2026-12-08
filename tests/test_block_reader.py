import tracemalloc
from io import BytesIO

import pytest

import fastavro
from tempfile import NamedTemporaryFile
from zlib_ng import zlib_ng

from .conftest import is_testing_cython_modules

schema = {
    "type": "record",
    "name": "test_block_iteration",
    "fields": [
        {"name": "nullable_str", "type": ["string", "null"]},
        {"name": "str_field", "type": "string"},
        {"name": "int_field", "type": "int"},
    ],
}


def make_records(num_records=2000):
    return [
        {
            "nullable_str": None if i % 3 == 0 else f"{i}-{i}",
            "str_field": f"{i} {i} {i}",
            "int_field": i * 10,
        }
        for i in range(num_records)
    ]


def make_blocks(num_records=2000, codec="null", write_to_disk=False):
    records = make_records(num_records)

    new_file = NamedTemporaryFile() if write_to_disk else BytesIO()
    fastavro.writer(new_file, schema, records, codec=codec)
    bytes = new_file.tell()

    new_file.seek(0)
    block_reader = fastavro.block_reader(new_file, schema)

    blocks = list(block_reader)

    new_file.close()

    return blocks, records, bytes


def check_block(block, num_bytes, num_records, records, codec, offset=None, size=None):
    block_records = list(block)

    assert len(block_records) == num_records
    assert block.codec == codec
    assert block.reader_schema == schema
    assert block.writer_schema == schema
    # TODO: Probably shouldn't be checking the offset and size. An update to an underlying library
    # which causes these values to change is not our responsibility and is not a concern of ours
    # (as long as the new version is compatible with old versions which is also not our responsibility)
    if offset is not None:
        assert block.offset == offset
    if size is not None:
        assert block.size == size
    assert block_records == records


def check_round_trip(write_to_disk):
    blocks, records, bytes = make_blocks(write_to_disk=write_to_disk)

    assert bytes == 46007

    check_block(blocks[0], 16004, 811, records[:811], "null", 247, 16025)
    check_block(blocks[1], 16016, 656, records[811 : 811 + 656], "null", 16272, 16037)
    check_block(blocks[2], 13677, 533, records[811 + 656 :], "null", 32309, 13698)


def check_round_trip_deflated(write_to_disk):
    blocks, records, bytes = make_blocks(codec="deflate", write_to_disk=write_to_disk)

    check_block(blocks[0], 16004, 811, records[:811], "deflate")
    check_block(blocks[1], 16016, 656, records[811 : 811 + 656], "deflate")
    check_block(blocks[2], 13677, 533, records[811 + 656 :], "deflate")


def test_block_iteration_disk():
    check_round_trip(write_to_disk=True)


def test_block_iteration_memory():
    check_round_trip(write_to_disk=False)


def test_block_iteration_deflated_disk():
    check_round_trip_deflated(write_to_disk=True)


def test_block_iteration_deflated_memory():
    check_round_trip_deflated(write_to_disk=False)


@pytest.mark.skipif(
    is_testing_cython_modules(),
    reason="difficult to monkeypatch builtins on cython compiled code",
)
def test_block_iteration_deflated_disk_with_zlibng(monkeypatch):
    monkeypatch.setattr(fastavro._write_py, "zlib", zlib_ng)
    monkeypatch.setattr(fastavro._read_py, "zlib", zlib_ng)

    check_round_trip_deflated(write_to_disk=True)


@pytest.mark.skipif(
    is_testing_cython_modules(),
    reason="difficult to monkeypatch builtins on cython compiled code",
)
def test_block_iteration_deflated_memory_with_zlibng(monkeypatch):
    monkeypatch.setattr(fastavro._write_py, "zlib", zlib_ng)
    monkeypatch.setattr(fastavro._read_py, "zlib", zlib_ng)

    check_round_trip_deflated(write_to_disk=False)


PREFIX_SCHEMA = {
    "type": "record",
    "name": "sensor_block_prefix",
    "fields": [
        {"name": "seq", "type": "long"},
        {"name": "reading", "type": "bytes"},
    ],
}
PREFIX_SYNC_MARKER = b"sensor-sync-0001"
TRUNCATED_TAIL_BYTES = 5
LARGE_FIRST_BLOCK_BYTES = 2 * 1024 * 1024
EXTRA_PYTHON_MEMORY_BUDGET = 768 * 1024


class SequentialInput:
    def __init__(self, data):
        self._buffer = BytesIO(data)
        self.open_count = 1
        self.read_count = 0
        self.seek_count = 0

    def read(self, size=-1):
        self.read_count += 1
        return self._buffer.read(size)

    def tell(self):
        return self._buffer.tell()

    def seek(self, offset, whence=0):
        self.seek_count += 1
        return self._buffer.seek(offset, whence)

    def seekable(self):
        return True

    def close(self):
        self._buffer.close()


def make_four_then_one_records(first_payload_size=0):
    prefix_records = []
    for seq in range(1, 5):
        if first_payload_size:
            reading = bytes([seq]) * first_payload_size
        else:
            reading = f"sensor-{seq}".encode()
        prefix_records.append({"seq": seq, "reading": reading})

    tail_record = {"seq": 5, "reading": b"sensor-5"}
    return prefix_records, tail_record


def build_four_then_one_avro(prefix_records, tail_record):
    output = BytesIO()
    writer = fastavro.write.Writer(
        output,
        PREFIX_SCHEMA,
        codec="null",
        sync_marker=PREFIX_SYNC_MARKER,
        sync_interval=10**12,
    )

    for record in prefix_records:
        writer.write(record)
    writer.dump()

    writer.write(tail_record)
    writer.dump()
    writer.flush()
    return output.getvalue()


def collect_sync_failure(iterator):
    delivered = []
    with pytest.raises(ValueError, match="expected sync marker not found"):
        for item in iterator:
            delivered.append(item)
    return delivered


def test_record_and_block_readers_agree_on_confirmed_prefix():
    prefix_records, tail_record = make_four_then_one_records()
    complete = build_four_then_one_avro(prefix_records, tail_record)
    truncated = complete[:-TRUNCATED_TAIL_BYTES]

    record_prefix = collect_sync_failure(
        fastavro.reader(BytesIO(truncated), PREFIX_SCHEMA)
    )

    blocks = collect_sync_failure(
        fastavro.block_reader(BytesIO(truncated), PREFIX_SCHEMA)
    )
    block_prefix = [record for block in blocks for record in block]

    assert record_prefix == prefix_records
    assert block_prefix == prefix_records
    assert len(blocks) == 1
    assert blocks[0].num_records == 4
    assert list(blocks[0]) == prefix_records


def test_repaired_tail_is_verified_at_original_block_offset(tmp_path):
    prefix_records, tail_record = make_four_then_one_records()
    complete = build_four_then_one_avro(prefix_records, tail_record)
    truncated = complete[:-TRUNCATED_TAIL_BYTES]
    avro_path = tmp_path / "sensor-four-then-one.avro"
    avro_path.write_bytes(truncated)

    with avro_path.open("r+b") as sequential_input:
        blocks = collect_sync_failure(
            fastavro.block_reader(sequential_input, PREFIX_SCHEMA)
        )
        confirmed_block = blocks[0]
        tail_offset = confirmed_block.offset + confirmed_block.size

        assert [record for block in blocks for record in block] == prefix_records

        sequential_input.write(complete[-TRUNCATED_TAIL_BYTES:])
        sequential_input.seek(0)

        repaired_blocks = list(fastavro.block_reader(sequential_input, PREFIX_SCHEMA))
        assert [block.num_records for block in repaired_blocks] == [4, 1]
        assert repaired_blocks[1].offset == tail_offset
        assert list(repaired_blocks[1]) == [tail_record]

        sequential_input.seek(0)
        repaired_records = list(fastavro.reader(sequential_input, PREFIX_SCHEMA))
        assert repaired_records == prefix_records + [tail_record]


def test_large_first_confirmed_record_stays_within_memory_budget():
    first_record_payload_size = LARGE_FIRST_BLOCK_BYTES // 4
    prefix_records, tail_record = make_four_then_one_records(first_record_payload_size)
    complete = build_four_then_one_avro(prefix_records, tail_record)
    sequential_input = SequentialInput(complete)

    if tracemalloc.is_tracing():
        tracemalloc.stop()
    tracemalloc.start(25)
    try:
        sensor_reader = fastavro.reader(sequential_input, PREFIX_SCHEMA)
        first_record = next(sensor_reader)
        _, peak_memory = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()

    assert first_record == prefix_records[0]
    assert sequential_input.open_count == 1
    assert peak_memory < EXTRA_PYTHON_MEMORY_BUDGET
