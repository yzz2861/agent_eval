import io
import tracemalloc
import zlib

import pytest

import fastavro

WINDOW = 64 * 1024
FIRST_RECORD_PEAK_LIMIT = 768 * 1024
RECORD_BODY_SIZE = 4 * 1024
NUM_RECORDS = 512

SCHEMA = {
    "type": "record",
    "name": "windowed_block_doc",
    "fields": [{"name": "body", "type": "string"}],
}

BLOCK_SIZES = {
    "large": 1024 * 1024,
    "small": 64 * 1024,
}


def sample_records():
    padding = "x" * (RECORD_BODY_SIZE - 4)
    return [
        {"body": f"{index:04d}" + padding}
        for index in range(NUM_RECORDS)
    ]


class ForwardOnlyStream:
    """A stream without seek/tell to prove the read is single-pass."""

    def __init__(self, data):
        self._data = data
        self._position = 0
        self.read_calls = 0

    def read(self, size=-1):
        self.read_calls += 1
        if size is None or size < 0:
            chunk = self._data[self._position :]
            self._position = len(self._data)
            return chunk
        chunk = self._data[self._position : self._position + size]
        self._position += len(chunk)
        return chunk


def write_avro(sync_interval, codec):
    fo = io.BytesIO()
    fastavro.writer(
        fo,
        SCHEMA,
        sample_records(),
        codec=codec,
        sync_interval=sync_interval,
    )
    fo.seek(0)
    return fo


@pytest.mark.parametrize("codec", ["null", "deflate"])
@pytest.mark.parametrize("block_size", list(BLOCK_SIZES.values()), ids=list(BLOCK_SIZES))
def test_first_record_peak_is_window_bounded(codec, block_size):
    fo = write_avro(block_size, codec)

    tracemalloc.start()
    current_before, _ = tracemalloc.get_traced_memory()
    reader = fastavro.block_reader(fo, window=WINDOW)
    first_block = next(iter(reader))
    first_record = next(iter(first_block))
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    assert first_record == sample_records()[0]
    assert peak - current_before < FIRST_RECORD_PEAK_LIMIT


@pytest.mark.parametrize("codec", ["null", "deflate"])
@pytest.mark.parametrize("block_size", list(BLOCK_SIZES.values()), ids=list(BLOCK_SIZES))
def test_full_read_preserves_order_and_block_ranges(codec, block_size):
    fo = write_avro(block_size, codec)
    reader = fastavro.block_reader(fo, window=WINDOW)

    records = []
    ranges = []
    previous_end = None
    for block in reader:
        block_records = list(block)
        records.extend(block_records)
        assert block.offset is not None
        assert block.size is not None
        ranges.append((block.offset, block.size))
        if previous_end is not None:
            assert block.offset == previous_end
        previous_end = block.offset + block.size

    assert records == sample_records()
    assert ranges
    assert all(size > 0 for _, size in ranges)


@pytest.mark.parametrize("codec", ["null", "deflate"])
@pytest.mark.parametrize("block_size", list(BLOCK_SIZES.values()), ids=list(BLOCK_SIZES))
def test_reader_window_streams_records_in_order(codec, block_size):
    stream = ForwardOnlyStream(write_avro(block_size, codec).getvalue())
    records = list(fastavro.reader(stream, window=WINDOW))
    assert records == sample_records()


@pytest.mark.parametrize("codec", ["null", "deflate"])
def test_missing_block_tail_is_not_complete(codec):
    data = write_avro(BLOCK_SIZES["large"], codec).getvalue()
    truncated = data[:-16]

    reader = fastavro.block_reader(io.BytesIO(truncated), window=WINDOW)
    first_block = next(iter(reader))
    list(first_block)
    final_block = next(iter(reader))

    with pytest.raises(ValueError, match="sync marker"):
        list(final_block)


@pytest.mark.parametrize("codec", ["null", "deflate"])
def test_corrupted_block_tail_is_rejected(codec):
    data = write_avro(BLOCK_SIZES["large"], codec).getvalue()
    corrupted = data[:-16] + b"z" * 16

    reader = fastavro.block_reader(io.BytesIO(corrupted), window=WINDOW)
    first_block = next(iter(reader))
    list(first_block)
    final_block = next(iter(reader))

    with pytest.raises(ValueError, match="sync marker"):
        list(final_block)


def test_windowed_block_must_be_consumed_before_advancing():
    fo = write_avro(BLOCK_SIZES["small"], "deflate")
    reader = fastavro.block_reader(fo, window=WINDOW)
    first_block = next(iter(reader))
    next(iter(first_block))

    with pytest.raises(RuntimeError, match="fully consumed"):
        next(iter(reader))


def test_windowed_block_cannot_be_iterated_twice():
    fo = write_avro(BLOCK_SIZES["small"], "deflate")
    reader = fastavro.block_reader(fo, window=WINDOW)
    block = next(iter(reader))
    list(block)

    with pytest.raises(RuntimeError, match="iterated over once"):
        iter(block)


@pytest.mark.parametrize("codec", ["null", "deflate"])
def test_truncated_block_body_is_rejected(codec):
    data = write_avro(BLOCK_SIZES["large"], codec).getvalue()
    reference = fastavro.block_reader(io.BytesIO(data))
    block_start = reference.decoder.fo.tell()

    decoder = fastavro.io.binary_decoder.BinaryDecoder(io.BytesIO(data))
    decoder.fo.seek(block_start)
    decoder.read_long()
    declared_size = decoder.read_long()
    body_start = decoder.fo.tell()

    shortened = declared_size // 2
    size_buffer = io.BytesIO()
    fastavro.io.binary_encoder.BinaryEncoder(size_buffer).write_long(
        shortened
    )
    prefix = data[: block_start]
    size_bytes = size_buffer.getvalue()
    rebuilt = (
        prefix[: -len(size_bytes)]
        + size_bytes
        + data[body_start : body_start + shortened]
    )

    reader = fastavro.block_reader(io.BytesIO(rebuilt), window=WINDOW)
    block = next(iter(reader))
    with pytest.raises((EOFError, ValueError, zlib.error)):
        list(block)
