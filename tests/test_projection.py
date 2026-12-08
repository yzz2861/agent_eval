"""Tests for bounded, forward-only Avro projection reads."""

import io
import tracemalloc
import zlib

import pytest

import fastavro
from fastavro._read_common import HEADER_SCHEMA
from fastavro._read_py import read_data
from fastavro._write_py import writer
from fastavro.io.binary_decoder import BinaryDecoder
from fastavro.projection import (
    CompressedBlockError,
    ProjectionFormatError,
    ProjectionTruncated,
    read_projection,
)

SYNC_MARKER = b"fixture-avro-001"
SEQ_SCHEMA = {
    "type": "record",
    "name": "Reading",
    "fields": [
        {"name": "seq", "type": "long"},
        {"name": "text", "type": "string"},
    ],
}
SEQ_PROJECTION = {
    "type": "record",
    "name": "Reading",
    "fields": [{"name": "seq", "type": "long"}],
}
# 1_050_000 bytes of highly compressible text (> 1 MiB).
BIG_TEXT = "sample" * 175_000
BUDGET_BYTES = 640 * 1024


class CountingSource(io.BytesIO):
    """Forward-only source that records reads and forbids seeking."""

    def __init__(self, data, grant=None):
        super().__init__(data)
        self.grant = grant
        self.read_bytes = 0
        self.read_calls = 0
        self.seek_calls = 0

    def read(self, n=-1):
        self.read_calls += 1
        if self.grant is not None and n is not None and n >= 0:
            n = min(n, self.grant)
        data = super().read(n)
        self.read_bytes += len(data)
        return data

    def seek(self, *args, **kwargs):
        self.seek_calls += 1
        return super().seek(*args, **kwargs)


def encode_varint(value):
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def encode_zigzag_long(value):
    zigzag = (value << 1) if value >= 0 else ((-value) << 1) - 1
    return encode_varint(zigzag)


def build_avro(records, schema=SEQ_SCHEMA, codec="deflate", sync_interval=512):
    buffer = io.BytesIO()
    writer(
        buffer,
        schema,
        records,
        sync_marker=SYNC_MARKER,
        sync_interval=sync_interval,
        codec=codec,
    )
    return buffer.getvalue()


def parse_first_container_block(raw):
    stream = io.BytesIO(raw)
    decoder = BinaryDecoder(stream)
    named = {"writer": {}, "reader": {}}
    header = read_data(decoder, HEADER_SCHEMA, named, None, {})
    header_end = stream.tell()
    count = decoder.read_long()
    size = decoder.read_long()
    payload = stream.read(size)
    sync = stream.read(16)
    return {
        "header": header,
        "header_end": header_end,
        "count": count,
        "size": size,
        "payload": payload,
        "sync": sync,
        "position": stream.tell(),
    }


def test_projection_returns_only_sequence_number():
    raw = build_avro([{"seq": 5, "text": BIG_TEXT}])
    rows = list(read_projection(io.BytesIO(raw), projection=SEQ_PROJECTION))
    assert rows == [{"seq": 5}]

    rows_via_standard_reader = list(
        fastavro.reader(io.BytesIO(raw), reader_schema=SEQ_PROJECTION)
    )
    assert rows_via_standard_reader == [{"seq": 5}]


def test_fields_convenience_entry():
    raw = build_avro([{"seq": 7, "text": BIG_TEXT}])
    assert list(read_projection(io.BytesIO(raw), fields=["seq"])) == [{"seq": 7}]


def test_projection_extra_python_memory_is_bounded():
    raw = build_avro([{"seq": 5, "text": BIG_TEXT}])
    tracemalloc.start()
    try:
        rows = list(fastavro.reader(io.BytesIO(raw), reader_schema=SEQ_PROJECTION))
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert rows == [{"seq": 5}]
    assert peak <= BUDGET_BYTES, f"projection peak {peak} exceeds {BUDGET_BYTES}"


def test_full_schema_through_same_entry_keeps_text_and_later_sequences():
    records = [
        {"seq": 1, "text": BIG_TEXT},
        {"seq": 2, "text": "second"},
        {"seq": 3, "text": "third"},
    ]
    raw = build_avro(records, sync_interval=120)

    full = list(read_projection(io.BytesIO(raw)))
    assert [row["seq"] for row in full] == [1, 2, 3]
    assert full[0]["text"] == BIG_TEXT
    assert full[1]["text"] == "second"
    assert full[2]["text"] == "third"

    # Selecting the complete schema explicitly through the same entry point.
    explicit_full = list(read_projection(io.BytesIO(raw), projection=SEQ_SCHEMA))
    assert explicit_full[0]["text"] == BIG_TEXT
    assert [row["seq"] for row in explicit_full] == [1, 2, 3]

    # The stock reader with the full schema keeps working.
    stock = list(fastavro.reader(io.BytesIO(raw)))
    assert stock[0]["text"] == BIG_TEXT
    assert [row["seq"] for row in stock] == [1, 2, 3]


def test_single_sequential_pass_over_adjacent_blocks():
    records = [
        {"seq": i, "text": BIG_TEXT if i == 1 else f"payload-{i}" * 8}
        for i in range(1, 6)
    ]
    raw = build_avro(records, sync_interval=120)
    source = CountingSource(raw)

    rows = list(read_projection(source, projection=SEQ_PROJECTION))

    assert [row["seq"] for row in rows] == [1, 2, 3, 4, 5]
    assert source.seek_calls == 0
    assert source.read_bytes == len(raw)


def test_chunked_short_reads_still_project_correctly():
    records = [
        {"seq": i, "text": BIG_TEXT if i == 1 else f"payload-{i}" * 8}
        for i in range(1, 4)
    ]
    raw = build_avro(records, sync_interval=120)
    source = CountingSource(raw, grant=7)

    rows = list(read_projection(source, projection=SEQ_PROJECTION))

    assert [row["seq"] for row in rows] == [1, 2, 3]
    assert source.seek_calls == 0
    assert source.read_bytes == len(raw)


def test_corrupt_skipped_length_reports_precise_status_null_codec():
    raw = build_avro(
        [{"seq": 5, "text": "x" * 1000}],
        codec="null",
        sync_interval=100_000,
    )
    corrupted = bytearray(raw)
    header_sync = corrupted.find(SYNC_MARKER)
    frame_start = header_sync + 16
    assert corrupted[frame_start] == encode_zigzag_long(1)[0]  # zigzag count
    offset = frame_start + 1
    shift = 0
    size = 0
    while True:
        byte = corrupted[offset]
        offset += 1
        size |= (byte & 0x7F) << shift
        shift += 7
        if not (byte & 0x80):
            break
    payload_start = offset
    assert corrupted[payload_start] == 0x0A  # zigzag(5)
    length_pos = payload_start + 1
    # zigzag(1000) == 2000 -> D0 0F (two bytes)
    assert bytes(corrupted[length_pos : length_pos + 2]) == encode_zigzag_long(1000)
    # Claim 8000 bytes instead of the 1000 present, same varint width.
    corrupted[length_pos : length_pos + 2] = encode_zigzag_long(8000)

    with pytest.raises(ProjectionTruncated):
        list(read_projection(io.BytesIO(bytes(corrupted)), projection=SEQ_PROJECTION))


def test_corrupt_skipped_length_reports_precise_status_deflate():
    raw = build_avro([{"seq": 1, "text": BIG_TEXT}], sync_interval=100_000)
    block = parse_first_container_block(raw)
    decompressor = zlib.decompressobj(-zlib.MAX_WBITS)
    decoded = decompressor.decompress(block["payload"]) + decompressor.flush()

    original_length_varint = encode_zigzag_long(len(BIG_TEXT))
    assert decoded[0] == 0x02  # zigzag(1) for seq=1
    assert decoded[1 : 1 + len(original_length_varint)] == original_length_varint

    oversized_length_varint = encode_zigzag_long(2_000_000)
    corrupted_decoded = (
        decoded[:1]
        + oversized_length_varint
        + decoded[1 + len(original_length_varint) :]
    )
    compressor = zlib.compressobj(6, zlib.DEFLATED, -zlib.MAX_WBITS)
    corrupted_payload = compressor.compress(corrupted_decoded) + compressor.flush()
    rebuilt = (
        raw[: block["header_end"]]
        + encode_zigzag_long(block["count"])
        + encode_zigzag_long(len(corrupted_payload))
        + corrupted_payload
        + SYNC_MARKER
    )

    with pytest.raises(ProjectionTruncated):
        list(read_projection(io.BytesIO(rebuilt), projection=SEQ_PROJECTION))


def test_corrupt_compressed_block_raises_integrity_error():
    raw = build_avro([{"seq": 5, "text": BIG_TEXT}], sync_interval=100_000)
    block = parse_first_container_block(raw)
    corrupted = bytearray(raw)
    frame_prefix = (
        block["header_end"]
        + len(encode_varint(block["count"]))
        + len(encode_varint(block["size"]))
    )
    corrupted[frame_prefix + 3] ^= 0xFF

    with pytest.raises(
        (CompressedBlockError, zlib.error, EOFError, ProjectionFormatError)
    ):
        list(read_projection(io.BytesIO(bytes(corrupted)), projection=SEQ_PROJECTION))

    with pytest.raises(
        (CompressedBlockError, zlib.error, EOFError, ProjectionFormatError)
    ):
        list(
            fastavro.reader(io.BytesIO(bytes(corrupted)), reader_schema=SEQ_PROJECTION)
        )


def test_damaged_block_keeps_legal_adjacent_block_readable():
    bad_raw = build_avro([{"seq": 7, "text": BIG_TEXT}], sync_interval=100_000)
    bad_block = parse_first_container_block(bad_raw)
    bad_frame = bytearray(bad_raw[bad_block["header_end"] :])
    frame_prefix = len(encode_varint(bad_block["count"])) + len(
        encode_varint(bad_block["size"])
    )
    bad_frame[frame_prefix + 3] ^= 0xFF

    good_raw = build_avro([{"seq": 9, "text": "after"}], sync_interval=100_000)
    good_block = parse_first_container_block(good_raw)
    good_frame = good_raw[good_block["header_end"] :]

    combined = bad_raw[: bad_block["header_end"]] + bytes(bad_frame) + good_frame

    blocks = list(
        read_projection(io.BytesIO(combined), projection=SEQ_PROJECTION).blocks()
    )
    assert len(blocks) == 2
    assert blocks[0].status == "error"
    assert blocks[0].error is not None
    assert blocks[1].status == "ok"
    assert blocks[1].sync_valid is True
    assert [row["seq"] for row in blocks[1].records] == [9]

    with pytest.raises(Exception):
        list(read_projection(io.BytesIO(combined), projection=SEQ_PROJECTION))


def test_null_codec_projection_is_bounded_and_correct():
    records = [{"seq": i, "text": f"text-{i}" * 100} for i in range(1, 5)]
    raw = build_avro(records, codec="null", sync_interval=10_000)
    rows = list(read_projection(io.BytesIO(raw), projection=SEQ_PROJECTION))
    assert [row["seq"] for row in rows] == [1, 2, 3, 4]
