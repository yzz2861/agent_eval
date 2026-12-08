import hashlib
import os
from io import BytesIO

from fastavro._read_py import reader as pure_reader
from fastavro._write_py import writer as pure_writer
from fastavro.archive import (
    HISTORY_READ_LIMIT,
    VersionedArchive,
    digest_bytes,
    read_legacy_prefix,
    scan_legacy_prefix,
)

SIMPLE_SCHEMA = {
    "type": "record",
    "name": "Reading",
    "fields": [
        {"name": "i", "type": "long"},
        {"name": "payload", "type": "bytes"},
    ],
}

EVOLVED_SCHEMA = {
    "type": "record",
    "name": "Reading",
    "fields": [
        {"name": "i", "type": "long"},
        {"name": "payload", "type": "bytes"},
        {"name": "origin", "type": "string", "default": "unknown"},
    ],
}

SYNC_MARKER = b"fixture-avro-001"


def _make_simple_container() -> bytes:
    buffer = BytesIO()
    records = (
        {"i": index, "payload": bytes([index % 251]) * 128} for index in range(2)
    )
    pure_writer(
        buffer,
        SIMPLE_SCHEMA,
        records,
        sync_marker=SYNC_MARKER,
        sync_interval=512,
    )
    return buffer.getvalue()


def test_schema_contract_appends_version_generation_and_preserves_origin():
    archive = BytesIO(_make_simple_container())
    archive.seek(0, os.SEEK_END)

    pure_writer(
        archive,
        EVOLVED_SCHEMA,
        [{"i": 99, "payload": b"x", "origin": "roof"}],
        sync_interval=512,
    )

    archive.seek(0)
    rows = list(pure_reader(archive, reader_schema=EVOLVED_SCHEMA))

    assert [row["i"] for row in rows] == [0, 1, 99]
    assert rows[0]["origin"] == "unknown"
    assert rows[1]["origin"] == "unknown"
    assert rows[-1]["origin"] == "roof"


def test_versioned_archive_roundtrip_sequence_origin_and_legacy_prefix(tmp_path):
    path = tmp_path / "samples.avro"
    legacy_schema = {
        "type": "record",
        "name": "LegacySample",
        "fields": [{"name": "id", "type": "long"}, {"name": "note", "type": "string"}],
    }
    legacy_records = [{"id": index, "note": f"old-{index}"} for index in range(3)]
    with path.open("wb") as stream:
        pure_writer(
            stream,
            legacy_schema,
            legacy_records,
            sync_marker=b"legacy-sync-0001",
            sync_interval=1024,
        )

    legacy_bytes = path.read_bytes()
    origins = ["north", "south", "east", "west", "north", "south", "east", "west"]
    batch = [
        {"sample_id": index, "value": index, "origin": origins[index]}
        for index in range(8)
    ]

    archive = VersionedArchive(path)
    result = archive.append_batch(batch, batch_id="batch-001")

    assert result.committed is True
    assert result.status == "committed"
    assert result.visible is True
    assert result.sequence_values == [4, 5, 6, 7, 8, 9, 10, 11]
    assert result.origins == origins
    assert path.read_bytes()[: len(legacy_bytes)] == legacy_bytes

    reread = VersionedArchive(path).read()
    assert len(reread.entries) == 11
    assert [
        (entry.sequence, entry.origin, entry.source) for entry in reread.entries[:3]
    ] == [
        (1, None, "legacy"),
        (2, None, "legacy"),
        (3, None, "legacy"),
    ]
    assert [
        (entry.sequence, entry.origin, entry.batch_id) for entry in reread.entries[3:]
    ] == [(4 + index, origins[index], "batch-001") for index in range(8)]

    assert read_legacy_prefix(path) == legacy_records

    replay = VersionedArchive(path).append_batch(batch, batch_id="batch-001")
    assert replay.committed is True
    assert replay.status == "replayed"
    assert replay.sequence_values == [4, 5, 6, 7, 8, 9, 10, 11]
    assert len(VersionedArchive(path).read().entries) == 11

    conflict = VersionedArchive(path).append_batch(batch[:1], batch_id="batch-001")
    assert conflict.committed is False
    assert conflict.status == "conflict"
    assert conflict.reason


def _prepare_interrupted_batch(
    archive: VersionedArchive,
    batch_id: str,
    records,
    *,
    partial: int | None = None,
    write_segment: bool = True,
):
    plan, encoded_records, _, _ = archive._prepare_records(records, None, None)
    state = archive._replay_journal()
    end = state["committed_end"] or plan["base"]["prefix_size"]
    sync_marker = hashlib.sha256(
        f"fastavro-archive:{batch_id}".encode("utf-8")
    ).digest()[:16]
    buffer = BytesIO()
    pure_writer(
        buffer,
        plan["schema"],
        encoded_records,
        sync_marker=sync_marker,
        sync_interval=1024,
    )
    segment = buffer.getvalue()
    event = {
        **plan,
        "type": "prepared",
        "version": 1,
        "batch_id": batch_id,
        "generation": len(state["committed"]) + 1,
        "offset": end,
        "length": len(segment),
        "segment_sha256": digest_bytes(segment),
    }
    archive._append_journal(event)

    if write_segment:
        with archive.path.open("r+b") as stream:
            stream.seek(end)
            stream.write(segment[:partial] if partial is not None else segment)
            stream.flush()
            os.fsync(stream.fileno())

    return segment


def test_interrupted_batch_retry_has_stable_sequence_origin_and_visibility(tmp_path):
    path = tmp_path / "recovery.avro"
    legacy_schema = {
        "type": "record",
        "name": "Old",
        "fields": [{"name": "id", "type": "long"}],
    }
    with path.open("wb") as stream:
        pure_writer(
            stream,
            legacy_schema,
            [{"id": index} for index in range(3)],
            sync_marker=b"legacy-sync-0001",
        )

    origins = ["a", "b", "c", "d", "e", "f", "g", "h"]
    batch = [{"value": index, "origin": origins[index]} for index in range(8)]

    missing_archive = VersionedArchive(path)
    _prepare_interrupted_batch(
        missing_archive, "missing-segment", batch, write_segment=False
    )
    missing_retry = VersionedArchive(path).append_batch(
        batch, batch_id="missing-segment"
    )
    assert missing_retry.committed is True
    assert missing_retry.sequence_values == list(range(4, 12))

    _prepare_interrupted_batch(
        VersionedArchive(path), "partial-segment", batch, partial=23
    )
    partial_retry = VersionedArchive(path).append_batch(
        batch, batch_id="partial-segment"
    )
    assert partial_retry.committed is True
    assert partial_retry.sequence_values == list(range(12, 20))

    _prepare_interrupted_batch(VersionedArchive(path), "full-segment", batch)
    full_retry = VersionedArchive(path).append_batch(batch, batch_id="full-segment")
    assert full_retry.committed is True
    assert full_retry.status == "replayed"
    assert full_retry.sequence_values == list(range(20, 28))

    result = VersionedArchive(path).read()
    assert len(result.entries) == 27
    assert [entry.sequence for entry in result.entries[-24:]] == list(range(4, 28))
    assert [entry.origin for entry in result.entries[-8:]] == origins
    assert all(entry.visible for entry in result.entries if entry.batch_id)


def test_64_mib_legacy_preparation_reads_at_most_256_kib(tmp_path):
    path = tmp_path / "legacy-64mib.avro"
    schema = {
        "type": "record",
        "name": "LargeLegacy",
        "fields": [
            {"name": "id", "type": "long"},
            {"name": "payload", "type": "bytes"},
        ],
    }
    payload = b"0123456789abcdef" * 4096
    record_count = 1024
    with path.open("wb") as stream:
        pure_writer(
            stream,
            schema,
            ({"id": index, "payload": payload} for index in range(record_count)),
            sync_marker=b"legacy64sync0001",
            sync_interval=16 * 1024,
        )

    legacy_size = path.stat().st_size
    info = scan_legacy_prefix(path, read_limit=HISTORY_READ_LIMIT)
    assert info.prefix_size == legacy_size
    assert info.record_count == record_count
    assert info.bytes_read <= HISTORY_READ_LIMIT

    batch = [
        {"sample_id": index, "origin": f"source-{index % 4}", "note": f"new-{index}"}
        for index in range(8)
    ]
    result = VersionedArchive(path).append_batch(batch, batch_id="batch-of-eight")
    assert result.committed is True
    assert result.sequence_values == list(range(record_count + 1, record_count + 9))
    assert result.history_bytes_read <= HISTORY_READ_LIMIT

    restart_status = VersionedArchive(path).status()
    assert restart_status["legacy_prefix_size"] == legacy_size
    assert restart_status["history_bytes_read"] <= HISTORY_READ_LIMIT
    assert restart_status["committed_batches"] == ["batch-of-eight"]
