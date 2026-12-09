import hashlib
import json
import struct

from lsm_engine import LSMEngine
from sstable import TOMBSTONE, BloomFilter, SSTableReader, SSTableWriter, SSTRecord

HIGH_KEY = chr(0x10FFFF)


def _sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(64 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _segment_snapshot(directory):
    return {
        path.name: (_sha256(path), path.stat().st_mtime_ns)
        for path in directory.glob("sst_*.sst")
    }


def _write_legacy_v1_sst(path, records):
    bloom = BloomFilter()
    index = []
    entry_count = 0
    sorted_records = sorted(records)

    with open(path, "wb") as handle:
        for index_position, (key, value) in enumerate(sorted_records):
            if index_position % 16 == 0:
                index.append((key, handle.tell()))
            bloom.add(key)
            key_bytes = key.encode("utf-8")
            value_bytes = value.encode("utf-8")
            handle.write(struct.pack(">H", len(key_bytes)))
            handle.write(key_bytes)
            handle.write(struct.pack(">I", len(value_bytes)))
            handle.write(value_bytes)
            entry_count += 1

        index_offset = handle.tell()
        index_data = json.dumps(index).encode("utf-8")
        handle.write(struct.pack(">I", len(index_data)))
        handle.write(index_data)

        bloom_offset = handle.tell()
        bloom_data = bloom.to_bytes()
        handle.write(struct.pack(">I", len(bloom_data)))
        handle.write(bloom_data)

        handle.write(struct.pack(">Q", index_offset))
        handle.write(struct.pack(">I", len(index_data)))
        handle.write(struct.pack(">I", entry_count))
        handle.write(struct.pack(">Q", bloom_offset))
        handle.write(b"LITEDB01")


def test_literal_marker_is_value_but_explicit_delete_remains_tombstone(tmp_path):
    data_dir = tmp_path / "db"
    data_dir.mkdir()
    engine = LSMEngine(str(data_dir))

    engine.set("collector:status", TOMBSTONE)
    engine.set("ordinary", "visible")
    engine.set("deleted", "before-delete")
    engine.delete("deleted")

    assert engine.get("collector:status") == TOMBSTONE
    assert engine.get("ordinary") == "visible"
    assert engine.get("deleted") is None

    engine.flush()
    assert engine.get("collector:status") == TOMBSTONE
    assert engine.get("deleted") is None

    engine.compact()
    assert engine.get("collector:status") == TOMBSTONE
    assert engine.get("ordinary") == "visible"
    assert engine.get("deleted") is None
    engine.close()

    reopened = LSMEngine(str(data_dir))
    assert reopened.get("collector:status") == TOMBSTONE
    assert reopened.get("ordinary") == "visible"
    assert reopened.get("deleted") is None
    reopened.close()


def test_wal_recovers_literal_marker_before_flush(tmp_path):
    data_dir = tmp_path / "wal-db"
    data_dir.mkdir()
    engine = LSMEngine(str(data_dir))
    engine.set("wal:marker", TOMBSTONE)
    engine.set("wal:normal", "recovered")
    engine.set("wal:deleted", "temporary")
    engine.delete("wal:deleted")
    assert engine.get("wal:marker") == TOMBSTONE
    engine._wal.close()

    reopened = LSMEngine(str(data_dir))
    assert reopened.get("wal:marker") == TOMBSTONE
    assert reopened.get("wal:normal") == "recovered"
    assert reopened.get("wal:deleted") is None
    reopened.close()


def test_500_mixed_legacy_and_new_segments_query_is_read_only(tmp_path):
    data_dir = tmp_path / "mixed-db"
    data_dir.mkdir()

    legacy_paths = []
    for segment in range(4):
        records = [
            (f"legacy:normal:{segment}:{index}", f"普通值-{segment}-{index}")
            for index in range(98)
        ]
        records.append((f"legacy:deleted:{segment}:0", TOMBSTONE))
        records.append((f"legacy:deleted:{segment}:1", TOMBSTONE))
        path = data_dir / f"sst_l0_{segment:06d}.sst"
        _write_legacy_v1_sst(path, records)
        legacy_paths.append(path)

    new_records = [
        SSTRecord("collector:lost-status", TOMBSTONE, deleted=False),
        SSTRecord("v2:marker-text", TOMBSTONE, deleted=False),
    ]
    new_records.extend(
        SSTRecord(f"v2:normal:{index}", f"new-ordinary-{index}") for index in range(96)
    )
    new_records.extend(
        [
            SSTRecord("v2:real-deleted:0", TOMBSTONE, deleted=True),
            SSTRecord("v2:real-deleted:1", TOMBSTONE, deleted=True),
        ]
    )
    new_segment = data_dir / "sst_l0_000004.sst"
    SSTableWriter(str(new_segment)).write_records(sorted(new_records, key=lambda record: record.key))

    assert len(legacy_paths) + 1 == 5
    assert all(path.read_bytes()[-8:] == b"LITEDB01" for path in legacy_paths)
    assert new_segment.read_bytes()[-8:] == b"LITEDB02"

    legacy_reader = SSTableReader(str(legacy_paths[0]))
    legacy_tombstone = legacy_reader.get_record("legacy:deleted:0:0")
    assert legacy_tombstone is not None and legacy_tombstone.deleted is True
    assert legacy_reader.get("legacy:deleted:0:0") == TOMBSTONE

    new_reader = SSTableReader(str(new_segment))
    literal = new_reader.get_record("collector:lost-status")
    assert literal is not None and literal.deleted is False and literal.value == TOMBSTONE
    real_delete = new_reader.get_record("v2:real-deleted:0")
    assert real_delete is not None and real_delete.deleted is True

    before_query = _segment_snapshot(data_dir)
    engine = LSMEngine(str(data_dir))
    assert engine.stats()["l0_sstables"] == 5

    for _ in range(5):
        assert engine.get("collector:lost-status") == TOMBSTONE
        assert engine.get("v2:marker-text") == TOMBSTONE
        assert engine.get("v2:real-deleted:0") is None
        assert engine.get("legacy:deleted:3:1") is None

    assert _segment_snapshot(data_dir) == before_query

    live_rows = dict(engine.scan("", HIGH_KEY))
    assert len(live_rows) == 490
    assert live_rows["collector:lost-status"] == TOMBSTONE
    assert live_rows["v2:marker-text"] == TOMBSTONE
    assert "v2:real-deleted:0" not in live_rows
    assert "legacy:deleted:3:1" not in live_rows
    assert engine.find_by_value_range(TOMBSTONE, TOMBSTONE) == [
        "collector:lost-status",
        "v2:marker-text",
    ]

    engine.set("collector:lost-status", TOMBSTONE)
    engine.set("continued:normal", "继续写入")
    engine.set("continued:delete", "temporary")
    engine.delete("continued:delete")
    engine.set("v2:real-deleted:0", "restored-after-upgrade")
    engine.flush()

    compacted_segments = list(data_dir.glob("sst_*.sst"))
    assert len(compacted_segments) == 1
    assert compacted_segments[0].name.startswith("sst_l1_")

    assert engine.get("collector:lost-status") == TOMBSTONE
    assert engine.get("v2:marker-text") == TOMBSTONE
    assert engine.get("continued:normal") == "继续写入"
    assert engine.get("continued:delete") is None
    assert engine.get("v2:real-deleted:0") == "restored-after-upgrade"
    assert engine.get("v2:real-deleted:1") is None
    assert engine.get("legacy:deleted:0:0") is None
    engine.close()

    reopened = LSMEngine(str(data_dir))
    assert reopened.get("collector:lost-status") == TOMBSTONE
    assert reopened.get("v2:marker-text") == TOMBSTONE
    assert reopened.get("continued:normal") == "继续写入"
    assert reopened.get("continued:delete") is None
    assert reopened.get("v2:real-deleted:0") == "restored-after-upgrade"
    assert len(dict(reopened.scan("", HIGH_KEY))) == 492
    reopened.close()

    second = LSMEngine(str(data_dir))
    second.set("after-reopen:marker", TOMBSTONE)
    second.set("after-reopen:normal", "ok")
    second.set("after-reopen:deleted", "gone")
    second.delete("after-reopen:deleted")
    second.flush()
    second.compact()
    second.close()

    final_engine = LSMEngine(str(data_dir))
    assert final_engine.get("collector:lost-status") == TOMBSTONE
    assert final_engine.get("v2:marker-text") == TOMBSTONE
    assert final_engine.get("after-reopen:marker") == TOMBSTONE
    assert final_engine.get("after-reopen:normal") == "ok"
    assert final_engine.get("after-reopen:deleted") is None
    assert final_engine.get("v2:real-deleted:1") is None
    assert final_engine.get("legacy:deleted:3:0") is None
    assert len(dict(final_engine.scan("", HIGH_KEY))) == 494
    assert set(final_engine.find_by_value_range(TOMBSTONE, TOMBSTONE)) == {
        "collector:lost-status",
        "v2:marker-text",
        "after-reopen:marker",
    }
    final_engine.close()
