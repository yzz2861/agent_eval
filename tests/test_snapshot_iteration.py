"""Snapshot semantics for long-lived scan iterators versus compaction.

A scan captures a fixed generation: the SSTables visible when it starts are
pinned and stay readable even after a background compaction merges them
away. Readers opened afterwards see the new generation. Reclamation of the
old files never waits for the old readers to drain -- only the tables the
outstanding iterator actually pins are retained.
"""

from pathlib import Path

from lsm.engine import LSMTree


def _seed_two_segments(db: LSMTree, count: int = 300) -> list[bytes]:
    keys = [f"key-{i:04d}".encode() for i in range(count)]
    for key in keys:
        db.put(key, b"v1")
    db.flush()
    for key in keys:
        db.put(key, b"v2")
    db.flush()
    return keys


def test_old_iterator_reads_its_fixed_view_after_compaction(tmp_path: Path):
    with LSMTree(tmp_path, memtable_max_bytes=1 << 30, compaction_threshold=1000) as db:
        keys = _seed_two_segments(db)
        assert len(db.manifest.sstables) == 2

        snapshot = db.scan()
        first_key, _ = next(snapshot)  # read the first entry, then compact
        assert first_key == keys[0]

        merged_name = db.compact()
        assert merged_name is not None
        assert db.manifest.sstables == [merged_name]

        # The superseded tables stay alive for the in-flight iterator...
        assert len(db._retired_tables) == 2

        remaining = list(snapshot)
        seen = [first_key] + [key for key, _ in remaining]
        assert seen == keys


def test_new_reader_sees_compacted_generation(tmp_path: Path):
    with LSMTree(tmp_path, memtable_max_bytes=1 << 30, compaction_threshold=1000) as db:
        keys = _seed_two_segments(db)
        old_iterator = db.scan()
        next(old_iterator)

        db.compact()
        assert len(db.manifest.sstables) == 1

        fresh = list(db.scan())
        assert [key for key, _ in fresh] == keys


def test_compaction_does_not_wait_for_old_reader_to_drain(tmp_path: Path):
    with LSMTree(tmp_path, memtable_max_bytes=1 << 30, compaction_threshold=1000) as db:
        _seed_two_segments(db)
        old_names = list(db.manifest.sstables)
        assert len(old_names) == 2

        iterator = db.scan()
        next(iterator)  # parked on the first record, like the background job

        merged_name = db.compact()  # must return promptly, never block
        assert db.manifest.sstables == [merged_name]
        # Only the two tables this reader's snapshot needs are retained.
        assert set(db._retired_tables) == set(old_names)
        assert all(not table.closed for table in db._retired_tables.values())

        iterator.close()
        assert db._retired_tables == {}
        on_disk = {path.name for path in tmp_path.glob("*.sst")}
        assert on_disk == {merged_name}


def test_reclaimable_tables_are_closed_as_soon_as_reader_finishes(tmp_path: Path):
    with LSMTree(tmp_path, memtable_max_bytes=1 << 30, compaction_threshold=1000) as db:
        _seed_two_segments(db)
        old_names = list(db.manifest.sstables)

        iterator = db.scan()
        next(iterator)
        db.compact()
        assert set(db._retired_tables) == set(old_names)

        list(iterator)  # natural exhaustion runs the generator's finally
        assert db._retired_tables == {}
        for name in old_names:
            assert not (tmp_path / name).exists()


def test_three_hundred_key_snapshot_retains_only_two_segments(tmp_path: Path):
    with LSMTree(tmp_path, memtable_max_bytes=1 << 30, compaction_threshold=1000) as db:
        keys = _seed_two_segments(db, count=300)
        iterator = db.scan()
        first_key, _ = next(iterator)
        assert first_key == keys[0]

        db.compact()
        assert len(db._retired_tables) == 2  # exactly the old read's two segments
        assert len(db.manifest.sstables) == 1

        seen = [first_key] + [key for key, _ in iterator]
        assert seen == keys
        iterator.close()
        assert db._retired_tables == {}
