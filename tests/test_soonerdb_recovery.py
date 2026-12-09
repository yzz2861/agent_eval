import hashlib
from pathlib import Path

import pytest

from soonerdb import SoonerDB
from soonerdb.sstable import IndexNotReady


def _stop(db):
    db._merge_daemon.kill()
    db._merge_daemon.join()


def _create_database(tmpdir):
    db = SoonerDB(tmpdir, memtable_items_limit=20)
    for index in range(20):
        db.set(f'key-{index:04d}', f'value-{index:04d}')
    _stop(db)
    return list(Path(tmpdir).glob('sst_*.dat'))


class TestDatabaseSegmentRecovery:

    def test_reopen_recovers_missing_index(self, tmpdir):
        segments = _create_database(tmpdir)
        assert len(segments) == 1
        data = segments[0]
        data_before = hashlib.sha256(data.read_bytes()).hexdigest()

        index_path = data.with_name(data.name + '.index')
        meta_path = index_path.with_name(index_path.name + '.meta')
        index_path.unlink()
        meta_path.unlink()

        db = SoonerDB(tmpdir, memtable_items_limit=20)
        try:
            assert db.is_healthy()
            assert db.is_readable()
            assert db.get('key-0010') == 'value-0010'
            assert db.get('missing', 'default') == 'default'
            assert hashlib.sha256(data.read_bytes()).hexdigest() == data_before
        finally:
            _stop(db)

    def test_pending_segment_is_distinct_from_missing_key(self, tmpdir, monkeypatch):
        segments = _create_database(tmpdir)
        data = segments[0]
        index_path = data.with_name(data.name + '.index')
        meta_path = index_path.with_name(index_path.name + '.meta')
        index_path.unlink()
        meta_path.unlink()

        from soonerdb import sstable as sstable_module

        original = sstable_module.read_pairs

        def interrupted(read_fn):
            for index, item in enumerate(original(read_fn)):
                if index == 5:
                    raise RuntimeError('simulated interruption')
                yield item

        monkeypatch.setattr(sstable_module, 'read_pairs', interrupted)
        db = SoonerDB(tmpdir, memtable_items_limit=20)
        monkeypatch.setattr(sstable_module, 'read_pairs', original)
        try:
            assert not db.is_healthy()
            assert db.is_readable()
            assert len(db.pending_segments) == 1
            with pytest.raises(IndexNotReady):
                db.get('key-0010')
        finally:
            _stop(db)

        db = SoonerDB(tmpdir, memtable_items_limit=20)
        try:
            assert db.is_healthy()
            assert db.get('key-0010') == 'value-0010'
        finally:
            _stop(db)
