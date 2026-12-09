import tracemalloc
from pathlib import Path

import pytest

from soonerdb.io import write_pair
from soonerdb.sstable import (
    IndexNotReady,
    SSTable,
    SSTableRecoveryError,
)


def _write_data(path, records):
    with open(path, 'wb') as data_file:
        for key, value in records:
            write_pair(data_file.write, key, value)


def _records(count=950, key_size=50, value_size=337):
    records = []
    for index in range(count):
        key = f'key-{index:04d}-' + 'k' * (key_size - 10)
        value = f'value-{index:04d}-' + 'v' * value_size
        records.append((key, value))
    return records


class TestIndexRecovery:

    def test_missing_index_is_rebuilt_from_data(self, tmpdir):
        records = _records(count=20, key_size=10, value_size=10)
        path = Path(tmpdir / 'sst_test.dat')
        _write_data(path, records)

        table = SSTable(path)

        assert table.is_healthy()
        assert table.is_readable()
        assert table.index_path.exists()
        assert len(table.search_index) == len(records)
        assert table.get(records[7][0]) == records[7][1]
        assert table.get('missing', None) is None

    def test_healthy_reopen_does_not_touch_files(self, tmpdir):
        records = _records(count=20, key_size=10, value_size=10)
        path = Path(tmpdir / 'sst_test.dat')
        _write_data(path, records)
        table = SSTable(path)

        data_before = path.read_bytes()
        index_before = table.index_path.read_bytes()
        data_mtime = path.stat().st_mtime_ns
        index_mtime = table.index_path.stat().st_mtime_ns

        reopened = SSTable(path)

        assert reopened.is_healthy()
        assert path.read_bytes() == data_before
        assert reopened.index_path.read_bytes() == index_before
        assert path.stat().st_mtime_ns == data_mtime
        assert reopened.index_path.stat().st_mtime_ns == index_mtime

    def test_recovered_index_matches_original_layout(self, tmpdir):
        records = [('Aragorn', 'Human'), ('Frodo', 'Hobbit'),
                   ('Gandalf', 'Wizard'), ('Legolas', 'Elf')]
        path = Path(tmpdir / 'sst_test.dat')
        from soonerdb.soonerdb import MemTable

        table = SSTable(path, MemTable(records))
        original_index = table.index_path.read_bytes()

        table.index_path.unlink()
        table.meta_path.unlink()

        recovered = SSTable(path)
        assert recovered.index_path.read_bytes() == original_index
        assert list(recovered.search_index.items()) == [
            ('Aragorn', 0), ('Frodo', 20), ('Gandalf', 39), ('Legolas', 60)
        ]

    def test_partial_derived_index_is_rebuilt(self, tmpdir):
        records = _records(count=20, key_size=10, value_size=10)
        path = Path(tmpdir / 'sst_test.dat')
        _write_data(path, records)
        table = SSTable(path)

        table.index_path.write_bytes(table.index_path.read_bytes()[:50])

        reopened = SSTable(path)

        assert reopened.is_healthy()
        assert len(reopened.search_index) == len(records)
        assert reopened.get(records[-1][0]) == records[-1][1]

    def test_interrupted_rebuild_can_be_retried(self, tmpdir, monkeypatch):
        records = _records(count=200, key_size=10, value_size=10)
        path = Path(tmpdir / 'sst_test.dat')
        _write_data(path, records)
        data_before = path.read_bytes()

        from soonerdb import sstable as sstable_module

        original = sstable_module.read_pairs

        def interrupted(read_fn):
            for index, item in enumerate(original(read_fn)):
                if index == 50:
                    raise RuntimeError('simulated interruption')
                yield item

        monkeypatch.setattr(sstable_module, 'read_pairs', interrupted)
        with pytest.raises(SSTableRecoveryError):
            SSTable(path)
        monkeypatch.setattr(sstable_module, 'read_pairs', original)

        assert path.read_bytes() == data_before
        assert not (Path(tmpdir / 'sst_test.dat.index')).exists()

        table = SSTable(path)
        assert table.is_healthy()
        assert table.get(records[150][0]) == records[150][1]

    def test_pending_segment_distinguishes_not_ready_from_missing(self, tmpdir):
        records = _records(count=20, key_size=10, value_size=10)
        path = Path(tmpdir / 'sst_test.dat')
        _write_data(path, records)

        table = SSTable(path, recover=False)
        assert not table.is_healthy()
        assert table.is_readable()

        with pytest.raises(IndexNotReady):
            table.get(records[0][0])

        table.recover()
        assert table.is_healthy()
        assert table.get('missing', 'default') == 'default'


class TestRecoveryBudget:

    def test_one_sequential_read_and_bounded_memory(self, tmpdir, monkeypatch):
        records = _records()
        path = Path(tmpdir / 'sst_test.dat')
        _write_data(path, records)
        data_size = path.stat().st_size

        from soonerdb import sstable as sstable_module

        original = sstable_module.read_pairs
        calls = []

        def counted(read_fn):
            calls.append(True)
            yield from original(read_fn)

        monkeypatch.setattr(sstable_module, 'read_pairs', counted)
        tracemalloc.start()
        table = SSTable(path)
        _current, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()

        assert 380000 <= data_size <= 390000
        assert len(calls) == 1
        assert peak <= 256 * 1024
        assert len(table.search_index) == 950

        for index in range(50):
            record_index = index * 17
            assert table.get(records[record_index][0]) == records[record_index][1]
