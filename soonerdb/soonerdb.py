import os
from pathlib import Path
from threading import Lock

from .memtable import MemTable, SortedKeyList
from .sstable import SSTable, segment_sequence
from .wal import WAL
from .merge import MergeThread

write_mutex = Lock()
_sentinel = object()
SEQUENCE_WIDTH = 20
STARTUP_EAGER_MERGE_MAX_RECORDS = 64


class SoonerDB:

    def __init__(self, path, memtable_items_limit=512, merge_interval=5.0,
                 startup_merge_max_records=STARTUP_EAGER_MERGE_MAX_RECORDS):
        self.path = Path(path)
        if not self.path.exists():
            self.path.mkdir(parents=True, exist_ok=True)
        self.memtable_items_limit = memtable_items_limit
        self.merge_interval = merge_interval
        self.startup_merge_max_records = startup_merge_max_records
        self._memtable = MemTable()
        self._sstables = SortedKeyList(key=self._table_sort_key)
        self._wal = WAL(self.path / 'wal.dat')
        self._wal.restore(self._memtable)
        self._segment_sequence = 0
        self._clear_generation = 0
        self._merge_lock = Lock()
        self._closed = False
        self._migrate_legacy_segments()
        self._load_sstables()
        self._segment_sequence = max(
            (table.sequence for table in self._sstables if table.sequence is not None),
            default=0,
        )
        self._recover_startup_merge()
        self._merge_daemon = MergeThread(
            merge_fn=self._merge_sstables,
            sleep_interval=merge_interval,
            initial_delay=merge_interval,
        )
        self._merge_daemon.start()

    def __iter__(self):
        memtable = SSTable.merge_all(
            self._memtable.items(),
            *reversed(self._sstables),
        )
        return iter(memtable.items())

    def __getitem__(self, key):
        return self.get(key)

    def __setitem__(self, key, value):
        return self.set(key, value)

    def __delitem__(self, key):
        self.delete(key)

    def __contains__(self, key):
        """
        Only for convenience, as there's no performance gain over `.get()`
        """
        sentinel = object()
        return self.get(key, sentinel) is not sentinel

    def close(self):
        if getattr(self, '_closed', False):
            return
        self._closed = True
        merge_daemon = getattr(self, '_merge_daemon', None)
        if merge_daemon is not None:
            merge_daemon.kill()
            merge_daemon.join()
        wal = getattr(self, '_wal', None)
        if wal is not None:
            wal.close()

    def __del__(self):
        try:
            self.close()
        except Exception:
            pass

    def get(self, key, default=_sentinel):
        value = self._memtable.get(key, _sentinel)
        if value is not _sentinel:
            return value

        for table in reversed(self._sstables):
            value = table.get(key, _sentinel)
            if value is not _sentinel:
                return value

        if default is _sentinel:
            raise KeyError(f"Key '{key}' not found.")

        return default

    def set(self, key, value):
        with write_mutex:
            self._wal.set(key, value)
            self._memtable[key] = value
            if self._memtable_limit_reached():
                self._dump_to_sstable()

    def delete(self, key):
        del self._memtable[key]

    def is_empty(self):
        return len(self._memtable) == 0

    def clear(self):
        old_tables = self._sstables[:]
        with write_mutex:
            self._memtable.clear()
            self._wal.clear()
            self._sstables.clear()
            self._segment_sequence = 0
            self._clear_generation += 1
        for table in old_tables:
            self._delete_table(table)

    def items(self):
        return iter(self)

    def _memtable_limit_reached(self):
        return len(self._memtable) >= self.memtable_items_limit

    def _dump_to_sstable(self):
        sequence = self._allocate_segment_sequence()
        self._sstables.add(SSTable(self.path, self._memtable, sequence=sequence))
        self._memtable = MemTable()
        self._wal.clear()

    @staticmethod
    def _table_sort_key(table):
        if table.sequence is not None:
            return (0, table.sequence)
        return (1, str(table.path))

    def _allocate_segment_sequence(self):
        self._segment_sequence += 1
        return self._segment_sequence

    def _migrate_legacy_segments(self):
        legacy_paths = []
        next_sequence = 0
        for data_path in self.path.glob('sst_*.dat'):
            sequence = segment_sequence(data_path)
            if sequence is None:
                legacy_paths.append(data_path)
            else:
                next_sequence = max(next_sequence, sequence)

        if not legacy_paths:
            return

        legacy_paths.sort(key=self._legacy_segment_key)
        next_sequence += 1
        for data_path in legacy_paths:
            target_path = self.path / f'sst_{next_sequence:0{SEQUENCE_WIDTH}d}.dat'
            index_path = data_path.with_name(data_path.name + '.index')
            target_index_path = target_path.with_name(target_path.name + '.index')
            os.rename(data_path, target_path)
            if index_path.exists():
                os.rename(index_path, target_index_path)
            next_sequence += 1

    @staticmethod
    def _legacy_segment_key(path):
        try:
            stat_result = path.stat()
        except OSError:
            return (0, 0, 0, 0, path.name)

        birth_time_ns = getattr(stat_result, 'st_birthtime_ns', None)
        if birth_time_ns is None:
            birth_time_ns = int(getattr(stat_result, 'st_birthtime', 0.0) * 1_000_000_000)

        return (
            stat_result.st_ino,
            birth_time_ns,
            stat_result.st_ctime_ns,
            stat_result.st_mtime_ns,
            path.name,
        )

    def _load_sstables(self):
        for sstable_file in self.path.glob('sst_*.dat'):
            self._sstables.add(SSTable(sstable_file))

    def _recover_startup_merge(self):
        if len(self._sstables) < 2:
            return
        record_count = sum(len(table.search_index) for table in self._sstables)
        if record_count <= self.startup_merge_max_records:
            self._merge_sstables()

    def merge(self):
        self._merge_sstables()

    @staticmethod
    def _delete_table(table):
        try:
            table.delete()
        except FileNotFoundError:
            pass

    def _merge_sstables(self):
        with self._merge_lock:
            with write_mutex:
                old_tables = self._sstables[:]
                if len(old_tables) < 2:
                    return

                ordered_tables = list(reversed(old_tables))
                generation = self._clear_generation
                sequence = self._allocate_segment_sequence()

            merged_memtable = SSTable.merge_all(*ordered_tables)
            merged_table = SSTable(self.path, merged_memtable, sequence=sequence)

            with write_mutex:
                if generation != self._clear_generation:
                    self._delete_table(merged_table)
                    return

                self._sstables.add(merged_table)
                for table in old_tables:
                    try:
                        self._sstables.remove(table)
                    except ValueError:
                        pass

            for table in old_tables:
                self._delete_table(table)
