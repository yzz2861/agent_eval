from pathlib import Path
from threading import Lock, current_thread

from .memtable import MemTable, SortedKeyList
from .sstable import SSTable, SSTableNotReadable, _CallableBool, _Status
from .wal import WAL
from .merge import MergeThread

write_mutex = Lock()
_sentinel = object()


class SoonerDB:

    def __init__(self, path, memtable_items_limit=512):
        self.path = Path(path)
        if not self.path.exists():
            self.path.mkdir(parents=True, exist_ok=True)
        self.memtable_items_limit = memtable_items_limit
        self._memtable = MemTable()
        self._sstables = SortedKeyList(key=lambda x: str(x.path))
        self._pending_sstables = []
        self._wal = WAL(self.path / 'wal.dat')
        self._wal.restore(self._memtable)
        self._skip_merge_once = False
        self._load_sstables()
        if not self._skip_merge_once:
            self._merge_sstables()
        self._merge_daemon = MergeThread(
            merge_fn=self._merge_sstables,
            sleep_interval=5,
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

    def __del__(self):
        self._merge_daemon.kill()
        if self._merge_daemon is not current_thread():
            self._merge_daemon.join()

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

    @property
    def pending_segments(self):
        return list(self._pending_sstables)

    @property
    def readable_segments(self):
        return [table for table in self._sstables if table.is_readable()]

    @property
    def healthy_segments(self):
        return [table for table in self._sstables if table.is_healthy()]

    @property
    def pending_segment_paths(self):
        return [str(table.path) for table in self._pending_sstables]

    @property
    def readable_segment_paths(self):
        return [str(table.path) for table in self.readable_segments]

    @property
    def is_healthy(self):
        """Return whether every retained segment has a usable index."""
        return _CallableBool(
            not self._pending_sstables
            and all(table.is_healthy() for table in self._sstables)
        )

    @property
    def is_readable(self):
        """Return whether every retained data segment can be read end-to-end."""
        return _CallableBool(all(table.is_readable() for table in self._sstables))

    @property
    def healthy(self):
        return self.is_healthy()

    @property
    def readable(self):
        return self.is_readable()

    @property
    def status(self):
        if self._pending_sstables:
            return _Status('recovering')
        return _Status('ready')

    def segment_status(self):
        return {str(table.path): str(table.status) for table in self._sstables}

    def recover_pending(self):
        """Retry interrupted index rebuilds without reopening the database."""
        recovered = 0
        for table in list(self._pending_sstables):
            try:
                table.recover()
            except SSTableNotReadable:
                continue
            with write_mutex:
                if table in self._pending_sstables:
                    self._pending_sstables.remove(table)
            recovered += 1
        return recovered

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
            self._pending_sstables.clear()
        for table in old_tables:
            table.delete()

    def items(self):
        return iter(self)

    def _memtable_limit_reached(self):
        return len(self._memtable) >= self.memtable_items_limit

    def _dump_to_sstable(self):
        # dump memtable to sstable
        # add sstable to the list
        # clear memtable and wal log
        self._sstables.add(SSTable(self.path, self._memtable))
        self._memtable = MemTable()
        self._wal.clear()

    def _load_sstables(self):
        for sstable_file in self.path.glob('sst_*.dat'):
            try:
                table = SSTable(sstable_file)
            except SSTableNotReadable:
                # Keep the segment in the lookup order.  Point queries that
                # reach it will report a pending recovery instead of
                # pretending that the key is absent.
                table = SSTable(sstable_file, recover=False)
                if not table.index_ready:
                    self._pending_sstables.append(table)
            self._sstables.add(table)
        self._skip_merge_once = any(
            getattr(table, '_recovered_from_data', False)
            for table in self._sstables
        )

    def _merge_sstables(self):
        if self._pending_sstables:
            # Merging a subset could change the newest-to-oldest order and
            # hide values in a segment that is still being recovered.
            return

        if self._skip_merge_once:
            # A segment recovered on open is already healthy; do not rewrite
            # or delete it in the same opening.  The normal background merge
            # resumes afterwards.
            self._skip_merge_once = False
            return

        old_tables = [
            table for table in self._sstables
            if table.is_healthy()
        ]
        if len(old_tables) < 2:
            return

        # all merge can be done without locking
        memtable = SSTable.merge_all(*reversed(old_tables))
        merged_sstable = SSTable(self.path, memtable)

        with write_mutex:
            self._sstables.add(merged_sstable)
            for table in old_tables:
                self._sstables.remove(table)

        for table in old_tables:
            table.delete()
