import re
from pathlib import Path
from threading import Lock, Thread

from .memtable import MemTable, SortedKeyList
from .sstable import SSTable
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
        self._generation = self._read_generation()
        self._memtable = MemTable()
        self._sstables = SortedKeyList(key=lambda x: str(x.path))
        self._wal = WAL(self.path / 'wal.dat')
        self._wal.restore(self._memtable)
        self._load_sstables()
        self._cleanup_stale_sstables()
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
        with write_mutex:
            self._generation += 1
            self._memtable.clear()
            self._wal.clear()
            self._sstables.clear()
            self._write_generation()

        Thread(target=self._cleanup_stale_sstables, daemon=True).start()

    def items(self):
        return iter(self)

    def _memtable_limit_reached(self):
        return len(self._memtable) >= self.memtable_items_limit

    def _dump_to_sstable(self):
        # dump memtable to sstable
        # add sstable to the list
        # clear memtable and wal log
        self._sstables.add(SSTable(
            self.path,
            self._memtable,
            generation=self._generation,
        ))
        self._memtable = MemTable()
        self._wal.clear()

    def _load_sstables(self):
        for sstable_file in self.path.glob('sst_*.dat'):
            if self._sstable_generation(sstable_file) == self._generation:
                self._sstables.add(SSTable(sstable_file))

    @property
    def _generation_path(self):
        return self.path / 'generation'

    def _read_generation(self):
        try:
            return int(self._generation_path.read_text().strip())
        except (FileNotFoundError, ValueError):
            return 0

    def _write_generation(self):
        temp_path = self._generation_path.with_name('generation.tmp')
        temp_path.write_text(str(self._generation))
        temp_path.replace(self._generation_path)

    @staticmethod
    def _sstable_generation(sstable_file):
        match = re.match(r'sst_g(\d+)_', sstable_file.name)
        if match is None:
            return 0
        return int(match.group(1))

    def _cleanup_stale_sstables(self):
        for sstable_file in self.path.glob('sst_*'):
            try:
                if self._sstable_generation(sstable_file) != self._generation:
                    sstable_file.unlink()
            except OSError:
                pass

    def _merge_sstables(self):
        with write_mutex:
            if len(self._sstables) < 2:
                return
            generation = self._generation
            old_tables = self._sstables[:]

        # all merge can be done without locking
        merged_sstable = None
        stale = False
        try:
            memtable = SSTable.merge_all(*reversed(old_tables))
            merged_sstable = SSTable(
                self.path,
                memtable,
                staged=True,
                generation=generation,
            )

            if generation != self._generation:
                stale = True
            else:
                merged_sstable.publish()

            if not stale:
                with write_mutex:
                    if generation != self._generation:
                        stale = True
                    else:
                        self._sstables.add(merged_sstable)
                        for table in old_tables:
                            self._sstables.remove(table)

        except Exception:
            if merged_sstable is not None:
                with write_mutex:
                    self._sstables.discard(merged_sstable)
                merged_sstable.delete()
            self._cleanup_stale_sstables()
            return

        if stale:
            merged_sstable.delete()
            self._cleanup_stale_sstables()
            return

        for table in old_tables:
            try:
                table.delete()
            except Exception:
                pass
