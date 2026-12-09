from datetime import datetime
from pathlib import Path
from struct import error as StructError, unpack

from .io import write_pair, read_pairs, write_index, read_index
from .memtable import MemTable
from .merge import merge_iterables


class SSTableIndexError(IndexError, KeyError, ValueError):
    """Raised when an index entry does not point to its key in the data file."""

    def __str__(self):
        return str(self.args[0]) if self.args else ""


class SSTable:

    def __init__(self, path, memtable: MemTable = None):
        self.path = Path(path)
        if self.path.is_dir():
            when = datetime.utcnow().isoformat().replace(':', '_')
            self.path = self.path / f'sst_{when}.dat'

        self.index_path = self.path.with_name(self.path.name + '.index')
        self.search_index = MemTable()

        if self.path.exists() and memtable is not None:
            raise ValueError(f"SSTables are immutable ({self}).")
        elif self.path.exists():
            self._load_search_index_from_file()
        elif memtable is not None:
            self._write_sstable_from_memtable(memtable)
        else:
            raise ValueError(f"Cannot initialize SSTable file {self.path}.")

    def __repr__(self):
        return f'{self.__class__.__name__}("{self.path}")'

    def __str__(self):
        return str(self.path)

    def _load_search_index_from_file(self):
        memtable = self.search_index
        with open(self.index_path, 'rb') as index_file:
            read_fn = index_file.read
            index_file.seek(0)
            for key, value in read_index(read_fn):
                memtable[key] = value

    def _write_sstable_from_memtable(self, memtable: MemTable):
        search_index = self.search_index

        with open(self.path, 'ab+') as ss_file:
            write_fn = ss_file.write
            position_fn = ss_file.tell
            for key, value in memtable.items():
                position = position_fn()
                write_pair(write_fn, key, value)
                search_index[key] = position

        with open(self.index_path, 'ab+') as index_file:
            write_fn = index_file.write
            for key, position in search_index.items():
                write_index(write_fn, key, position)

    def get(self, key, default=None):
        position = self.search_index.get(key, None)
        if position is None:
            return default
        with open(self.path, 'rb') as f:
            pair = self._read_key_at(f, position)
            if pair is not None and pair[0] == key:
                value = self._read_value(f, pair[1])
                if value is not None:
                    return value

            value = self._recover_pair(f, key)
            if value is not None:
                return value

            raise SSTableIndexError(
                f"SSTable index inconsistency/mismatch: misaligned entry for key "
                f"{key!r} at offset {position} does not point to that key."
            )

    @staticmethod
    def _read_key_at(f, position):
        f.seek(position)
        try:
            key_len_bytes = f.read(4)
            if len(key_len_bytes) != 4:
                return None
            (key_len, ) = unpack('I', key_len_bytes)
            key_bytes = f.read(key_len)
            if len(key_bytes) != key_len:
                return None
            key = key_bytes.decode('utf-8')
            value_len_bytes = f.read(4)
            if len(value_len_bytes) != 4:
                return None
            (value_len, ) = unpack('I', value_len_bytes)
            return key, value_len
        except (StructError, EOFError, UnicodeDecodeError, ValueError):
            return None

    @staticmethod
    def _read_value(f, value_len):
        try:
            value_bytes = f.read(value_len)
            if len(value_bytes) != value_len:
                return None
            return value_bytes.decode('utf-8')
        except (UnicodeDecodeError, ValueError):
            return None

    def _recover_pair(self, f, key):
        index = self.search_index.index(key)
        start = 0 if index == 0 else self.search_index.peekitem(index - 1)[1]
        if index + 1 < len(self.search_index):
            end = self.search_index.peekitem(index + 1)[1]
        else:
            end = self.path.stat().st_size

        if start >= end:
            return None

        position = start
        while position < end:
            pair = self._read_key_at(f, position)
            if pair is None:
                return None
            candidate_key, value_len = pair
            value_position = f.tell()
            if candidate_key == key:
                return self._read_value(f, value_len)
            position = value_position + value_len
        return None

    def __iter__(self):
        with open(self.path, 'rb') as f:
            for key, value in read_pairs(f.read):
                yield key, value

    def delete(self):
        self.path.unlink()
        self.index_path.unlink()

    @staticmethod
    def merge_all(*sstables):
        """
        Merge tables. We start from most recent.

        Read each file side-by-side, look at the first key on each file, copy the lowest key,
        and repeat. Discart equals keys.

        This produces a new merged segment file, also sorted by key.
        """
        memtable = MemTable()
        for key, value in merge_iterables(*sstables):
            memtable[key] = value

        return memtable

    def merge(self, *others):
        return self.merge_all(self, *others)
