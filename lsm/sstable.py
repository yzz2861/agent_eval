"""SSTable: an immutable, sorted, on-disk run produced by flushing the
memtable (or by compacting older SSTables together).

Layout, written in this order:

    [data block]   sequence of entries, sorted by key, back to back
    [index block]  a *sparse* index: one (key, offset) pair every
                    INDEX_INTERVAL entries, plus always the first and last
                    entry, so range pruning and lookups don't need to load
                    every key
    [bloom block]  a serialized BloomFilter.to_bytes() covering every key
                    in this table
    [footer]       fixed-size pointers to the two blocks above, so a
                    reader can open the file, seek straight to the footer,
                    and know exactly what to read next -- no scanning

Only the sparse index and the bloom filter are held in memory per open
table; the data block is read from disk on demand. This is the same shape
real LSM engines (LevelDB, RocksDB) use, simplified to one index level.

Each data entry: [key_len:4][key][has_value:1][value_len:4][value]
``has_value == 0`` marks a tombstone (a recorded delete) and carries no
value bytes.
"""

from __future__ import annotations

import bisect
import struct
from pathlib import Path
from typing import BinaryIO, Iterator, Optional

from .bloom import BloomFilter

INDEX_INTERVAL = 16

_ENTRY_KEY_LEN = struct.Struct(">I")
_ENTRY_HAS_VALUE = struct.Struct(">B")
_ENTRY_VALUE_LEN = struct.Struct(">I")
_INDEX_COUNT = struct.Struct(">I")
_INDEX_ENTRY_PREFIX = struct.Struct(">IQ")  # key_len, offset
_FOOTER = struct.Struct(">QQQQQ")  # index_off, index_len, bloom_off, bloom_len, num_entries
_FOOTER_SIZE = _FOOTER.size


def _encode_entry(key: bytes, value: Optional[bytes]) -> bytes:
    if value is None:
        return (
            _ENTRY_KEY_LEN.pack(len(key))
            + key
            + _ENTRY_HAS_VALUE.pack(0)
            + _ENTRY_VALUE_LEN.pack(0)
        )
    return (
        _ENTRY_KEY_LEN.pack(len(key))
        + key
        + _ENTRY_HAS_VALUE.pack(1)
        + _ENTRY_VALUE_LEN.pack(len(value))
        + value
    )


def _read_entry(handle: BinaryIO) -> Optional[tuple[bytes, Optional[bytes]]]:
    header = handle.read(_ENTRY_KEY_LEN.size)
    if len(header) < _ENTRY_KEY_LEN.size:
        return None
    (key_len,) = _ENTRY_KEY_LEN.unpack(header)
    key = handle.read(key_len)
    (has_value,) = _ENTRY_HAS_VALUE.unpack(handle.read(_ENTRY_HAS_VALUE.size))
    (value_len,) = _ENTRY_VALUE_LEN.unpack(handle.read(_ENTRY_VALUE_LEN.size))
    value = handle.read(value_len) if has_value else None
    return key, value


def write_sstable(path: Path, entries: list[tuple[bytes, Optional[bytes]]]) -> None:
    """``entries`` must already be sorted by key with no duplicate keys."""
    index: list[tuple[bytes, int]] = []
    bloom = BloomFilter.create(max(len(entries), 1))

    with open(path, "wb") as handle:
        offset = 0
        for position, (key, value) in enumerate(entries):
            bloom.add(key)
            if position % INDEX_INTERVAL == 0 or position == len(entries) - 1:
                index.append((key, offset))
            encoded = _encode_entry(key, value)
            handle.write(encoded)
            offset += len(encoded)
        data_size = offset

        index_offset = data_size
        for key, entry_offset in index:
            handle.write(_INDEX_ENTRY_PREFIX.pack(len(key), entry_offset))
            handle.write(key)
        index_bytes_written = handle.tell() - index_offset
        handle.write(_INDEX_COUNT.pack(len(index)))
        index_bytes_written += _INDEX_COUNT.size

        bloom_offset = handle.tell()
        bloom_bytes = bloom.to_bytes()
        handle.write(bloom_bytes)

        handle.write(
            _FOOTER.pack(
                index_offset,
                index_bytes_written,
                bloom_offset,
                len(bloom_bytes),
                len(entries),
            )
        )


class SSTable:
    """A read-only handle onto one on-disk sorted run."""

    def __init__(self, path: Path):
        self.path = path
        self._handle = open(path, "rb")
        self._pin_count = 0
        self._closed = False
        # Independent data-block handles handed out to snapshot iterators,
        # which must not disturb each other's (or get()'s) file position.
        self._iteration_handles: list[BinaryIO] = []
        self._handle.seek(-_FOOTER_SIZE, 2)
        footer = self._handle.read(_FOOTER_SIZE)
        (
            self._index_offset,
            index_len,
            self._bloom_offset,
            bloom_len,
            self.num_entries,
        ) = _FOOTER.unpack(footer)

        self._handle.seek(self._index_offset)
        index_bytes = self._handle.read(index_len)
        (count,) = _INDEX_COUNT.unpack_from(index_bytes, len(index_bytes) - _INDEX_COUNT.size)
        cursor = 0
        self._index: list[tuple[bytes, int]] = []
        for _ in range(count):
            key_len, entry_offset = _INDEX_ENTRY_PREFIX.unpack_from(index_bytes, cursor)
            cursor += _INDEX_ENTRY_PREFIX.size
            key = index_bytes[cursor : cursor + key_len]
            cursor += key_len
            self._index.append((key, entry_offset))
        self._index_keys = [key for key, _ in self._index]

        self._handle.seek(self._bloom_offset)
        self.bloom, _ = BloomFilter.from_bytes(self._handle.read(bloom_len))

    @property
    def min_key(self) -> bytes:
        return self._index_keys[0]

    @property
    def max_key(self) -> bytes:
        return self._index_keys[-1]

    def may_contain(self, key: bytes) -> bool:
        if not self._index_keys:
            return False
        if key < self.min_key or key > self.max_key:
            return False
        return key in self.bloom

    @property
    def closed(self) -> bool:
        return self._closed

    @property
    def pin_count(self) -> int:
        return self._pin_count

    def pin(self) -> None:
        """Keep this table's file (and its data) alive across a compaction.

        A snapshot iterator pins every table in its fixed view before the
        first read. The table stays open and on disk until every pin is
        released, even if a background compaction supersedes it meanwhile.
        """
        if self._closed:
            raise ValueError(f"cannot pin closed SSTable {self.path.name}")
        self._pin_count += 1

    def unpin(self) -> None:
        if self._pin_count <= 0:
            raise ValueError(f"SSTable {self.path.name} has no pins to release")
        self._pin_count -= 1

    def get(self, key: bytes) -> Optional[bytes]:
        if not self.may_contain(key):
            raise KeyError(key)

        position = bisect.bisect_right(self._index_keys, key) - 1
        position = max(position, 0)
        start_offset = self._index[position][1]
        end_offset = (
            self._index[position + 1][1] if position + 1 < len(self._index) else None
        )

        self._handle.seek(start_offset)
        while end_offset is None or self._handle.tell() < end_offset:
            before = self._handle.tell()
            entry = _read_entry(self._handle)
            if entry is None:
                break
            entry_key, entry_value = entry
            if entry_key == key:
                return entry_value
            if entry_key > key:
                break
            if before == self._handle.tell():
                break
        raise KeyError(key)

    def open_iterator(self) -> BinaryIO:
        """Open an independent data-block handle at the start of the table.

        Each call gets its own handle so concurrent iterators never share a
        file position. The handle is tracked and closed by :meth:`close`.
        """
        if self._closed:
            raise ValueError(f"cannot iterate closed SSTable {self.path.name}")
        handle = open(self.path, "rb")
        self._iteration_handles.append(handle)
        handle.seek(0)
        return handle

    def close_iterator(self, handle: BinaryIO) -> None:
        handle.close()
        if handle in self._iteration_handles:
            self._iteration_handles.remove(handle)

    def entries_from(self, handle: BinaryIO) -> Iterator[tuple[bytes, Optional[bytes]]]:
        """Stream data entries from a handle previously opened for this table."""
        while handle.tell() < self._index_offset:
            entry = _read_entry(handle)
            if entry is None:
                return
            yield entry

    def iter_entries(self) -> Iterator[tuple[bytes, Optional[bytes]]]:
        handle = self.open_iterator()
        try:
            yield from self.entries_from(handle)
        finally:
            self.close_iterator(handle)

    def close(self) -> None:
        if not self._closed:
            for handle in list(self._iteration_handles):
                handle.close()
            self._iteration_handles.clear()
            self._handle.close()
            self._closed = True

    def __del__(self) -> None:
        # Safety net: an abandoned iterator must never leak the file handle.
        try:
            self.close()
        except Exception:
            pass
