"""LSMTree: the top-level engine tying together the write-ahead log,
in-memory skip-list memtable, on-disk SSTables, manifest, and background
compaction into a single put/get/delete/scan key-value store.

Write path:      put/delete -> WAL.append (durable) -> memtable.put
                  -> flush to a new SSTable once the memtable is big enough
                  -> compact once too many SSTables have piled up

Read path:        check the memtable first (it holds the newest data),
                  then each SSTable newest-to-oldest, short-circuiting on
                  the first table whose bloom filter and key range don't
                  rule out the key -- return on the first hit, since that
                  table is the most recent version of that key.

Every mutating operation that touches on-disk state (flush, compact)
follows write-new-file -> commit manifest -> delete-superseded, so a
crash at any point leaves the manifest describing a consistent state
that startup recovery can always resume from. See ``manifest.py`` for
the crash-safety argument in full.
"""

from __future__ import annotations

import heapq
import os
from pathlib import Path
from typing import Iterator, Optional, Union

from .compaction import compact_all, should_compact
from .manifest import Manifest
from .skiplist import SkipList
from .sstable import SSTable, write_sstable
from .wal import WriteAheadLog

DEFAULT_MEMTABLE_MAX_BYTES = 1 << 20  # 1 MiB


class LSMTree:
    def __init__(
        self,
        directory: Union[str, Path],
        memtable_max_bytes: int = DEFAULT_MEMTABLE_MAX_BYTES,
        compaction_threshold: Optional[int] = None,
    ):
        self.directory = Path(directory)
        self.memtable_max_bytes = memtable_max_bytes
        self.compaction_threshold = compaction_threshold
        self.manifest = Manifest.load_or_create(self.directory)
        self.manifest.sweep_orphans()
        self._open_sstables: dict[str, SSTable] = {}
        # Tables superseded by compaction but still pinned by snapshot
        # iterators. They are closed and unlinked on the last unpin, so
        # compaction never has to wait for old readers to drain.
        self._retired_tables: dict[str, SSTable] = {}
        self.memtable = SkipList()
        self._recover()

    # -- startup recovery ------------------------------------------------

    def _recover(self) -> None:
        for name in self.manifest.sstables:
            table = SSTable(self.directory / name)
            table.pin()  # engine-level pin while the manifest lists it
            self._open_sstables[name] = table
        wal_path = self.directory / self.manifest.current_wal
        for key, value in WriteAheadLog.replay(wal_path):
            self.memtable.put(key, value)
        self._wal = WriteAheadLog(wal_path)

    def _pin_snapshot_tables(self) -> list[SSTable]:
        """Pin the tables making up one iterator's fixed, point-in-time view."""
        pinned = [self._open_sstables[name] for name in self.manifest.sstables]
        for table in pinned:
            table.pin()
        return pinned

    def _retire_table(self, name: str, table: SSTable) -> None:
        """Drop the engine's pin on a compacted-away table, reclaiming it
        immediately when no snapshot iterator still references it."""
        table.unpin()  # release the engine-level pin from the active registry
        if table.pin_count == 0:
            table.close()
            old_path = self.directory / name
            if old_path.exists():
                old_path.unlink()
        else:
            self._retired_tables[name] = table

    def _release_snapshot_tables(self, pinned: list[SSTable]) -> None:
        for table in pinned:
            name = table.path.name
            table.unpin()
            if table.pin_count != 0:
                continue
            retired = name in self._retired_tables
            if retired:
                del self._retired_tables[name]
            table.close()
            # Retired tables are already superseded in the manifest and are
            # reclaimed here; active tables stay on disk because a reopened
            # engine still expects the manifest to name them.
            if not retired:
                continue
            old_path = self.directory / name
            if old_path.exists():
                old_path.unlink()

    # -- writes ------------------------------------------------------------

    def put(self, key: bytes, value: bytes) -> None:
        if value is None:
            raise ValueError("value must not be None; use delete() to remove a key")
        self._wal.append(key, value)
        self.memtable.put(key, value)
        self._maybe_flush()

    def delete(self, key: bytes) -> None:
        self._wal.append(key, None)
        self.memtable.put(key, None)
        self._maybe_flush()

    def _maybe_flush(self) -> None:
        if self.memtable.approx_bytes >= self.memtable_max_bytes:
            self.flush()

    def flush(self) -> Optional[str]:
        """Write the memtable to a new SSTable and rotate the WAL. No-op if empty."""
        if len(self.memtable) == 0:
            return None

        entries = list(self.memtable)
        sstable_name = self.manifest.allocate_name("sstable")
        final_path = self.directory / sstable_name
        tmp_path = self.directory / f"{sstable_name}.tmp"
        write_sstable(tmp_path, entries)
        os.replace(tmp_path, final_path)

        old_wal_name = self.manifest.current_wal
        new_wal_name = self.manifest.allocate_name("wal")
        self.manifest.sstables.insert(0, sstable_name)
        self.manifest.current_wal = new_wal_name
        self.manifest.save()  # commit point: sstable + new empty WAL are now canonical

        self._wal.close()
        self._wal = WriteAheadLog(self.directory / new_wal_name)
        old_wal_path = self.directory / old_wal_name
        if old_wal_path.exists():
            old_wal_path.unlink()

        table = SSTable(final_path)
        table.pin()  # engine-level pin while the manifest lists it
        self._open_sstables[sstable_name] = table
        self.memtable = SkipList()

        threshold_kwargs = (
            {} if self.compaction_threshold is None else {"threshold": self.compaction_threshold}
        )
        if should_compact(len(self.manifest.sstables), **threshold_kwargs):
            self.compact()
        return sstable_name

    def compact(self) -> Optional[str]:
        """Major-compact every current SSTable into one, dropping tombstones."""
        names = list(self.manifest.sstables)
        if len(names) < 2:
            return None

        tables = [self._open_sstables[name] for name in names]
        merged = compact_all(tables)

        new_name = self.manifest.allocate_name("sstable")
        final_path = self.directory / new_name
        tmp_path = self.directory / f"{new_name}.tmp"
        write_sstable(tmp_path, merged)
        os.replace(tmp_path, final_path)

        self.manifest.sstables = [new_name]
        self.manifest.save()  # commit point: old tables are now superseded

        for name in names:
            old_table = self._open_sstables.pop(name)
            self._retire_table(name, old_table)
        new_table = SSTable(final_path)
        new_table.pin()  # engine-level pin while the manifest lists it
        self._open_sstables[new_name] = new_table
        return new_name

    # -- reads ---------------------------------------------------------------

    def get(self, key: bytes) -> bytes:
        if key in self.memtable:
            value = self.memtable.get(key)
            if value is None:
                raise KeyError(key)
            return value

        for name in self.manifest.sstables:  # newest first
            table = self._open_sstables[name]
            try:
                value = table.get(key)
            except KeyError:
                continue
            if value is None:
                raise KeyError(key)
            return value
        raise KeyError(key)

    def __contains__(self, key: bytes) -> bool:
        try:
            self.get(key)
            return True
        except KeyError:
            return False

    def scan(
        self, start: Optional[bytes] = None, end: Optional[bytes] = None
    ) -> Iterator[tuple[bytes, bytes]]:
        """Yield (key, value) pairs for live keys in [start, end), ascending.

        The iterator runs against a fixed snapshot: the memtable and the set
        of SSTables visible when iteration starts are pinned for its whole
        lifetime, so a compaction that merges those tables away keeps the old
        files and handles alive until this iterator finishes. New readers
        opened afterwards see the compacted generation instead.
        """
        snapshot_memtable = self.memtable
        pinned_tables = self._pin_snapshot_tables()

        def table_stream(table: SSTable):
            # Open the data handle eagerly (before the first ``next``) so the
            # table's pin genuinely guards a live file for the whole scan.
            handle = table.open_iterator()
            try:
                for key, value in table.entries_from(handle):
                    if start is not None and key < start:
                        continue
                    yield key, value
            finally:
                table.close_iterator(handle)

        try:
            sources = [iter(snapshot_memtable.items_from(start))] + [
                table_stream(table) for table in pinned_tables
            ]
            heap: list[tuple[bytes, int, Optional[bytes]]] = []

            def advance(rank: int) -> None:
                try:
                    key, value = next(sources[rank])
                    heapq.heappush(heap, (key, rank, value))
                except StopIteration:
                    pass

            for rank in range(len(sources)):
                advance(rank)

            while heap:
                key = heap[0][0]
                # Pop every source positioned on this key before refilling any
                # of them: an advance could reveal another copy of the same
                # key, which must join this group rather than the next round.
                newest_rank: Optional[int] = None
                newest_value: Optional[bytes] = None
                ranks_to_refill: list[int] = []
                while heap and heap[0][0] == key:
                    _, rank, value = heapq.heappop(heap)
                    if newest_rank is None or rank < newest_rank:
                        newest_rank = rank
                        newest_value = value
                    ranks_to_refill.append(rank)
                for rank in ranks_to_refill:
                    advance(rank)
                if end is not None and key >= end:
                    break
                if newest_value is not None:
                    yield key, newest_value
        finally:
            self._release_snapshot_tables(pinned_tables)

    # -- lifecycle -------------------------------------------------------

    def close(self) -> None:
        self._wal.close()
        for table in self._open_sstables.values():
            table.unpin()
            if table.pin_count == 0:
                table.close()

    def __enter__(self) -> "LSMTree":
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.close()
