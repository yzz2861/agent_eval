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
import threading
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
        self._state_lock = threading.RLock()
        self._maintenance_lock = threading.RLock()
        self._read_lock = threading.RLock()
        self._immutable_memtables: list[SkipList] = []
        self._closed = False
        self.manifest = Manifest.load_or_create(self.directory)
        self.manifest.sweep_orphans()
        self._open_sstables: dict[str, SSTable] = {}
        self.memtable = SkipList()
        self._recover()

    # -- startup recovery ------------------------------------------------

    def _recover(self) -> None:
        for name in self.manifest.sstables:
            self._open_sstables[name] = SSTable(self.directory / name)
        wal_path = self.directory / self.manifest.current_wal
        for key, value in WriteAheadLog.replay(wal_path):
            self.memtable.put(key, value)
        self._wal = WriteAheadLog(wal_path)

    # -- writes ------------------------------------------------------------

    def put(self, key: bytes, value: bytes) -> None:
        if value is None:
            raise ValueError("value must not be None; use delete() to remove a key")
        with self._state_lock:
            if self._closed:
                raise RuntimeError("cannot write to a closed LSMTree")
            self._wal.append(key, value)
            self.memtable.put(key, value)
        self._maybe_flush()

    def delete(self, key: bytes) -> None:
        with self._state_lock:
            if self._closed:
                raise RuntimeError("cannot write to a closed LSMTree")
            self._wal.append(key, None)
            self.memtable.put(key, None)
        self._maybe_flush()

    def _maybe_flush(self) -> None:
        if self.memtable.approx_bytes >= self.memtable_max_bytes:
            self.flush()

    def flush(self) -> Optional[str]:
        """Write the memtable to a new SSTable and rotate the WAL. No-op if empty."""
        with self._maintenance_lock:
            return self._flush_current_memtable()

    def _flush_current_memtable(self) -> Optional[str]:
        with self._state_lock:
            if self._closed:
                raise RuntimeError("cannot flush a closed LSMTree")
            batch_memtable = self.memtable
            if len(batch_memtable) == 0:
                return None

            old_wal = self._wal
            barrier_offset = old_wal.path.stat().st_size
            sstable_name = self.manifest.allocate_name("sstable")
            final_path = self.directory / sstable_name
            tmp_path = self.directory / f"{sstable_name}.tmp"

            # Switch the active memtable only for the short barrier.  The old
            # SkipList is now immutable and is retained as a read source until
            # its SSTable is committed; later writes use the fresh memtable and
            # continue appending to the same WAL until the commit rotation.
            self.memtable = SkipList()
            self._immutable_memtables.append(batch_memtable)

        entries = list(batch_memtable)
        sstable: Optional[SSTable] = None
        new_wal: Optional[WriteAheadLog] = None
        new_wal_name: Optional[str] = None
        committed = False

        try:
            write_sstable(tmp_path, entries)
            os.replace(tmp_path, final_path)
            sstable = SSTable(final_path)

            with self._state_lock:
                # No writer can append while this lock is held, so the suffix
                # beginning at barrier_offset contains exactly the writes that
                # arrived after the old batch was isolated.
                new_wal_name = self.manifest.allocate_name("wal")
                new_wal_path = self.directory / new_wal_name
                self._copy_wal_suffix(old_wal.path, barrier_offset, new_wal_path)
                new_wal = WriteAheadLog(new_wal_path)

                previous_sstables = list(self.manifest.sstables)
                previous_wal = self.manifest.current_wal
                self._open_sstables[sstable_name] = sstable
                self.manifest.sstables.insert(0, sstable_name)
                self.manifest.current_wal = new_wal_name
                try:
                    self.manifest.save()  # commit point
                except BaseException:
                    self.manifest.sstables = previous_sstables
                    self.manifest.current_wal = previous_wal
                    raise
                committed = True

                self._wal = new_wal
                self._immutable_memtables.remove(batch_memtable)

            try:
                old_wal.close()
            except OSError:
                pass
            try:
                old_wal.path.unlink()
            except FileNotFoundError:
                pass
        except BaseException:
            if not committed:
                self._rollback_failed_flush(
                    batch_memtable=batch_memtable,
                    sstable_name=sstable_name,
                    final_path=final_path,
                    tmp_path=tmp_path,
                    sstable=sstable,
                    new_wal=new_wal,
                    new_wal_name=new_wal_name,
                )
            raise

        threshold_kwargs = (
            {} if self.compaction_threshold is None else {"threshold": self.compaction_threshold}
        )
        if should_compact(len(self.manifest.sstables), **threshold_kwargs):
            self.compact()
        return sstable_name

    @staticmethod
    def _copy_wal_suffix(source: Path, offset: int, destination: Path) -> None:
        with open(source, "rb") as source_handle, open(destination, "wb") as dest_handle:
            source_handle.seek(offset)
            while True:
                chunk = source_handle.read(1 << 20)
                if not chunk:
                    break
                dest_handle.write(chunk)
            dest_handle.flush()
            os.fsync(dest_handle.fileno())

    def _rollback_failed_flush(
        self,
        *,
        batch_memtable: SkipList,
        sstable_name: str,
        final_path: Path,
        tmp_path: Path,
        sstable: Optional[SSTable],
        new_wal: Optional[WriteAheadLog],
        new_wal_name: Optional[str],
    ) -> None:
        with self._state_lock:
            # The post-barrier memtable has only acknowledged interleaved
            # writes.  Fold its final state back into the old batch so the
            # original WAL remains the single recoverable segment.
            if self.memtable is not batch_memtable:
                for key, value in self.memtable:
                    batch_memtable.put(key, value)
                self.memtable = batch_memtable
            try:
                self._immutable_memtables.remove(batch_memtable)
            except ValueError:
                pass
            self._open_sstables.pop(sstable_name, None)

        if sstable is not None:
            sstable.close()
        if new_wal is not None:
            new_wal.close()
        if new_wal_name is not None:
            try:
                (self.directory / new_wal_name).unlink()
            except FileNotFoundError:
                pass
        for path in (tmp_path, final_path):
            try:
                path.unlink()
            except FileNotFoundError:
                pass

    def compact(self) -> Optional[str]:
        """Major-compact every current SSTable into one, dropping tombstones."""
        with self._maintenance_lock:
            with self._state_lock:
                names = list(self.manifest.sstables)
                if len(names) < 2:
                    return None
                tables = [self._open_sstables[name] for name in names]

            merged = compact_all(tables)

            new_name = self.manifest.allocate_name("sstable")
            final_path = self.directory / new_name
            tmp_path = self.directory / f"{new_name}.tmp"
            new_table: Optional[SSTable] = None
            try:
                write_sstable(tmp_path, merged)
                os.replace(tmp_path, final_path)
                new_table = SSTable(final_path)

                with self._read_lock:
                    with self._state_lock:
                        previous_names = list(self.manifest.sstables)
                        self.manifest.sstables = [new_name]
                        try:
                            self.manifest.save()  # commit point
                        except BaseException:
                            self.manifest.sstables = previous_names
                            raise

                        for name in names:
                            old_table = self._open_sstables.pop(name, None)
                            if old_table is not None:
                                try:
                                    old_table.close()
                                except OSError:
                                    pass
                            try:
                                (self.directory / name).unlink()
                            except FileNotFoundError:
                                pass
                        self._open_sstables[new_name] = new_table
                return new_name
            except BaseException:
                for path in (tmp_path, final_path):
                    try:
                        path.unlink()
                    except FileNotFoundError:
                        pass
                if new_table is not None:
                    try:
                        new_table.close()
                    except OSError:
                        pass
                raise

    # -- reads ---------------------------------------------------------------

    def get(self, key: bytes) -> bytes:
        with self._read_lock:
            with self._state_lock:
                active_memtable = self.memtable
                immutable_memtables = list(self._immutable_memtables)
                sstable_names = list(self.manifest.sstables)
                sstables = [self._open_sstables[name] for name in sstable_names]

            try:
                value = active_memtable.get(key)
            except KeyError:
                pass
            else:
                if value is None:
                    raise KeyError(key)
                return value

            for memtable in immutable_memtables:
                try:
                    value = memtable.get(key)
                except KeyError:
                    continue
                if value is None:
                    raise KeyError(key)
                return value

            for table in sstables:  # manifest order is newest first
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
        """Yield (key, value) pairs for live keys in [start, end), ascending."""
        with self._read_lock:
            yield from self._scan_sources(start, end)

    def _scan_sources(
        self, start: Optional[bytes], end: Optional[bytes]
    ) -> Iterator[tuple[bytes, bytes]]:

        def bounded(raw: Iterator[tuple[bytes, Optional[bytes]]]):
            for key, value in raw:
                if start is not None and key < start:
                    continue
                yield key, value

        with self._state_lock:
            active_memtable = self.memtable
            immutable_memtables = list(self._immutable_memtables)
            sstable_names = list(self.manifest.sstables)
            sstables = [self._open_sstables[name] for name in sstable_names]

        sources: list[Iterator[tuple[bytes, Optional[bytes]]]] = [
            iter(active_memtable.items_from(start))
        ]
        sources.extend(iter(memtable.items_from(start)) for memtable in immutable_memtables)
        sources.extend(bounded(table.iter_entries()) for table in sstables)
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
            key, rank, value = heapq.heappop(heap)
            advance(rank)
            while heap and heap[0][0] == key:
                _, older_rank, _ = heapq.heappop(heap)
                advance(older_rank)
            if end is not None and key >= end:
                break
            if value is not None:
                yield key, value

    # -- lifecycle -------------------------------------------------------

    def close(self) -> None:
        with self._maintenance_lock:
            with self._read_lock:
                with self._state_lock:
                    if self._closed:
                        return
                    self._wal.close()
                    for table in self._open_sstables.values():
                        table.close()
                    self._closed = True

    def __enter__(self) -> "LSMTree":
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.close()
