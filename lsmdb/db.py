"""DB orchestrator — open/get/put/delete/scan/flush/compact/close.

The only stateful, locked component. Single writer RLock; reads are lock-light
because SSTables are immutable and the manifest swap is an atomic reference.
"""

import logging
import os
import threading

from . import compaction as _compaction
from .bloom import BloomFilter
from .errors import ClosedError, CorruptionError, DatabaseLockedError
from .manifest import SSTMeta, Manifest
from .memtable import MemTable
from .merge import kway_merge
from .record import OP_DELETE, OP_PUT, encode
from .sstable import SSTableReader, SSTableWriter, _fsync_dir
from .wal import (
    WAL_PROBE_BYTES,
    WALReader,
    WALWriter,
    _full_fsync,
    probe_wal,
)

LOCK_NAME = "lsmdb.LOCK"

log = logging.getLogger("lsmdb.recovery")


class Options:
    def __init__(
        self,
        memtable_max_bytes=4 << 20,
        block_size=4 << 10,
        l0_compaction_trigger=4,
        fanout=10,
        base_level_bytes=32 << 20,
        target_file_size=8 << 20,
        bloom_fp_rate=0.01,
        sync=True,
        compaction="hybrid",      # "leveled" | "size_tiered" | "hybrid"
        memtable_impl="auto",     # "auto" | "skiplist" | "sorteddict"
        avg_record_bytes=64,
    ):
        self.memtable_max_bytes = memtable_max_bytes
        self.block_size = block_size
        self.l0_compaction_trigger = l0_compaction_trigger
        self.fanout = fanout
        self.base_level_bytes = base_level_bytes
        self.target_file_size = target_file_size
        self.bloom_fp_rate = bloom_fp_rate
        self.sync = sync
        self.compaction = compaction
        self.memtable_impl = memtable_impl
        self.avg_record_bytes = avg_record_bytes


_MISSING = object()


def _jsonable(value):
    """Convert bytes/deep containers into JSON-safe values."""
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).hex()
    if isinstance(value, tuple):
        return [_jsonable(x) for x in value]
    if isinstance(value, list):
        return [_jsonable(x) for x in value]
    if isinstance(value, dict):
        return {k: _jsonable(v) for k, v in value.items()}
    return value


class RecoveryReport(dict):
    """What ``open()`` found while classifying WAL segments.

    The report is a ``dict`` with attribute access, so callers can use either
    ``report["foreign"]`` or ``report.foreign``.  Each entry is a
    :class:`lsmdb.wal.WALInfo` (a ``str`` subclass equal to the file name) that
    carries classification details.

    Categories:

    ``confirmed``
        This database's own logs; their records were replayed (unless they were
        already obsolete and safe to skip/delete).
    ``foreign``
        Valid logs belonging to another database.  Ignored and left on disk.
    ``unconfirmed``
        Headerless/legacy (or corrupt) logs.  Ownership cannot be proven, so
        they are reported, ignored and left on disk.
    ``obsolete``
        This database's own logs already covered by SSTables; deleted.
    """

    _CATEGORIES = ("confirmed", "foreign", "unconfirmed", "obsolete")

    def __init__(self, confirmed=None, foreign=None, unconfirmed=None,
                 obsolete=None, replayed_records=0, log_number=0):
        confirmed = list(confirmed or [])
        foreign = list(foreign or [])
        unconfirmed = list(unconfirmed or [])
        obsolete = list(obsolete or [])
        warnings = []
        skipped = foreign + unconfirmed
        if foreign:
            warnings.append(
                "ignored %d WAL segment(s) belonging to another database: %s"
                % (len(foreign), ", ".join(str(x) for x in foreign))
            )
        if unconfirmed:
            warnings.append(
                "ignored %d WAL segment(s) of unconfirmed ownership: %s"
                % (len(unconfirmed), ", ".join(str(x) for x in unconfirmed))
            )
        super().__init__(
            confirmed=confirmed,
            confirmed_wals=confirmed,
            own=confirmed,
            foreign=foreign,
            foreign_wals=foreign,
            other=foreign,
            unconfirmed=unconfirmed,
            unconfirmed_wals=unconfirmed,
            unknown=unconfirmed,
            legacy=unconfirmed,
            unowned=unconfirmed,
            skipped=skipped,
            ignored=skipped,
            obsolete=obsolete,
            obsolete_wals=obsolete,
            replayed_records=replayed_records,
            replayed=replayed_records,
            records_replayed=replayed_records,
            log_number=log_number,
            confirmed_count=len(confirmed),
            foreign_count=len(foreign),
            unconfirmed_count=len(unconfirmed),
            obsolete_count=len(obsolete),
            unresolved_count=len(foreign) + len(unconfirmed),
            skipped_count=len(skipped),
            has_foreign=bool(foreign),
            has_unconfirmed=bool(unconfirmed),
            clean=not foreign and not unconfirmed,
            warnings=warnings,
        )
        self["counts"] = {
            "confirmed": len(confirmed),
            "foreign": len(foreign),
            "unconfirmed": len(unconfirmed),
            "obsolete": len(obsolete),
        }

    def __getattr__(self, name):
        try:
            return self[name]
        except KeyError:
            raise AttributeError(name)

    def __call__(self):
        # Allow both ``db.recovery_report`` and ``db.recovery_report()``.
        return self

    def to_dict(self):
        """Return a JSON-friendly summary.

        Category lists contain :class:`~lsmdb.wal.WALInfo` entries (string
        subclasses equal to the file name), so they work as names while still
        supporting ``entry["bytes_read"]``-style inspection.
        """
        out = {}
        for category in self._CATEGORIES:
            entries = self[category]
            names = [x if hasattr(x, "as_dict") else str(x) for x in entries]
            out[category] = names
            out[category + "_wals"] = list(names)
            out[category + "_count"] = len(entries)
            out[category + "_info"] = [
                _jsonable(x.as_dict()) if hasattr(x, "as_dict") else {"name": str(x)}
                for x in entries
            ]
        out["other"] = out["foreign"]
        out["unknown"] = out["unconfirmed"]
        out["legacy"] = out["unconfirmed"]
        out["unowned"] = out["unconfirmed"]
        out["own"] = out["confirmed"]
        out["skipped"] = out["foreign"] + out["unconfirmed"]
        out["ignored"] = out["skipped"]
        out["skipped_count"] = len(out["skipped"])
        for key in ("replayed_records", "replayed", "records_replayed",
                    "log_number", "unresolved_count",
                    "has_foreign", "has_unconfirmed", "clean"):
            out[key] = self[key]
        out["warnings"] = list(self["warnings"])
        out["counts"] = dict(self["counts"])
        return out


class DB:
    def __init__(self, path, options=None):
        self.path = path
        self.opt = options or Options()
        self._lock = threading.RLock()
        self._closed = False
        self._lock_fd = None
        self._active = None          # active MemTable
        self._frozen = []            # list of (MemTable, wal_path), newest last
        self._wal = None             # WALWriter for active memtable
        self._wal_id = 0
        self._manifest = None
        self._readers = {}           # file_id -> SSTableReader
        self._recovery_report = RecoveryReport()
        os.makedirs(path, exist_ok=True)
        self._acquire_lock()
        try:
            self._open()
        except Exception:
            self._release_lock()
            raise

    # ---- directory lock -------------------------------------------------
    def _acquire_lock(self):
        lock_path = os.path.join(self.path, LOCK_NAME)
        try:
            fd = os.open(lock_path, os.O_RDWR | os.O_CREAT, 0o644)
        except OSError as e:  # pragma: no cover
            raise DatabaseLockedError(str(e))
        try:
            import fcntl

            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except (ImportError, OSError):
            os.close(fd)
            raise DatabaseLockedError(
                "database already open by another process: %s" % self.path
            )
        self._lock_fd = fd

    def _release_lock(self):
        if self._lock_fd is not None:
            try:
                import fcntl

                fcntl.flock(self._lock_fd, fcntl.LOCK_UN)
            except (ImportError, OSError):
                pass
            try:
                os.close(self._lock_fd)
            except OSError:
                pass
            self._lock_fd = None

    # ---- open / recover -------------------------------------------------
    def _wal_path(self, wal_id):
        return os.path.join(self.path, "wal_%06d.log" % wal_id)

    def _open(self):
        manifest = Manifest.load(self.path)
        must_save = False
        if manifest is None:
            manifest = self._reconstruct_manifest_from_files()
            must_save = True
        # Make sure the identity exists *before* any WAL is written.  If we
        # waited until close(), a crash after the first writes would leave a
        # header-bearing WAL with no manifest to confirm it.
        if manifest.ensure_db_id():
            must_save = True
        self._manifest = manifest
        if must_save:
            manifest.save()

        # open readers for all live SSTables; drop & log unreadable files
        for level in self._manifest.levels:
            for m in list(level):
                path = os.path.join(self.path, m.filename())
                try:
                    self._readers[m.id] = SSTableReader(path)
                except (OSError, CorruptionError):
                    level.remove(m)

        # recover from WAL segments (oldest -> newest)
        self._recover_wal()

        # GC orphan sst + stale wal
        self._gc()

        # start a fresh active memtable + WAL for new writes
        self._wal_id = self._next_wal_id()
        self._active = MemTable(impl=self.opt.memtable_impl)
        self._wal = WALWriter(
            self._wal_path(self._wal_id),
            sync=self.opt.sync,
            db_id=manifest.db_id_bytes,
        )

    def _reconstruct_manifest_from_files(self):
        """Best-effort manifest from scanning sst footers (manifest lost)."""
        m = Manifest(self.path)
        max_id = -1
        max_seq = -1
        metas = []
        for name in sorted(os.listdir(self.path)):
            if not (name.startswith("sst_") and name.endswith(".sst")):
                continue
            try:
                fid = int(name[4:-4])
            except ValueError:
                continue
            try:
                r = SSTableReader(os.path.join(self.path, name))
            except (OSError, CorruptionError):
                continue
            meta = SSTMeta(
                fid, r.min_key, r.max_key,
                r.bloom.n and 0 or 0,  # seqlo unknown; recompute below
                0, 0,
            )
            # recompute seqlo/seqhi/n by scanning (manifest was lost — be safe)
            seqlo = seqhi = None
            n = 0
            for op, seqno, key, value in r.iter_all():
                n += 1
                if seqlo is None or seqno < seqlo:
                    seqlo = seqno
                if seqhi is None or seqno > seqhi:
                    seqhi = seqno
            meta.seqlo = seqlo or 0
            meta.seqhi = seqhi or 0
            meta.n = n
            r.close()
            metas.append(meta)
            max_id = max(max_id, fid)
            if seqhi is not None:
                max_seq = max(max_seq, seqhi)
        # put everything in L0 (safe: L0 allows overlap); newest (highest id) first
        metas.sort(key=lambda x: x.id, reverse=True)
        m.levels = [metas]
        m.next_file_id = max_id + 1
        m.next_seqno = max_seq + 1
        return m

    def _next_wal_id(self):
        max_id = -1
        for name in os.listdir(self.path):
            if name.startswith("wal_") and name.endswith(".log"):
                try:
                    max_id = max(max_id, int(name[4:-4]))
                except ValueError:
                    pass
        return max_id + 1

    def _recover_wal(self):
        """Replay only this database's WAL segments; classify the rest.

        A directory may contain more than one database's files (moved in from
        another working directory) as well as pre-identity legacy logs.  A WAL
        is replayed iff its ownership header names this database.  Foreign and
        legacy/unconfirmed segments are reported, never applied to queries, and
        never deleted — even when their numeric id looks "obsolete".

        WAL segments that *are* ours and have id < manifest.log_number are
        obsolete (their data is already durable in SSTables); those are the
        only WALs deleted without replay.
        """
        log_floor = self._manifest.log_number
        db_id = self._manifest.db_id_bytes

        all_wals = []  # (wal_id, name)
        for name in os.listdir(self.path):
            if name.startswith("wal_") and name.endswith(".log"):
                try:
                    wid = int(name[4:-4])
                except ValueError:
                    continue
                all_wals.append((wid, name))
        all_wals.sort()

        confirmed = []    # [(wid, name, WALInfo)] live, replayed below
        foreign = []      # [WALInfo]
        unconfirmed = []  # [WALInfo]
        obsolete = []     # [WALInfo] confirmed but already durable in SSTs

        for wid, name in all_wals:
            path = os.path.join(self.path, name)
            info = probe_wal(path, db_id, WAL_PROBE_BYTES)
            if info.kind == "confirmed":
                if wid < log_floor:
                    obsolete.append(info)
                    try:
                        os.remove(path)
                    except OSError:
                        pass
                else:
                    confirmed.append((wid, name, info))
            elif info.kind == "foreign":
                foreign.append(info)
            else:
                unconfirmed.append(info)

        max_seq = self._manifest.next_seqno - 1
        recovered = MemTable(impl=self.opt.memtable_impl)
        replayed = 0
        for wid, name, info in confirmed:  # oldest -> newest live WAL
            path = os.path.join(self.path, name)
            reader = WALReader(path, db_id=db_id)
            n = 0
            for op, seqno, key, value in reader:
                recovered.put(key, seqno, op, value)
                n += 1
                if seqno > max_seq:
                    max_seq = seqno
            info.records = n
            info.frames = n
            info.good_offset = reader.good_offset
            replayed += n
            # A torn tail in *our* WAL is expected after a crash; trim it so
            # future appends stay clean.  Never touch foreign/legacy files.
            try:
                file_size = os.path.getsize(path)
                if reader.good_offset < file_size:
                    WALReader.truncate(path, reader.good_offset)
                    info.truncated = True
                    info.good_offset = reader.good_offset
            except OSError:
                pass

        self._manifest.next_seqno = max(self._manifest.next_seqno, max_seq + 1)

        if replayed and len(recovered) > 0:
            # flush the recovered memtable to an SSTable so re-replay is bounded
            self._flush_memtable_to_sst(recovered)
            # recovered data is now durable in an SSTable; advance log_number
            # past our live WALs and drop them.  Foreign/unconfirmed ids are
            # deliberately ignored when computing this floor and deleting.
            self._manifest.log_number = (confirmed[-1][0] + 1) if confirmed else log_floor
            for wid, name, info in confirmed:
                try:
                    os.remove(os.path.join(self.path, name))
                except OSError:
                    pass
            self._manifest.save()

        self._recovery_report = RecoveryReport(
            confirmed=[info for _, _, info in confirmed],
            foreign=foreign,
            unconfirmed=unconfirmed,
            obsolete=obsolete,
            replayed_records=replayed,
            log_number=self._manifest.log_number,
        )
        if foreign or unconfirmed:
            log.warning(
                "WAL recovery in %s: %d confirmed, %d foreign ignored, "
                "%d unconfirmed ignored",
                self.path, len(confirmed), len(foreign), len(unconfirmed),
            )

    # ---- GC -------------------------------------------------------------
    def _gc(self):
        live = self._manifest.live_filenames()
        active_wals = set()  # during open, all old wals already consumed
        for name in os.listdir(self.path):
            if name.startswith("sst_") and name.endswith(".sst"):
                if name not in live:
                    try:
                        os.remove(os.path.join(self.path, name))
                    except OSError:
                        pass
            elif name.endswith(".tmp"):
                try:
                    os.remove(os.path.join(self.path, name))
                except OSError:
                    pass

    # ---- flush ----------------------------------------------------------
    def _flush_memtable_to_sst(self, memtable):
        """Write a memtable to a new L0 SSTable, register it in the manifest.

        Tombstones are KEPT (a delete must shadow older data in lower levels).
        """
        if len(memtable) == 0:
            return None
        fid = self._manifest.alloc_file_id()
        path = os.path.join(self.path, "sst_%06d.sst" % fid)
        writer = SSTableWriter(path, block_size=self.opt.block_size)
        bloom = BloomFilter.create(len(memtable), self.opt.bloom_fp_rate)
        seqlo = seqhi = None
        min_key = max_key = None
        n = 0
        for op, seqno, key, value in memtable.scan_all():
            writer.add(op, seqno, key, value)
            bloom.add(key)
            if min_key is None:
                min_key = key
            max_key = key
            if seqlo is None or seqno < seqlo:
                seqlo = seqno
            if seqhi is None or seqno > seqhi:
                seqhi = seqno
            n += 1
        writer.finalize(bloom)
        meta = SSTMeta(fid, min_key, max_key, seqlo, seqhi, n)
        # L0 ordered newest-first
        self._manifest.levels[0].insert(0, meta)
        self._readers[fid] = SSTableReader(path)
        return meta

    def flush(self):
        """Force the active memtable -> SSTable (test hook)."""
        with self._lock:
            self._check_open()
            self._do_flush_active()
            self._maybe_compact()

    def _do_flush_active(self):
        if self._active is None or len(self._active) == 0:
            return
        old_wal = self._wal
        old_wal_path = self._wal_path(self._wal_id)
        old_mem = self._active

        # rotate to a fresh active memtable + WAL BEFORE flushing so writes can
        # continue; here we flush synchronously under the lock.
        # Pick an id that cannot collide with a foreign/legacy segment that
        # appeared in the directory while this DB was open.
        self._wal_id = self._next_wal_id()
        self._active = MemTable(impl=self.opt.memtable_impl)
        self._wal = WALWriter(
            self._wal_path(self._wal_id),
            sync=self.opt.sync,
            db_id=self._manifest.db_id_bytes,
        )

        old_wal.close()
        self._flush_memtable_to_sst(old_mem)
        # Record that all WAL segments before the new active one are obsolete:
        # their data is now durable in the SSTable we just flushed + saved. If
        # we crash after this save() but before deleting old_wal_path, recovery
        # will SKIP the stale WAL (id < log_number) instead of replaying it over
        # the newer SSTables. This is the commit point for WAL obsolescence.
        self._manifest.log_number = self._wal_id
        self._manifest.save()
        # flushed memtable now durable in an SSTable -> drop its WAL segment
        try:
            os.remove(old_wal_path)
        except OSError:
            pass

    def _maybe_flush(self):
        if self._active.approx_bytes >= self.opt.memtable_max_bytes:
            self._do_flush_active()
            self._maybe_compact()

    # ---- compaction -----------------------------------------------------
    def _maybe_compact(self):
        strat = self.opt.compaction
        # L0 size-tiered (always relevant for hybrid + size_tiered)
        if strat in ("hybrid", "size_tiered"):
            self._maybe_compact_l0()
        if strat in ("hybrid", "leveled"):
            self._maybe_compact_levels()

    def _bottom_level_index(self):
        return len(self._manifest.levels) - 1

    def _maybe_compact_l0(self):
        inputs = _compaction.pick_l0(self._manifest, self.opt.l0_compaction_trigger)
        if not inputs:
            return
        self._manifest.ensure_level(1)
        # combined key range of all L0 inputs
        lo = min(m.min_key for m in inputs)
        hi = max(m.max_key for m in inputs)
        l1_overlap = _compaction.overlapping_in_level(
            self._manifest.levels[1], lo, hi
        )
        all_inputs = inputs + l1_overlap
        is_bottom = self._bottom_level_index() <= 1
        self._run_compaction(all_inputs, dest_level=1, drop_tombstones=is_bottom)

    def _maybe_compact_levels(self):
        # iterate while any level overflows; bounded by number of levels growing
        for _ in range(64):
            picked = None
            for level in range(1, len(self._manifest.levels)):
                p = _compaction.pick_leveled(
                    self._manifest, level,
                    self.opt.base_level_bytes, self.opt.fanout,
                    self.opt.avg_record_bytes,
                )
                if p:
                    picked = (level, p)
                    break
            if not picked:
                return
            level, (source, targets) = picked
            self._manifest.ensure_level(level + 1)
            inputs = [source] + targets
            is_bottom = (level + 1) >= self._bottom_level_index() and \
                len(self._manifest.levels[level + 1]) == len(targets)
            self._run_compaction(inputs, dest_level=level + 1,
                                 drop_tombstones=is_bottom)

    def _run_compaction(self, inputs, dest_level, drop_tombstones):
        new_metas, new_ids = _compaction.execute_merge(
            self.path,
            inputs,
            self._manifest.alloc_file_id,
            self.opt.target_file_size,
            self.opt.bloom_fp_rate,
            drop_tombstones,
            block_size=self.opt.block_size,
        )
        # build the new manifest: remove inputs from their levels, add new files
        input_ids = {m.id for m in inputs}
        for level in self._manifest.levels:
            level[:] = [m for m in level if m.id not in input_ids]
        self._manifest.ensure_level(dest_level)
        self._manifest.levels[dest_level].extend(new_metas)
        # keep dest level sorted by key range (levels >=1 are non-overlapping)
        if dest_level >= 1:
            self._manifest.levels[dest_level].sort(
                key=lambda m: (m.min_key if m.min_key is not None else b"")
            )

        # ATOMIC COMMIT POINT
        self._manifest.save()

        # open readers for new files, close+delete obsolete inputs
        for meta in new_metas:
            if meta.id not in self._readers:
                self._readers[meta.id] = SSTableReader(
                    os.path.join(self.path, meta.filename())
                )
        for old_id in input_ids:
            r = self._readers.pop(old_id, None)
            if r is not None:
                r.close()
            try:
                os.remove(os.path.join(self.path, "sst_%06d.sst" % old_id))
            except OSError:
                pass

    def compact(self):
        """Force a full compaction: collapse everything into the lowest level
        possible (test hook). Idempotent."""
        with self._lock:
            self._check_open()
            self._do_flush_active()
            # repeatedly run L0 and level compactions until nothing triggers
            for _ in range(256):
                before = self._snapshot_signature()
                self._force_l0()
                self._maybe_compact_levels()
                if self._snapshot_signature() == before:
                    break

    def _force_l0(self):
        """Compact L0 even below the trigger (used by compact())."""
        l0 = self._manifest.levels[0]
        if not l0:
            return
        self._manifest.ensure_level(1)
        lo = min(m.min_key for m in l0)
        hi = max(m.max_key for m in l0)
        l1_overlap = _compaction.overlapping_in_level(self._manifest.levels[1], lo, hi)
        inputs = list(l0) + l1_overlap
        is_bottom = self._bottom_level_index() <= 1
        self._run_compaction(inputs, dest_level=1, drop_tombstones=is_bottom)

    def _snapshot_signature(self):
        return tuple(
            tuple(m.id for m in level) for level in self._manifest.levels
        )

    # ---- writes ---------------------------------------------------------
    def put(self, key, value):
        if not isinstance(key, (bytes, bytearray)):
            raise TypeError("key must be bytes")
        if not isinstance(value, (bytes, bytearray)):
            raise TypeError("value must be bytes")
        key, value = bytes(key), bytes(value)
        with self._lock:
            self._check_open()
            seqno = self._manifest.alloc_seqno()
            rec = encode(OP_PUT, seqno, key, value)
            self._wal.append(rec)  # durable on return when sync=True
            self._active.put(key, seqno, OP_PUT, value)
            self._maybe_flush()

    def delete(self, key):
        if not isinstance(key, (bytes, bytearray)):
            raise TypeError("key must be bytes")
        key = bytes(key)
        with self._lock:
            self._check_open()
            seqno = self._manifest.alloc_seqno()
            rec = encode(OP_DELETE, seqno, key, b"")
            self._wal.append(rec)
            self._active.put(key, seqno, OP_DELETE, b"")
            self._maybe_flush()

    # ---- reads ----------------------------------------------------------
    def _snapshot_sources(self):
        """Under lock, snapshot the ordered source list for reads and PIN the
        readers so a concurrent compaction cannot close their file handles
        while this read is still in flight. The caller MUST call
        ``_release_readers(readers)`` exactly once when done.
        """
        with self._lock:
            self._check_open()
            mems = [self._active] + [m for m, _ in reversed(self._frozen)]
            l0 = list(self._manifest.levels[0])  # already newest-first
            levels = [list(self._manifest.levels[i])
                      for i in range(1, len(self._manifest.levels))]
            # Pin every reader we hand out. acquire() is taken under the DB lock
            # (held here), so it cannot race a retire/close on the same reader.
            readers = {}
            for fid, r in self._readers.items():
                if r.acquire():
                    readers[fid] = r
            return mems, l0, levels, readers

    @staticmethod
    def _release_readers(readers):
        """Release every pin taken by a matching _snapshot_sources call."""
        for r in readers.values():
            r.release()

    def get(self, key, default=None):
        if not isinstance(key, (bytes, bytearray)):
            raise TypeError("key must be bytes")
        key = bytes(key)
        mems, l0, levels, readers = self._snapshot_sources()
        try:
            # 1) memtables newest -> oldest
            for mem in mems:
                hit = mem.get(key)
                if hit is not None:
                    seqno, op, value = hit
                    return default if op == OP_DELETE else value

            # 2) L0 newest -> oldest (overlapping)
            for meta in l0:
                r = readers.get(meta.id)
                if r is None:
                    continue
                hit = r.get(key)
                if hit is not None:
                    seqno, op, value = hit
                    return default if op == OP_DELETE else value

            # 3) L1.. (each non-overlapping; binary search by range)
            for level in levels:
                meta = _level_find(level, key)
                if meta is None:
                    continue
                r = readers.get(meta.id)
                if r is None:
                    continue
                hit = r.get(key)
                if hit is not None:
                    seqno, op, value = hit
                    return default if op == OP_DELETE else value

            return default
        finally:
            self._release_readers(readers)

    def __contains__(self, key):
        return self.get(key, _MISSING) is not _MISSING

    def __getitem__(self, key):
        v = self.get(key, _MISSING)
        if v is _MISSING:
            raise KeyError(key)
        return v

    def __setitem__(self, key, value):
        self.put(key, value)

    def __delitem__(self, key):
        self.delete(key)

    def scan(self, lo=None, hi=None):
        """Yield (key, value) for keys in [lo, hi), sorted, deduped, no
        tombstones. Streaming."""
        if lo is not None:
            lo = bytes(lo)
        if hi is not None:
            hi = bytes(hi)
        mems, l0, levels, readers = self._snapshot_sources()
        # Pins taken in _snapshot_sources are held for the whole lazy iteration
        # and released in the finally below (on exhaustion, .close(), or GC of
        # the generator), so an overlapping compaction cannot close a reader
        # this scan is still streaming from.
        try:
            iterators = []
            for mem in mems:
                iterators.append(_mem_scan(mem, lo, hi))
            for meta in l0:
                r = readers.get(meta.id)
                if r is not None and (lo is None or meta.max_key >= lo) and \
                   (hi is None or meta.min_key < hi):
                    iterators.append(r.scan(lo, hi))
            for level in levels:
                for meta in level:
                    if (lo is None or meta.max_key >= lo) and \
                       (hi is None or meta.min_key < hi):
                        r = readers.get(meta.id)
                        if r is not None:
                            iterators.append(r.scan(lo, hi))

            for op, seqno, key, value in kway_merge(iterators,
                                                    drop_tombstones=True):
                yield key, value
        finally:
            self._release_readers(readers)

    def items(self):
        return self.scan(None, None)

    def keys(self):
        for k, _ in self.scan(None, None):
            yield k

    # ---- stats / lifecycle ---------------------------------------------
    @property
    def recovery_report(self):
        """Classification of WAL segments seen by the most recent open()."""
        return self._recovery_report

    @property
    def last_recovery(self):
        return self._recovery_report

    @property
    def recovery(self):
        return self._recovery_report

    @property
    def wal_report(self):
        return self._recovery_report

    @property
    def recovery_info(self):
        return self._recovery_report

    @property
    def last_recovery_report(self):
        return self._recovery_report

    @property
    def db_id(self):
        """Persistent random identity of this database (hex string)."""
        return self._manifest.db_id

    @property
    def database_id(self):
        return self._manifest.db_id

    @property
    def db_uuid(self):
        return self._manifest.db_id

    def stats(self):
        with self._lock:
            self._check_open()
            levels = []
            for i, level in enumerate(self._manifest.levels):
                levels.append({
                    "level": i,
                    "files": len(level),
                    "entries": sum(m.n for m in level),
                    "bytes_est": sum(m.n for m in level) * self.opt.avg_record_bytes,
                })
            return {
                "next_seqno": self._manifest.next_seqno,
                "next_file_id": self._manifest.next_file_id,
                "db_id": self._manifest.db_id,
                "memtable_entries": len(self._active),
                "memtable_bytes": self._active.approx_bytes,
                "levels": levels,
                "memtable_impl": self._active.impl,
                "recovery": self._recovery_report.to_dict(),
                "wal_recovery": self._recovery_report.to_dict(),
                "confirmed_wals": [str(x) for x in self._recovery_report.confirmed],
                "foreign_wals": [str(x) for x in self._recovery_report.foreign],
                "unconfirmed_wals": [
                    str(x) for x in self._recovery_report.unconfirmed
                ],
            }

    def _check_open(self):
        if self._closed:
            raise ClosedError("database is closed")

    def close(self):
        with self._lock:
            if self._closed:
                return
            # flush active memtable so all acknowledged writes are in SSTables
            self._do_flush_active()
            if self._wal is not None:
                self._wal.close()
            for r in self._readers.values():
                r.close()
            self._readers.clear()
            self._manifest.save()
            _fsync_dir(self.path)
            self._closed = True
        self._release_lock()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


# ---- module helpers -----------------------------------------------------
def _mem_scan(mem, lo, hi):
    """Yield (op, seqno, key, value) from a memtable in [lo, hi)."""
    if lo is None and hi is None:
        for key, (seqno, op, value) in mem:
            yield op, seqno, key, value
    else:
        for key, (seqno, op, value) in mem.range(
            lo if lo is not None else b"",
            hi if hi is not None else None,
        ):
            yield op, seqno, key, value


def _level_find(level, key):
    """Binary-search a sorted, non-overlapping level for the file whose range
    contains `key`. Returns SSTMeta or None."""
    lo, hi = 0, len(level)
    while lo < hi:
        mid = (lo + hi) // 2
        m = level[mid]
        if m.max_key < key:
            lo = mid + 1
        elif m.min_key > key:
            hi = mid
        else:
            return m
    return None


def open(path, options=None):
    return DB(path, options)
