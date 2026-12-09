"""
mvcc.py — a multi-version, transactional layer over any StorageEngine.

Turns a single-version key-value store into a multi-version one so concurrent readers see a
consistent snapshot while writers add new versions (the CockroachDB / TiKV "MVCC on KV" model).

Versioned key layout (one physical key per version):
    userKey + SEP + descTs   ->   value | TOMBSTONE
where descTs = 016x of (MAX_TS - commitTs) so NEWER versions sort FIRST within a userKey. A
snapshot read at timestamp T seeks the first version with commitTs <= T. The version suffix is
fixed length (SEP + 16 hex), so userKeys may themselves contain SEP (e.g. relational index keys).

Writes are buffered in a Transaction and flushed at commit, all under one commit timestamp, via
an atomic write_batch (so a row + its index entries land together). Commit performs a write-write
conflict check (snapshot isolation, first-committer-wins).
"""

import os
import sys
import threading
from bisect import bisect_left

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from storage_engine import WriteOp  # type: ignore

_MAX_TS = (1 << 63) - 1
_SEP = chr(0)
_HI16 = "f" * 16
_HI_CHAR = chr(0x10FFFF)
_SUFFIX_LEN = 1 + 16
TOMBSTONE = " __DELETED__"


class ConflictException(Exception):
    def __init__(self, key, conflict_ts, read_ts):
        super().__init__(
            f"write-write conflict on key {key!r}: committed at ts={conflict_ts} "
            f"after this txn's snapshot ts={read_ts} (abort and retry)")


class TimestampOracle:
    def __init__(self, start: int = 0):
        self._counter = start
        self._lock = threading.Lock()

    def next(self) -> int:
        with self._lock:
            self._counter += 1
            return self._counter

    def current(self) -> int:
        return self._counter


def _version_key(user_key: str, ts: int) -> str:
    return user_key + _SEP + format(_MAX_TS - ts, "016x")


def _ts_from_version_key(vkey: str) -> int:
    return _MAX_TS - int(vkey[-16:], 16)


def _user_key_from_version_key(vkey: str) -> str:
    return vkey[:-_SUFFIX_LEN]


class MVCCEngine:
    def __init__(self, engine):
        self._engine = engine
        max_ts = self._recover_max_ts()
        self._oracle = TimestampOracle(max_ts)
        self._last_commit_ts = max_ts
        self._commit_lock = threading.Lock()
        self._readers_lock = threading.Lock()
        self._active_readers: dict[int, int] = {}
        self._next_reader_id = 1
        self._gc_lock = threading.Lock()

    def begin(self) -> "Transaction":
        read_ts = self._last_commit_ts
        with self._readers_lock:
            reader_id = self._next_reader_id
            self._next_reader_id += 1
            self._active_readers[reader_id] = read_ts
        return Transaction(self, read_ts, reader_id)

    def last_commit_ts(self) -> int:
        return self._last_commit_ts

    def active_reader_count(self) -> int:
        with self._readers_lock:
            return len(self._active_readers)

    def _release_reader(self, reader_id: int | None) -> None:
        if reader_id is None:
            return
        with self._readers_lock:
            self._active_readers.pop(reader_id, None)

    def _active_reader_timestamps(self) -> list[int]:
        with self._readers_lock:
            return sorted(set(self._active_readers.values()))

    @staticmethod
    def _required_by_snapshot(ts: int, newer_ts: int, snapshots: list[int]) -> bool:
        # A version at ts is the newest visible version for R when ts <= R < newer_ts.
        index = bisect_left(snapshots, ts)
        return index < len(snapshots) and snapshots[index] < newer_ts

    # ---- snapshot reads ---------------------------------------------------

    def _read(self, user_key: str, read_ts: int):
        lo = _version_key(user_key, read_ts)            # newest version <= read_ts is first
        hi = user_key + _SEP + _HI16
        for _k, v in self._engine.scan(lo, hi):
            return None if v == TOMBSTONE else v
        return None

    def _scan(self, lo_user: str, hi_user: str, read_ts: int):
        out = []
        cur = None
        resolved = False
        for k, v in self._engine.scan(lo_user, hi_user + _HI_CHAR):
            uk = _user_key_from_version_key(k)
            ts = _ts_from_version_key(k)
            if uk != cur:
                cur = uk
                resolved = False
            if resolved:
                continue
            if ts > read_ts:
                continue
            resolved = True
            if v != TOMBSTONE:
                out.append((uk, v))
        return out

    def _newest_committed_ts(self, user_key: str) -> int:
        for k, _v in self._engine.scan(user_key + _SEP, user_key + _SEP + _HI16):
            return _ts_from_version_key(k)
        return 0

    # ---- commit (atomic + conflict check) ---------------------------------

    def _commit(self, read_ts: int, writes: dict) -> int:
        with self._commit_lock:
            for key in writes:
                newest = self._newest_committed_ts(key)
                if newest > read_ts:
                    raise ConflictException(key, newest, read_ts)
            commit_ts = self._oracle.next()
            ops = [WriteOp.put(_version_key(k, commit_ts), v) for k, v in writes.items()]
            self._engine.write_batch(ops)
            self._last_commit_ts = commit_ts
            return commit_ts

    # ---- GC ---------------------------------------------------------------

    def vacuum(self, low_water_ts: int | None = None) -> int:
        """Collect versions no active snapshot can read.

        Active transactions contribute their fixed start timestamp.  For each user
        key, the newest physical version remains for new readers, and the newest
        version visible to each active snapshot remains for that transaction.
        An explicit low water mark keeps the historical sweep boundary: versions
        above it and the newest version at or below it are retained.
        """
        with self._gc_lock:
            snapshots = self._active_reader_timestamps()
            entries = list(self._engine.scan("", _HI_CHAR))
            to_delete: list[str] = []
            prev_user_key: str | None = None
            newer_ts = _MAX_TS + 1
            kept_low_floor = False

            for version_key, _value in entries:
                user_key = _user_key_from_version_key(version_key)
                ts = _ts_from_version_key(version_key)

                if user_key != prev_user_key:
                    prev_user_key = user_key
                    newer_ts = _MAX_TS + 1
                    kept_low_floor = False
                    keep = True  # Newest version of this user key.
                else:
                    keep = self._required_by_snapshot(ts, newer_ts, snapshots)

                if low_water_ts is not None:
                    if ts > low_water_ts:
                        keep = True
                    elif not kept_low_floor:
                        keep = True
                        kept_low_floor = True

                if not keep:
                    to_delete.append(version_key)
                newer_ts = ts

            deleted = 0
            for version_key in to_delete:
                self._engine.delete(version_key)
                deleted += 1
            return deleted

    def version_count(self) -> int:
        return sum(1 for _ in self._engine.scan("", _HI_CHAR))

    def _recover_max_ts(self) -> int:
        mx = 0
        for k, _v in self._engine.scan("", _HI_CHAR):
            ts = _ts_from_version_key(k)
            if ts > mx:
                mx = ts
        return mx


class Transaction:
    def __init__(self, mvcc: MVCCEngine, read_ts: int, reader_id: int | None = None):
        self._mvcc = mvcc
        self._read_ts = read_ts
        self._writes = {}          # key -> value | TOMBSTONE (insertion-ordered)
        self._finished = False
        self._commit_ts = -1
        self._reader_id = reader_id

    @property
    def read_ts(self) -> int:
        return self._read_ts

    @property
    def commit_ts(self) -> int:
        return self._commit_ts

    def has_writes(self) -> bool:
        return bool(self._writes)

    def get(self, key: str):
        self._ensure_active()
        if key in self._writes:
            v = self._writes[key]
            return None if v == TOMBSTONE else v
        return self._mvcc._read(key, self._read_ts)

    def scan(self, lo_key: str, hi_key: str):
        merged = {}
        for k, v in self._mvcc._scan(lo_key, hi_key, self._read_ts):
            merged[k] = v
        for k, v in self._writes.items():           # overlay own writes
            if k < lo_key or k > hi_key:
                continue
            if v == TOMBSTONE:
                merged.pop(k, None)
            else:
                merged[k] = v
        return sorted(merged.items())

    def put(self, key: str, value: str):
        self._ensure_active()
        self._writes[key] = value

    def delete(self, key: str):
        self._ensure_active()
        self._writes[key] = TOMBSTONE

    def commit(self) -> int:
        self._ensure_active()
        self._finished = True
        try:
            self._commit_ts = self._mvcc._commit(self._read_ts, self._writes)
            return self._commit_ts
        finally:
            self._mvcc._release_reader(self._reader_id)

    def rollback(self):
        self._finished = True
        self._writes = {}
        self._mvcc._release_reader(self._reader_id)

    def __del__(self):
        # Unreferenced one-shot read handles release their snapshot on collection.
        try:
            if not self._finished and self._reader_id is not None:
                self._mvcc._release_reader(self._reader_id)
        except Exception:
            pass

    def _ensure_active(self):
        if self._finished:
            raise RuntimeError("transaction already finished")
