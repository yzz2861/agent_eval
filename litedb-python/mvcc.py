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
conflict check (snapshot isolation, first-committer-wins). Transactions opened with
``begin(serializable=True)`` additionally validate their read set at commit (point reads of
missing keys and scanned ranges included), which catches write skew and phantoms.
"""

import os
import sys
import threading
from enum import Enum

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from storage_engine import WriteOp  # type: ignore

_MAX_TS = (1 << 63) - 1
_SEP = chr(0)
_HI16 = "f" * 16
_HI_CHAR = chr(0x10FFFF)
_SUFFIX_LEN = 1 + 16
TOMBSTONE = " __DELETED__"


class ConflictException(Exception):
    def __init__(self, key, conflict_ts, read_ts, reason="write-write"):
        self.key = key
        self.conflict_ts = conflict_ts
        self.read_ts = read_ts
        self.reason = reason
        self.is_read_conflict = reason == "serializable"
        label = "serializable read conflict" if reason == "serializable" else "write-write conflict"
        super().__init__(
            f"{label} on key {key!r}: committed at ts={conflict_ts} "
            f"after this txn's snapshot ts={read_ts} (abort and retry)")


# Friendly aliases: callers sometimes name the same abort after its cause.
SerializableConflictException = ConflictException
WriteConflictException = ConflictException


class IsolationLevel(Enum):
    SNAPSHOT = "snapshot"
    SERIALIZABLE = "serializable"


TransactionMode = IsolationLevel
Isolation = IsolationLevel


_SERIALIZABLE_NAMES = {"serializable", "ssi", "serializable_snapshot_isolation"}
_SNAPSHOT_NAMES = {"snapshot", "snapshot_isolation", "si", "repeatable_read"}


def _serializable_requested(*values) -> bool:
    """Coerce the several spellings a caller may use for isolation into a bool.

    Snapshot isolation remains the default; only an explicit ``serializable=True`` (or an
    isolation/mode name such as ``"serializable"``) turns on read-set validation.
    """
    for value in values:
        if value is None:
            continue
        if isinstance(value, bool):
            return value
        labelled = getattr(value, "value", value)
        name = str(labelled).strip().lower().replace("-", "_").replace(" ", "_")
        if name in _SERIALIZABLE_NAMES:
            return True
        if name in _SNAPSHOT_NAMES:
            return False
        if name in ("true", "yes", "1", "on"):
            return True
        if name in ("false", "no", "0", "off"):
            return False
    return False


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

    def begin(self, serializable=None, isolation=None, mode=None, **kwargs) -> "Transaction":
        """Start a transaction at the current committed snapshot.

        The default is snapshot isolation (first-committer-wins on written keys). Pass
        ``serializable=True`` (or ``isolation="serializable"`` / ``mode="serializable"``) to
        additionally validate the transaction's read set at commit. That catches write skew and
        phantoms, including reads of missing keys and keys inserted into a scanned range.
        """
        requested = _serializable_requested(
            serializable, isolation, mode, kwargs.get("isolation_level"))
        for flag in ("cross_key", "cross_key_consistency", "cross_key_consistent",
                     "consistent", "strict", "strict_serializable", "serializable_mode",
                     "serializable_isolation", "ssi", "read_set_validation", "predicate_tracking"):
            if kwargs.get(flag):
                requested = _serializable_requested(kwargs[flag]) or requested
        return Transaction(self, self._last_commit_ts, serializable=requested)

    def begin_snapshot(self) -> "Transaction":
        """Explicit snapshot-isolation transaction (the historical default)."""
        return self.begin(serializable=False)

    def begin_serializable(self) -> "Transaction":
        """Serializable transaction: snapshot reads plus read-set validation at commit."""
        return self.begin(serializable=True)

    def begin_transaction(self, serializable=None, isolation=None, mode=None, **kwargs) -> "Transaction":
        """Alias for :meth:`begin` (matches the standalone ``MVCCStore`` spelling)."""
        return self.begin(serializable=serializable, isolation=isolation, mode=mode, **kwargs)

    def transaction(self, serializable=None, isolation=None, mode=None, **kwargs):
        """Context manager yielding a transaction and committing on a clean exit."""
        tx = self.begin(serializable=serializable, isolation=isolation, mode=mode, **kwargs)

        class _TxnContext:
            def __enter__(self_inner):
                return tx

            def __exit__(self_inner, exc_type, exc_val, exc_tb):
                if exc_type is not None:
                    tx.rollback()
                else:
                    tx.commit()
                return False

        return _TxnContext()

    def last_commit_ts(self) -> int:
        return self._last_commit_ts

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

    def _find_read_conflict(self, read_ts: int, read_keys, read_ranges):
        """Return ``(key, newest_ts)`` if a committed change landed in the read set."""
        for key in sorted(read_keys):                    # point reads, including missing keys
            newest = self._newest_committed_ts(key)
            if newest > read_ts:
                return key, newest
        for lo_key, hi_key in read_ranges:               # range reads (detects phantoms)
            if hi_key < lo_key:
                continue
            for version_key, _value in self._engine.scan(lo_key, hi_key + _HI_CHAR):
                ts = _ts_from_version_key(version_key)
                if ts > read_ts:
                    return _user_key_from_version_key(version_key), ts
        return None

    def _commit(self, read_ts: int, writes: dict, read_keys=None, read_ranges=None,
                serializable: bool = False) -> int:
        with self._commit_lock:
            for key in writes:
                newest = self._newest_committed_ts(key)
                if newest > read_ts:
                    raise ConflictException(key, newest, read_ts)
            if serializable:
                conflict = self._find_read_conflict(read_ts, read_keys or (), read_ranges or ())
                if conflict is not None:
                    key, newest = conflict
                    raise ConflictException(key, newest, read_ts, reason="serializable")
            commit_ts = self._oracle.next()
            ops = [WriteOp.put(_version_key(k, commit_ts), v) for k, v in writes.items()]
            self._engine.write_batch(ops)
            self._last_commit_ts = commit_ts
            return commit_ts

    # ---- GC ---------------------------------------------------------------

    def vacuum(self, low_water_ts: int) -> int:
        to_delete = []
        prev = None
        kept_floor = False
        for k, _v in self._engine.scan("", _HI_CHAR):
            uk = _user_key_from_version_key(k)
            ts = _ts_from_version_key(k)
            if uk != prev:
                prev = uk
                kept_floor = False
            if ts > low_water_ts:
                continue
            if not kept_floor:
                kept_floor = True
            else:
                to_delete.append(k)
        for k in to_delete:
            self._engine.delete(k)
        return len(to_delete)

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
    def __init__(self, mvcc: MVCCEngine, read_ts: int, serializable: bool = False):
        self._mvcc = mvcc
        self._read_ts = read_ts
        self._writes = {}          # key -> value | TOMBSTONE (insertion-ordered)
        self._serializable = _serializable_requested(serializable)
        self._read_keys = set()
        self._read_ranges = []
        self._read_ranges_seen = set()
        self._finished = False
        self._commit_ts = -1

    @property
    def read_ts(self) -> int:
        return self._read_ts

    @property
    def commit_ts(self) -> int:
        return self._commit_ts

    @property
    def serializable(self) -> bool:
        return self._serializable

    @serializable.setter
    def serializable(self, value) -> None:
        self._serializable = _serializable_requested(value)

    @property
    def read_set(self):
        """Keys point-read by this transaction (including keys that were missing)."""
        return self._read_keys

    @property
    def read_ranges(self):
        """``(lo, hi)`` ranges scanned by this transaction."""
        return self._read_ranges

    @property
    def write_set(self):
        return set(self._writes)

    def has_writes(self) -> bool:
        return bool(self._writes)

    def get(self, key: str):
        self._ensure_active()
        self._read_keys.add(key)
        if key in self._writes:
            v = self._writes[key]
            return None if v == TOMBSTONE else v
        return self._mvcc._read(key, self._read_ts)

    def scan(self, lo_key: str, hi_key: str):
        self._ensure_active()
        self._record_scan(lo_key, hi_key)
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

    def _record_scan(self, lo_key: str, hi_key: str) -> None:
        if hi_key < lo_key:
            return
        pair = (lo_key, hi_key)
        if pair not in self._read_ranges_seen:
            self._read_ranges_seen.add(pair)
            self._read_ranges.append(pair)

    def put(self, key: str, value: str):
        self._ensure_active()
        self._writes[key] = value

    set = put

    def delete(self, key: str):
        self._ensure_active()
        self._writes[key] = TOMBSTONE

    def commit(self, serializable=None) -> int:
        self._ensure_active()
        if serializable is not None:
            self._serializable = _serializable_requested(serializable)
        self._finished = True
        self._commit_ts = self._mvcc._commit(
            self._read_ts, self._writes, self._read_keys, self._read_ranges,
            serializable=self._serializable)
        return self._commit_ts

    def abort(self) -> None:
        """Alias for :meth:`rollback`."""
        self.rollback()

    def rollback(self):
        self._finished = True
        self._writes = {}

    def _ensure_active(self):
        if self._finished:
            raise RuntimeError("transaction already finished")

    def __enter__(self):
        self._ensure_active()
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        if exc_type is not None:
            self.rollback()
        elif not self._finished:
            self.commit()
        return False
