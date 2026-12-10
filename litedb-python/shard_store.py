"""
shard_store.py — the per-shard MVCC state machine driven by Raft.

Each shard replica owns one of these: an LSMEngine plus the MVCC versioning rules. The crucial
property for replicated MVCC is **deterministic apply** — the leader assigns the commit timestamp
and the exact versioned writes, replicates that command through Raft, and every replica applies the
identical versioned puts. No replica invents a timestamp, so all replicas converge byte-for-byte.

Reuses the version-key encoding from mvcc.py so the single-node and distributed paths share one
on-disk format.
"""

import json
import threading

from lsm_engine import LSMEngine
from mvcc import (
    _HI16,
    _HI_CHAR,
    _SEP,
    TOMBSTONE,
    _ts_from_version_key,
    _user_key_from_version_key,
    _version_key,
)
from storage_engine import WriteOp

# 2PC prepared intents live as replicated keys under this prefix (sorts below user keys, which start
# with printable chars), so any replica — including a NEW leader after a leadership change — has the
# prepared writes and the conflict information. This is the Percolator / CockroachDB intent model.
_INTENT_PREFIX = "\x00__intent__\x00"


class TransactionIdentityConflict(Exception):
    """A txn id was reused for a different prepare record after its identity was fixed."""


class ShardStore:
    def __init__(self, data_dir: str):
        self.engine = LSMEngine(data_dir)
        self._lock = threading.Lock()
        self._txn_locks: dict[str, threading.Lock] = {}
        # txn_id -> (commit_ts, writes_list) for prepared-but-not-resolved 2PC intents, rebuilt from
        # the replicated intent keys on restart (so a recovered replica knows what's locked).
        self._intents: dict[str, tuple[int, list]] = {}
        self._terminal_status: dict[str, dict] = {}
        self._recover_intents()
        self._last_ts = self._recover_max_ts()

    @staticmethod
    def _intent_key(txn_id: str) -> str:
        return _INTENT_PREFIX + txn_id

    @staticmethod
    def _resolved_key(txn_id: str) -> str:
        return _INTENT_PREFIX + "resolved/" + txn_id

    def _recover_intents(self) -> None:
        for k, v in self.engine.scan(_INTENT_PREFIX, _INTENT_PREFIX + _HI_CHAR):
            rec = json.loads(v)
            txn_id = k[len(_INTENT_PREFIX):]
            if rec.get("state") in ("committed", "aborted"):
                self._terminal_status[rec["txn_id"]] = rec
            else:
                self._intents[txn_id] = (rec["commit_ts"], rec["writes"])

    def _recover_max_ts(self) -> int:
        mx = 0
        for k, _v in self.engine.scan("", _HI_CHAR):
            if k.startswith(_INTENT_PREFIX):
                continue
            ts = _ts_from_version_key(k)
            if ts > mx:
                mx = ts
        return mx

    def _txn_lock(self, txn_id: str) -> threading.Lock:
        with self._lock:
            lock = self._txn_locks.get(txn_id)
            if lock is None:
                lock = threading.Lock()
                self._txn_locks[txn_id] = lock
            return lock

    def _load_intent(self, txn_id: str) -> tuple[int, list] | None:
        raw = self.engine.get(self._intent_key(txn_id))
        if raw is None:
            return None
        record = json.loads(raw)
        return record["commit_ts"], record["writes"]

    # ---- apply (runs on every replica, in Raft log order) ------------------

    def apply(self, command: dict) -> None:
        """Deterministic state-machine apply. Commands:
          legacy single-shard commit: {"ts", "writes"}
          2PC prepare:                {"op":"prepare", "txn_id", "commit_ts", "writes"}
          2PC commit:                 {"op":"commit", "txn_id"}   (writes come from the stored intent)
          2PC abort:                  {"op":"abort", "txn_id"}
        writes = [[user_key, value_or_None], ...]; None encodes a delete (tombstone)."""
        op = command.get("op")
        if op in ("noop", "config"):
            return  # control entries (election no-op, membership change): not data
        if op == "prepare":
            txn_id, commit_ts, writes = command["txn_id"], command["commit_ts"], command["writes"]
            self._prepare_intent(txn_id, commit_ts, writes)
            return
        if op == "commit":
            txn_id = command["txn_id"]
            self._commit_prepared(txn_id)
            return
        if op == "abort":
            self._abort_prepared(command["txn_id"])
            return

        ts = command["ts"]
        ops = [WriteOp.put(_version_key(k, ts), TOMBSTONE if v is None else v)
               for k, v in command["writes"]]
        if ops:
            self.engine.write_batch(ops)
        with self._lock:
            if ts > self._last_ts:
                self._last_ts = ts

    def _commit_prepared(self, txn_id: str) -> None:
        with self._txn_lock(txn_id):
            with self._lock:
                staged = self._intents.get(txn_id)
                if txn_id in self._terminal_status:
                    return
            if staged is None:
                staged = self._load_intent(txn_id)
                if staged is None:
                    self.engine.delete(self._intent_key(txn_id))  # duplicate after resolution
                    return
                with self._lock:
                    self._intents[txn_id] = staged

            commit_ts, writes = staged
            ops = [WriteOp.put(_version_key(key, commit_ts), TOMBSTONE if value is None else value)
                   for key, value in writes]
            ops.append(WriteOp.delete(self._intent_key(txn_id)))
            terminal_record = {
                "txn_id": txn_id,
                "state": "committed",
                "commit_ts": commit_ts,
                "item_count": len(writes),
                "writes": writes,
                "keys": [key for key, _value in writes],
            }
            ops.append(WriteOp.put(self._resolved_key(txn_id), json.dumps(terminal_record)))
            self.engine.write_batch(ops)

            with self._lock:
                self._intents.pop(txn_id, None)
                self._terminal_status[txn_id] = terminal_record
                if commit_ts > self._last_ts:
                    self._last_ts = commit_ts

    def _abort_prepared(self, txn_id: str) -> None:
        with self._txn_lock(txn_id):
            with self._lock:
                terminal = self._terminal_status.get(txn_id)
                staged = self._intents.get(txn_id)
            if terminal is not None and terminal.get("state") == "committed":
                return
            item_count = len(staged[1]) if staged is not None else 0
            terminal_record = {"txn_id": txn_id, "state": "aborted", "item_count": item_count}
            ops = [
                WriteOp.delete(self._intent_key(txn_id)),
                WriteOp.put(self._resolved_key(txn_id), json.dumps(terminal_record)),
            ]
            self.engine.write_batch(ops)
            with self._lock:
                self._intents.pop(txn_id, None)
                self._terminal_status[txn_id] = terminal_record

    def _prepare_intent(self, txn_id: str, commit_ts: int, writes: list) -> None:
        with self._txn_lock(txn_id):
            with self._lock:
                terminal = self._terminal_status.get(txn_id)
                existing = self._intents.get(txn_id)
            if existing is not None:
                if existing == (commit_ts, writes):
                    return
                raise TransactionIdentityConflict(
                    f"txn {txn_id!r} was already prepared with different writes/commit_ts")

            if terminal is not None:
                if terminal.get("commit_ts") == commit_ts and terminal.get("writes") == writes:
                    return
                raise TransactionIdentityConflict(
                    f"txn {txn_id!r} reached a terminal state with a different prepare record")

            record = {"commit_ts": commit_ts, "writes": writes}
            self.engine.set(self._intent_key(txn_id), json.dumps(record))
            with self._lock:
                self._intents[txn_id] = (commit_ts, writes)

    def batch_confirmations(self, writes: list[tuple[str, object]], commit_ts: int) -> dict:
        missing = []
        confirmed_count = 0
        for key, expected in writes:
            actual = self.read(key, commit_ts)
            confirmed = actual is None if expected is None else actual == expected
            if confirmed:
                confirmed_count += 1
            else:
                missing.append(key)
        return {
            "confirmed": not missing,
            "confirmed_count": confirmed_count,
            "item_count": len(writes),
            "missing": missing,
        }

    def txn_status(self, txn_id: str) -> dict:
        with self._lock:
            staged = self._intents.get(txn_id)
            terminal = self._terminal_status.get(txn_id)
        if staged is None:
            staged = self._load_intent(txn_id)
        if terminal is not None:
            return dict(terminal)
        if staged is None:
            return {"txn_id": txn_id, "state": "unknown", "item_count": 0}
        commit_ts, writes = staged
        return {
            "txn_id": txn_id,
            "state": "prepared",
            "commit_ts": commit_ts,
            "item_count": len(writes),
            "keys": [key for key, _value in writes],
        }

    def snapshot_ts(self) -> int:
        with self._lock:
            return self._last_ts

    def intent_locking(self, key: str, exclude_txn: str) -> str | None:
        """Return the txn id of an outstanding intent that holds `key` (other than exclude_txn)."""
        with self._lock:
            for txn_id, (_cts, writes) in self._intents.items():
                if txn_id == exclude_txn:
                    continue
                if any(k == key for k, _v in writes):
                    return txn_id
        return None

    # ---- snapshot reads (leader-side; any replica could serve these) -------

    def read(self, key: str, read_ts: int):
        lo = _version_key(key, read_ts)         # newest version <= read_ts sorts first
        hi = key + _SEP + _HI16
        for _k, v in self.engine.scan(lo, hi):
            return None if v == TOMBSTONE else v
        return None

    def scan(self, lo_user: str, hi_user: str, read_ts: int) -> list[tuple[str, str]]:
        out: list[tuple[str, str]] = []
        cur = None
        resolved = False
        for k, v in self.engine.scan(lo_user, hi_user + _HI_CHAR):
            uk = _user_key_from_version_key(k)
            ts = _ts_from_version_key(k)
            if uk != cur:
                cur = uk
                resolved = False
            if resolved or ts > read_ts:
                continue
            resolved = True
            if v != TOMBSTONE:
                out.append((uk, v))
        return out

    def newest_committed_ts(self, key: str) -> int:
        for k, _v in self.engine.scan(key + _SEP, key + _SEP + _HI16):
            return _ts_from_version_key(k)
        return 0

    def close(self) -> None:
        self.engine.close()
