"""
shard_store.py — the per-shard MVCC state machine driven by Raft.

Each shard replica owns one of these: an LSMEngine plus the MVCC versioning rules. The crucial
property for replicated MVCC is **deterministic apply** — the leader assigns the commit timestamp
and the exact versioned writes, replicates that command through Raft, and every replica applies the
identical versioned puts. No replica invents a timestamp, so all replicas converge byte-for-byte.

Reuses the version-key encoding from mvcc.py so the single-node and distributed paths share one
on-disk format.
"""

import hashlib
import json
import threading
from typing import Any, Optional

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
_TERMINAL_PREFIX = "\x00__terminal__\x00"
_INTERNAL_PREFIXES = (_INTENT_PREFIX, _TERMINAL_PREFIX)

TERMINAL_COMMITTED = "committed"
TERMINAL_ABORTED = "aborted"

_OP_ALIASES = {
    "prepared": "prepare",
    "prepares": "prepare",
    "committed": "commit",
    "commits": "commit",
    "aborted": "abort",
    "cancel": "abort",
    "cancelled": "abort",
    "canceled": "abort",
    "rollback": "abort",
}


def normalize_writes(writes: Any) -> list[list[Any]]:
    """Normalize a ``{key: value}`` mapping or ``[[key, value], ...]`` payload."""
    items = writes.items() if isinstance(writes, dict) else writes
    return [[str(key), value] for key, value in items]


def prepare_fingerprint(txn_id: str, commit_ts: int, writes: Any) -> str:
    """Stable content identity for a PREPARE request carrying the same transaction id."""
    payload = {
        "txn_id": txn_id,
        "commit_ts": commit_ts,
        "writes": normalize_writes(writes),
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def identity_conflict(txn_id: str, existing: str, received: str,
                      terminal_status: Optional[str] = None) -> dict:
    response = {
        "ok": False,
        "error": "request_identity_conflict",
        "code": "idempotency_key_content_mismatch",
        "txn_id": txn_id,
        "message": "same transaction/request identity was reused with different content",
        "existing_fingerprint": existing,
        "received_fingerprint": received,
    }
    if terminal_status is not None:
        response["terminal_status"] = terminal_status
    return response


class ShardStore:
    def __init__(self, data_dir: str):
        self.engine = LSMEngine(data_dir)
        self._lock = threading.RLock()
        # txn_id -> (commit_ts, writes_list) for prepared-but-not-resolved 2PC intents, rebuilt from
        # the replicated intent keys on restart (so a recovered replica knows what's locked).
        self._intents: dict[str, dict] = {}
        # Durable terminal decisions and the winning PREPARE fingerprint. Redelivered old messages
        # answer from this ledger instead of recreating an intent after the transaction is terminal.
        self._terminals: dict[str, dict] = {}
        self._recover_intents()
        self._recover_terminals()
        self._reconcile_terminal_intents()
        self._last_ts = self._recover_max_ts()

    @staticmethod
    def _intent_key(txn_id: str) -> str:
        return _INTENT_PREFIX + txn_id

    @staticmethod
    def _terminal_key(txn_id: str) -> str:
        return _TERMINAL_PREFIX + txn_id

    def _recover_intents(self) -> None:
        for k, v in self.engine.scan(_INTENT_PREFIX, _INTENT_PREFIX + _HI_CHAR):
            rec = json.loads(v)
            txn_id = k[len(_INTENT_PREFIX):]
            writes = normalize_writes(rec.get("writes", []))
            fingerprint = rec.get("fingerprint") or prepare_fingerprint(
                txn_id, rec["commit_ts"], writes)
            self._intents[txn_id] = {
                "commit_ts": rec["commit_ts"],
                "writes": writes,
                "read_ts": rec.get("read_ts"),
                "fingerprint": fingerprint,
            }

    def _recover_terminals(self) -> None:
        for k, v in self.engine.scan(_TERMINAL_PREFIX, _TERMINAL_PREFIX + _HI_CHAR):
            rec = json.loads(v)
            self._terminals[rec["txn_id"]] = rec

    def _reconcile_terminal_intents(self) -> None:
        # A confirmed terminal record wins over any stale intent rebuilt from older state.
        for txn_id in self._terminals:
            if self._intents.pop(txn_id, None) is not None:
                self.engine.delete(self._intent_key(txn_id))

    def _recover_max_ts(self) -> int:
        mx = 0
        for k, _v in self.engine.scan("", _HI_CHAR):
            if k.startswith(_INTERNAL_PREFIXES):
                continue
            ts = _ts_from_version_key(k)
            if ts > mx:
                mx = ts
        return mx

    # ---- apply (runs on every replica, in Raft log order) ------------------

    def apply(self, command: dict) -> dict:
        """Deterministic state-machine apply. Commands:
          legacy single-shard commit: {"ts", "writes"}
          2PC prepare:                {"op":"prepare", "txn_id", "commit_ts", "writes"}
          2PC commit:                 {"op":"commit", "txn_id"}   (writes come from the stored intent)
          2PC abort:                  {"op":"abort", "txn_id"}
        writes = [[user_key, value_or_None], ...]; None encodes a delete (tombstone).

        Returns a verifiable result for the original apply or a redelivered replay."""
        op = command.get("op") or command.get("type") or command.get("action") or command.get("method")
        op = _OP_ALIASES.get(op, op)
        if op in ("noop", "config"):
            return {"ok": True, "op": op, "applied": False}
        if op == "prepare":
            return self._apply_prepare(command)
        if op == "commit":
            return self._apply_commit(command)
        if op == "abort":
            return self._apply_abort(command)

        ts = command["ts"]
        ops = [WriteOp.put(_version_key(k, ts), TOMBSTONE if v is None else v)
               for k, v in command["writes"]]
        if ops:
            self.engine.write_batch(ops)
        with self._lock:
            if ts > self._last_ts:
                self._last_ts = ts
        return {"ok": True, "status": "committed", "ts": ts, "key_count": len(command["writes"])}

    def handle_message(self, message: dict) -> dict:
        """Entry point for a redelivered queue message. Accepts the Raft command shape or common
        ``{"type": "prepare|commit|cancel", "txn_id": ...}`` envelopes."""
        command = dict(message)
        if "txn_id" not in command and command.get("request_id") is not None:
            command["txn_id"] = command["request_id"]
        return self.apply(command)

    def _apply_prepare(self, command: dict) -> dict:
        txn_id = command["txn_id"]
        commit_ts = command["commit_ts"]
        writes = normalize_writes(command["writes"])
        fingerprint = command.get("fingerprint") or prepare_fingerprint(txn_id, commit_ts, writes)

        with self._lock:
            terminal = self._terminals.get(txn_id)
            if terminal is not None:
                if terminal.get("fingerprint") != fingerprint:
                    return identity_conflict(
                        txn_id, terminal.get("fingerprint", ""), fingerprint, terminal["status"])
                return self._terminal_prepare_result(terminal)

            intent = self._intents.get(txn_id)
            if intent is not None:
                if intent["fingerprint"] != fingerprint:
                    return identity_conflict(txn_id, intent["fingerprint"], fingerprint)
                return {
                    "ok": True, "status": "prepared", "txn_id": txn_id,
                    "commit_ts": commit_ts, "key_count": len(writes),
                    "idempotent": True, "replayed": True,
                }

            record = {
                "commit_ts": commit_ts,
                "writes": writes,
                "read_ts": command.get("read_ts"),
                "fingerprint": fingerprint,
            }
            self.engine.set(self._intent_key(txn_id), json.dumps(record, ensure_ascii=False))
            self._intents[txn_id] = record
            return {
                "ok": True, "status": "prepared", "txn_id": txn_id,
                "commit_ts": commit_ts, "key_count": len(writes),
                "idempotent": False, "replayed": False,
            }

    def _apply_commit(self, command: dict) -> dict:
        txn_id = command["txn_id"]
        with self._lock:
            terminal = self._terminals.get(txn_id)
            if terminal is not None:
                if terminal["status"] == TERMINAL_COMMITTED:
                    return self._terminal_commit_result(terminal)
                return {
                    "ok": False, "error": "terminal_state_conflict", "code": "commit_after_abort",
                    "txn_id": txn_id, "terminal_status": TERMINAL_ABORTED,
                    "message": "commit arrives after the transaction was durably aborted",
                    "idempotent": True,
                }

            intent = self._intents.get(txn_id)
            if intent is None:
                self.engine.delete(self._intent_key(txn_id))  # idempotent legacy/no-intent path
                return {"ok": True, "status": "committed", "txn_id": txn_id,
                        "idempotent": True, "known_intent": False}

            commit_ts = intent["commit_ts"]
            writes = intent["writes"]
            terminal = {
                "txn_id": txn_id,
                "status": TERMINAL_COMMITTED,
                "commit_ts": commit_ts,
                "writes": writes,
                "fingerprint": intent["fingerprint"],
            }
            ops = [WriteOp.put(_version_key(k, commit_ts), TOMBSTONE if v is None else v)
                   for k, v in writes]
            ops.append(WriteOp.delete(self._intent_key(txn_id)))
            ops.append(WriteOp.put(self._terminal_key(txn_id),
                                   json.dumps(terminal, ensure_ascii=False)))
            self.engine.write_batch(ops)
            self._intents.pop(txn_id, None)
            self._terminals[txn_id] = terminal
            return self._terminal_commit_result(terminal, idempotent=False)

    def _apply_abort(self, command: dict) -> dict:
        txn_id = command["txn_id"]
        with self._lock:
            terminal = self._terminals.get(txn_id)
            if terminal is not None:
                if terminal["status"] == TERMINAL_ABORTED:
                    return self._terminal_abort_result(terminal)
                return {
                    "ok": True, "status": TERMINAL_COMMITTED, "txn_id": txn_id,
                    "requested_status": TERMINAL_ABORTED,
                    "terminal_status": TERMINAL_COMMITTED,
                    "applied": False, "idempotent": True, "replayed": True,
                    "message": "abort/cancel is stale; the durable commit terminal state wins",
                    "commit_ts": terminal.get("commit_ts"),
                    "key_count": len(terminal.get("writes", [])),
                }

            intent = self._intents.get(txn_id)
            if intent is not None:
                terminal = {
                    "txn_id": txn_id,
                    "status": TERMINAL_ABORTED,
                    "commit_ts": intent["commit_ts"],
                    "writes": intent["writes"],
                    "fingerprint": intent["fingerprint"],
                }
                ops = [
                    WriteOp.delete(self._intent_key(txn_id)),
                    WriteOp.put(self._terminal_key(txn_id),
                                json.dumps(terminal, ensure_ascii=False)),
                ]
                self.engine.write_batch(ops)
                self._intents.pop(txn_id, None)
                self._terminals[txn_id] = terminal
                return self._terminal_abort_result(terminal, idempotent=False)

            terminal = {
                "txn_id": txn_id,
                "status": TERMINAL_ABORTED,
                "commit_ts": command.get("commit_ts"),
                "writes": normalize_writes(command["writes"]) if "writes" in command else [],
                "fingerprint": command.get("fingerprint"),
            }
            ops = [
                WriteOp.delete(self._intent_key(txn_id)),
                WriteOp.put(self._terminal_key(txn_id),
                            json.dumps(terminal, ensure_ascii=False)),
            ]
            self.engine.write_batch(ops)
            self._terminals[txn_id] = terminal
            return self._terminal_abort_result(terminal, idempotent=False)

    @staticmethod
    def _terminal_prepare_result(terminal: dict) -> dict:
        base = {
            "txn_id": terminal["txn_id"],
            "commit_ts": terminal.get("commit_ts"),
            "key_count": len(terminal.get("writes", [])),
            "idempotent": True,
            "replayed": True,
        }
        if terminal["status"] == TERMINAL_COMMITTED:
            return {**base, "ok": True, "status": TERMINAL_COMMITTED,
                    "terminal_status": TERMINAL_COMMITTED,
                    "keys": [key for key, _value in terminal.get("writes", [])]}
        return {**base, "ok": False, "status": TERMINAL_ABORTED,
                "terminal_status": TERMINAL_ABORTED, "error": "transaction_aborted"}

    @staticmethod
    def _terminal_commit_result(terminal: dict, idempotent: bool = True) -> dict:
        return {
            "ok": True, "status": TERMINAL_COMMITTED, "terminal_status": TERMINAL_COMMITTED,
            "txn_id": terminal["txn_id"], "commit_ts": terminal.get("commit_ts"),
            "key_count": len(terminal.get("writes", [])),
            "keys": [key for key, _value in terminal.get("writes", [])],
            "idempotent": idempotent, "replayed": idempotent,
        }

    @staticmethod
    def _terminal_abort_result(terminal: dict, idempotent: bool = True) -> dict:
        return {
            "ok": True, "status": TERMINAL_ABORTED, "terminal_status": TERMINAL_ABORTED,
            "txn_id": terminal["txn_id"], "commit_ts": terminal.get("commit_ts"),
            "key_count": len(terminal.get("writes", [])),
            "idempotent": idempotent, "replayed": idempotent,
        }

    def prepare_replay_response(self, txn_id: str, fingerprint: str) -> Optional[dict]:
        """Answer a redelivered PREPARE without proposing another Raft entry when possible."""
        with self._lock:
            terminal = self._terminals.get(txn_id)
            if terminal is not None:
                if terminal.get("fingerprint") != fingerprint:
                    return identity_conflict(
                        txn_id, terminal.get("fingerprint", ""), fingerprint, terminal["status"])
                return self._terminal_prepare_result(terminal)
            intent = self._intents.get(txn_id)
            if intent is not None:
                if intent["fingerprint"] != fingerprint:
                    return identity_conflict(txn_id, intent["fingerprint"], fingerprint)
                return {"ok": True, "status": "prepared", "txn_id": txn_id,
                        "commit_ts": intent["commit_ts"], "key_count": len(intent["writes"]),
                        "idempotent": True, "replayed": True}
        return None

    def decision_replay_response(self, txn_id: str, decision: str) -> Optional[dict]:
        """Answer a redelivered COMMIT/ABORT from the durable terminal ledger."""
        with self._lock:
            terminal = self._terminals.get(txn_id)
            if terminal is None:
                return None
            if decision == "commit":
                if terminal["status"] == TERMINAL_COMMITTED:
                    return self._terminal_commit_result(terminal)
                return {"ok": False, "error": "terminal_state_conflict", "code": "commit_after_abort",
                        "txn_id": txn_id, "terminal_status": TERMINAL_ABORTED,
                        "idempotent": True}
            if terminal["status"] == TERMINAL_ABORTED:
                return self._terminal_abort_result(terminal)
            return {"ok": True, "status": TERMINAL_COMMITTED, "txn_id": txn_id,
                    "requested_status": TERMINAL_ABORTED,
                    "terminal_status": TERMINAL_COMMITTED, "applied": False,
                    "idempotent": True, "replayed": True,
                    "commit_ts": terminal.get("commit_ts")}

    def snapshot_ts(self) -> int:
        with self._lock:
            return self._last_ts

    def intent_locking(self, key: str, exclude_txn: str) -> str | None:
        """Return the txn id of an outstanding intent that holds `key` (other than exclude_txn)."""
        with self._lock:
            for txn_id, intent in self._intents.items():
                if txn_id == exclude_txn:
                    continue
                if any(k == key for k, _v in intent["writes"]):
                    return txn_id
        return None

    def terminal_status(self, txn_id: str) -> Optional[str]:
        with self._lock:
            terminal = self._terminals.get(txn_id)
            return terminal["status"] if terminal else None

    def replay_snapshot(self, txn_id: str) -> dict:
        """Return a compact verifiable snapshot of a transaction's replay state."""
        with self._lock:
            intent = self._intents.get(txn_id)
            terminal = self._terminals.get(txn_id)
            return {
                "txn_id": txn_id,
                "has_intent": intent is not None,
                "intent_keys": [key for key, _v in intent["writes"]] if intent else [],
                "terminal_status": terminal["status"] if terminal else None,
                "commit_ts": terminal.get("commit_ts") if terminal else
                    (intent["commit_ts"] if intent else None),
                "key_count": len(terminal.get("writes", [])) if terminal else
                    (len(intent["writes"]) if intent else 0),
            }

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
            if k.startswith(_INTERNAL_PREFIXES):
                continue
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
