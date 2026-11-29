"""Auditable random material for OOXML encryption.

An encryption attempt consumes several independent random values (salts, the
verifier input, the intermediate secret key and the integrity key).  A retry
must never reuse a value that was already handed to a failed attempt.  This
module provides an injectable material provider plus a small SQLite ledger
that records, per wrapping attempt, the purpose, length and one-shot state of
every requested value.

Only SHA-256 fingerprints are persisted.  Passwords, derived keys and complete
random values are never written to the ledger or to logs.  The normal password
derivation and AES routines are unchanged; this module only supplies the
random inputs that the OOXML writer asks for.
"""

from __future__ import annotations

import hashlib
import inspect
import json
import logging
import os
import secrets
import sqlite3
import threading
import time
import uuid
import weakref
from contextlib import contextmanager
from dataclasses import dataclass
from enum import Enum
from typing import Any, Callable, Iterable, Iterator, Mapping, Protocol, runtime_checkable

from msoffcrypto import exceptions

logger = logging.getLogger(__name__)
logger.addHandler(logging.NullHandler())


class MaterialPurpose(str, Enum):
    """Purposes for random values consumed by an OOXML wrapping attempt."""

    PASSWORD_SALT = "password_salt"
    VERIFIER_HASH_INPUT = "verifier_hash_input"
    SECRET_KEY = "secret_key"
    KEY_DATA_SALT = "key_data_salt"
    INTEGRITY_SALT = "integrity_salt"

    @classmethod
    def coerce(cls, purpose: "MaterialPurpose | str") -> "MaterialPurpose":
        if isinstance(purpose, cls):
            return purpose
        if not isinstance(purpose, str):
            raise TypeError("material purpose must be a string or MaterialPurpose")
        normalized = purpose.strip().lower().replace("-", "_").replace(" ", "_")
        aliases = {
            "salt": cls.PASSWORD_SALT,
            "password": cls.PASSWORD_SALT,
            "password_salt_value": cls.PASSWORD_SALT,
            "verifier": cls.VERIFIER_HASH_INPUT,
            "verifier_input": cls.VERIFIER_HASH_INPUT,
            "key": cls.SECRET_KEY,
            "secret": cls.SECRET_KEY,
            "key_data": cls.KEY_DATA_SALT,
            "data_salt": cls.KEY_DATA_SALT,
            "integrity": cls.INTEGRITY_SALT,
            "hmac_salt": cls.INTEGRITY_SALT,
        }
        if normalized in aliases:
            return aliases[normalized]
        try:
            return cls(normalized)
        except ValueError as exc:
            raise ValueError("unknown material purpose: {!r}".format(purpose)) from exc


class MaterialState(str, Enum):
    """Lifecycle of a wrapping attempt or one of its material requests."""

    REQUESTED = "requested"
    RESERVED = "reserved"
    COMMITTED = "committed"
    ABANDONED = "abandoned"
    FAILED = "failed"


@runtime_checkable
class MaterialSource(Protocol):
    """Canonical interface for an injectable source of random bytes."""

    def get_material(self, purpose: MaterialPurpose, length: int) -> bytes:
        """Return exactly ``length`` fresh random bytes for ``purpose``."""


class SecretsMaterialSource:
    """Default source backed by :func:`secrets.token_bytes`."""

    def get_material(self, purpose: MaterialPurpose, length: int) -> bytes:
        return secrets.token_bytes(length)


def _call_compatible(func: Callable[..., Any], variants: Iterable[tuple[Any, ...]]) -> Any:
    """Call ``func`` with the first argument shape its signature accepts."""

    variants = tuple(variants)
    try:
        signature = inspect.signature(func)
    except (TypeError, ValueError):
        return func(*variants[-1])
    for args in variants:
        try:
            signature.bind(*args)
        except TypeError:
            continue
        return func(*args)
    return func(*variants[-1])


def _draw_material(source: Any, purpose: MaterialPurpose, length: int) -> bytes:
    """Adapt the common random-source shapes to the canonical interface."""

    if source is None:
        source = SecretsMaterialSource()

    value = None
    for name in ("get_material", "material_bytes", "get_random_bytes", "token_bytes", "randbytes"):
        method = getattr(source, name, None)
        if callable(method):
            if name in ("get_material", "material_bytes", "get_random_bytes"):
                value = _call_compatible(method, ((purpose, length), (length,)))
            else:
                value = _call_compatible(method, ((length,),))
            break
    if value is None and callable(source):
        value = _call_compatible(source, ((purpose, length), (length,)))
    if value is None:
        raise TypeError(
            "random material source must provide get_material(), token_bytes(), "
            "randbytes() or be callable"
        )

    if not isinstance(value, (bytes, bytearray, memoryview)):
        raise exceptions.MaterialSourceError(
            "random material source returned {}".format(type(value).__name__)
        )
    value = bytes(value)
    if len(value) != length:
        raise exceptions.MaterialSourceError(
            "random material source returned {} bytes, expected {}".format(
                len(value), length
            )
        )
    return value


def _fingerprint(purpose: MaterialPurpose, length: int, value: bytes) -> str:
    digest = hashlib.sha256()
    digest.update(b"msoffcrypto-material-v1\0")
    digest.update(purpose.value.encode("ascii"))
    digest.update(b"\0")
    digest.update(str(length).encode("ascii"))
    digest.update(b"\0")
    digest.update(value)
    return digest.hexdigest()


_ACTIVE_SESSIONS: set[str] = set()
_ACTIVE_SESSIONS_LOCK = threading.Lock()


def _mark_session_active(session_id: str) -> None:
    with _ACTIVE_SESSIONS_LOCK:
        _ACTIVE_SESSIONS.add(session_id)


def _mark_session_inactive(session_id: str) -> None:
    with _ACTIVE_SESSIONS_LOCK:
        _ACTIVE_SESSIONS.discard(session_id)


def _session_is_active(session_id: str) -> bool:
    with _ACTIVE_SESSIONS_LOCK:
        return session_id in _ACTIVE_SESSIONS


def _pid_is_alive(pid: int) -> bool:
    if pid == os.getpid():
        return True
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False
    return True


def _reason_text(reason: Any) -> str | None:
    if reason is None:
        return None
    if isinstance(reason, BaseException):
        return type(reason).__name__
    text = str(reason)
    return text[:200]


_SCHEMA = """
CREATE TABLE IF NOT EXISTS material_operations (
    attempt_id TEXT PRIMARY KEY,
    operation_id TEXT NOT NULL,
    attempt INTEGER NOT NULL,
    state TEXT NOT NULL,
    session_id TEXT NOT NULL,
    owner_pid INTEGER NOT NULL,
    metadata_json TEXT,
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL,
    UNIQUE(operation_id, attempt)
);
CREATE INDEX IF NOT EXISTS material_operations_logical
    ON material_operations(operation_id, attempt);
CREATE INDEX IF NOT EXISTS material_operations_state
    ON material_operations(state);

CREATE TABLE IF NOT EXISTS material_requests (
    request_id INTEGER PRIMARY KEY AUTOINCREMENT,
    attempt_id TEXT NOT NULL REFERENCES material_operations(attempt_id),
    purpose TEXT NOT NULL,
    length INTEGER NOT NULL,
    fingerprint TEXT,
    state TEXT NOT NULL,
    reason TEXT,
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL,
    UNIQUE(attempt_id, purpose)
);
CREATE INDEX IF NOT EXISTS material_requests_attempt
    ON material_requests(attempt_id, request_id);
CREATE INDEX IF NOT EXISTS material_requests_state
    ON material_requests(state);
CREATE UNIQUE INDEX IF NOT EXISTS material_requests_one_shot
    ON material_requests(purpose, length, fingerprint)
    WHERE fingerprint IS NOT NULL;
"""


class MaterialLedger:
    """Durable, standard-library-only ledger for one-shot material.

    The ledger stores a SHA-256 fingerprint of each value, never the value
    itself.  A unique ``(purpose, length, fingerprint)`` index makes reuse of
    the same value for the same purpose impossible, even across retries,
    threads, processes and restarts.  Rows left in ``reserved`` state by a
    dead process are recovered as ``abandoned`` and can never be handed out
    again.

    Args:
        path: SQLite database path, or ``":memory:"`` for a private ledger.
        recover: Recover stale attempts when the ledger is opened.
        timeout: SQLite busy timeout, in seconds.
    """

    def __init__(
        self,
        path: str = ":memory:",
        *,
        recover: bool = True,
        timeout: float = 30.0,
    ) -> None:
        self.path = str(path)
        self._lock = threading.RLock()
        self._closed = False
        self._conn = sqlite3.connect(
            self.path, timeout=timeout, check_same_thread=False
        )
        self._conn.row_factory = sqlite3.Row
        self._configure_connection(timeout)
        if recover:
            self.recover_stale()

    def _configure_connection(self, timeout: float) -> None:
        deadline = time.monotonic() + timeout
        with self._lock:
            while True:
                try:
                    self._conn.execute(
                        "PRAGMA busy_timeout = {}".format(int(timeout * 1000))
                    )
                    if self.path != ":memory:":
                        self._conn.execute("PRAGMA journal_mode = WAL")
                    self._conn.execute("PRAGMA synchronous = FULL")
                    self._conn.executescript(_SCHEMA)
                    return
                except sqlite3.OperationalError as exc:
                    if "locked" not in str(exc).lower() or time.monotonic() >= deadline:
                        raise
                    time.sleep(0.05)

    @contextmanager
    def _transaction(self) -> Iterator[sqlite3.Connection]:
        with self._lock:
            if self._closed:
                raise exceptions.MaterialLedgerError("material ledger is closed")
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                yield self._conn
            except BaseException:
                self._conn.rollback()
                raise
            else:
                self._conn.commit()

    def close(self) -> None:
        with self._lock:
            if not self._closed:
                self._conn.close()
                self._closed = True

    def __enter__(self) -> "MaterialLedger":
        return self

    def __exit__(self, exc_type, exc, traceback) -> None:
        self.close()

    def begin_operation(
        self,
        operation_id: str,
        *,
        session_id: str,
        owner_pid: int | None = None,
        metadata: Mapping[str, Any] | None = None,
    ) -> "MaterialAttempt":
        operation_id = str(operation_id)
        if not operation_id:
            raise ValueError("operation_id must not be empty")
        now = time.time()
        metadata_json = None
        if metadata is not None:
            metadata_json = json.dumps(dict(metadata), sort_keys=True, default=str)
        with self._transaction() as conn:
            previous = conn.execute(
                "SELECT attempt, state FROM material_operations "
                "WHERE operation_id = ? ORDER BY attempt DESC LIMIT 1",
                (operation_id,),
            ).fetchone()
            if previous is not None and previous["state"] in (
                MaterialState.REQUESTED.value,
                MaterialState.RESERVED.value,
            ):
                raise exceptions.ActiveMaterialOperationError(
                    "wrapping operation {!r} is still active".format(operation_id)
                )
            attempt = 0 if previous is None else int(previous["attempt"]) + 1
            attempt_id = "{}#{}".format(operation_id, attempt)
            conn.execute(
                "INSERT INTO material_operations "
                "(attempt_id, operation_id, attempt, state, session_id, owner_pid, "
                " metadata_json, created_at, updated_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    attempt_id,
                    operation_id,
                    attempt,
                    MaterialState.RESERVED.value,
                    session_id,
                    os.getpid() if owner_pid is None else int(owner_pid),
                    metadata_json,
                    now,
                    now,
                ),
            )
        return MaterialAttempt(
            attempt_id=attempt_id,
            operation_id=operation_id,
            attempt=attempt,
            state=MaterialState.RESERVED,
        )

    def register_request(
        self, attempt_id: str, purpose: MaterialPurpose | str, length: int
    ) -> int:
        purpose = MaterialPurpose.coerce(purpose)
        if not isinstance(length, int) or isinstance(length, bool) or length <= 0:
            raise ValueError("material length must be a positive integer")
        now = time.time()
        try:
            with self._transaction() as conn:
                cursor = conn.execute(
                    "INSERT INTO material_requests "
                    "(attempt_id, purpose, length, fingerprint, state, created_at, updated_at) "
                    "VALUES (?, ?, ?, NULL, ?, ?, ?)",
                    (
                        attempt_id,
                        purpose.value,
                        length,
                        MaterialState.REQUESTED.value,
                        now,
                        now,
                    ),
                )
                request_id = int(cursor.lastrowid)
        except sqlite3.IntegrityError as exc:
            raise exceptions.MaterialReuseError(
                "purpose {!r} already has a material request in this attempt".format(
                    purpose.value
                )
            ) from exc
        return request_id

    def activate_request(self, request_id: int, fingerprint: str) -> None:
        try:
            with self._transaction() as conn:
                cursor = conn.execute(
                    "UPDATE material_requests SET fingerprint = ?, state = ?, "
                    "updated_at = ? WHERE request_id = ? AND state = ? "
                    "AND fingerprint IS NULL",
                    (
                        fingerprint,
                        MaterialState.RESERVED.value,
                        time.time(),
                        int(request_id),
                        MaterialState.REQUESTED.value,
                    ),
                )
                if cursor.rowcount != 1:
                    raise exceptions.MaterialLedgerError(
                        "material request {} is no longer pending".format(request_id)
                    )
        except sqlite3.IntegrityError as exc:
            raise exceptions.MaterialReuseError(
                "random material was already consumed for this purpose"
            ) from exc

    def fail_request(self, request_id: int, reason: Any = None) -> None:
        with self._transaction() as conn:
            conn.execute(
                "UPDATE material_requests SET state = ?, reason = ?, updated_at = ? "
                "WHERE request_id = ? AND state IN (?, ?)",
                (
                    MaterialState.ABANDONED.value,
                    _reason_text(reason),
                    time.time(),
                    int(request_id),
                    MaterialState.REQUESTED.value,
                    MaterialState.RESERVED.value,
                ),
            )

    def commit_operation(self, attempt_id: str) -> None:
        now = time.time()
        with self._transaction() as conn:
            row = conn.execute(
                "SELECT state FROM material_operations WHERE attempt_id = ?",
                (attempt_id,),
            ).fetchone()
            if row is None:
                raise exceptions.MaterialLedgerError(
                    "unknown material attempt {!r}".format(attempt_id)
                )
            if row["state"] == MaterialState.COMMITTED.value:
                return
            if row["state"] != MaterialState.RESERVED.value:
                raise exceptions.MaterialLedgerError(
                    "cannot commit material attempt in state {!r}".format(row["state"])
                )
            pending = conn.execute(
                "SELECT COUNT(*) FROM material_requests WHERE attempt_id = ? "
                "AND state NOT IN (?, ?)",
                (
                    attempt_id,
                    MaterialState.COMMITTED.value,
                    MaterialState.RESERVED.value,
                ),
            ).fetchone()[0]
            if pending:
                raise exceptions.MaterialLedgerError(
                    "cannot commit an attempt with incomplete material requests"
                )
            conn.execute(
                "UPDATE material_requests SET state = ?, updated_at = ? "
                "WHERE attempt_id = ? AND state = ?",
                (
                    MaterialState.COMMITTED.value,
                    now,
                    attempt_id,
                    MaterialState.RESERVED.value,
                ),
            )
            conn.execute(
                "UPDATE material_operations SET state = ?, updated_at = ? "
                "WHERE attempt_id = ?",
                (MaterialState.COMMITTED.value, now, attempt_id),
            )

    def abandon_operation(self, attempt_id: str, reason: Any = None) -> None:
        now = time.time()
        with self._transaction() as conn:
            row = conn.execute(
                "SELECT state FROM material_operations WHERE attempt_id = ?",
                (attempt_id,),
            ).fetchone()
            if row is None:
                raise exceptions.MaterialLedgerError(
                    "unknown material attempt {!r}".format(attempt_id)
                )
            if row["state"] == MaterialState.ABANDONED.value:
                return
            if row["state"] == MaterialState.COMMITTED.value:
                raise exceptions.MaterialLedgerError(
                    "cannot abandon a committed material attempt"
                )
            reason_text = _reason_text(reason)
            conn.execute(
                "UPDATE material_requests SET state = ?, reason = ?, updated_at = ? "
                "WHERE attempt_id = ? AND state IN (?, ?)",
                (
                    MaterialState.ABANDONED.value,
                    reason_text,
                    now,
                    attempt_id,
                    MaterialState.REQUESTED.value,
                    MaterialState.RESERVED.value,
                ),
            )
            conn.execute(
                "UPDATE material_operations SET state = ?, updated_at = ? "
                "WHERE attempt_id = ?",
                (MaterialState.ABANDONED.value, now, attempt_id),
            )

    def recover_stale(self) -> int:
        """Abandon attempts whose owning process disappeared.

        Attempts owned by this process are recovered only when their session is
        not in the live-session registry.  Attempts owned by another process
        are left alone while that process is alive.
        """

        with self._transaction() as conn:
            rows = conn.execute(
                "SELECT attempt_id, session_id, owner_pid FROM material_operations "
                "WHERE state = ?",
                (MaterialState.RESERVED.value,),
            ).fetchall()
            stale = []
            for row in rows:
                owner_pid = int(row["owner_pid"])
                if _session_is_active(row["session_id"]):
                    continue
                if owner_pid == os.getpid() or not _pid_is_alive(owner_pid):
                    stale.append(row["attempt_id"])
            now = time.time()
            for attempt_id in stale:
                conn.execute(
                    "UPDATE material_requests SET state = ?, reason = ?, updated_at = ? "
                    "WHERE attempt_id = ? AND state IN (?, ?, ?)",
                    (
                        MaterialState.ABANDONED.value,
                        "recovered",
                        now,
                        attempt_id,
                        MaterialState.REQUESTED.value,
                        MaterialState.RESERVED.value,
                        MaterialState.FAILED.value,
                    ),
                )
                conn.execute(
                    "UPDATE material_operations SET state = ?, updated_at = ? "
                    "WHERE attempt_id = ?",
                    (MaterialState.ABANDONED.value, now, attempt_id),
                )
        if stale:
            logger.warning("recovered %d abandoned material attempt(s)", len(stale))
        return len(stale)

    def get_operation(self, operation_id: str) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM material_operations WHERE operation_id = ? "
                "ORDER BY attempt",
                (str(operation_id),),
            ).fetchall()
        return [dict(row) for row in rows]

    def operations(
        self, operation_id: str | None = None, state: MaterialState | str | None = None
    ) -> list[dict[str, Any]]:
        query = "SELECT * FROM material_operations"
        clauses = []
        params: list[Any] = []
        if operation_id is not None:
            clauses.append("operation_id = ?")
            params.append(str(operation_id))
        if state is not None:
            clauses.append("state = ?")
            params.append(MaterialState(state).value)
        if clauses:
            query += " WHERE " + " AND ".join(clauses)
        query += " ORDER BY created_at, attempt_id"
        with self._lock:
            rows = self._conn.execute(query, params).fetchall()
        return [dict(row) for row in rows]

    def materials(
        self,
        operation_id: str | None = None,
        attempt_id: str | None = None,
        purpose: MaterialPurpose | str | None = None,
        state: MaterialState | str | None = None,
    ) -> list[dict[str, Any]]:
        query = (
            "SELECT r.*, o.operation_id, o.attempt FROM material_requests AS r "
            "JOIN material_operations AS o ON o.attempt_id = r.attempt_id"
        )
        clauses = []
        params: list[Any] = []
        if operation_id is not None:
            clauses.append("o.operation_id = ?")
            params.append(str(operation_id))
        if attempt_id is not None:
            clauses.append("r.attempt_id = ?")
            params.append(str(attempt_id))
        if purpose is not None:
            clauses.append("r.purpose = ?")
            params.append(MaterialPurpose.coerce(purpose).value)
        if state is not None:
            clauses.append("r.state = ?")
            params.append(MaterialState(state).value)
        if clauses:
            query += " WHERE " + " AND ".join(clauses)
        query += " ORDER BY r.request_id"
        with self._lock:
            rows = self._conn.execute(query, params).fetchall()
        return [dict(row) for row in rows]

    def committed_fingerprints(
        self, purpose: MaterialPurpose | str | None = None
    ) -> set[tuple[str, int, str]]:
        query = (
            "SELECT purpose, length, fingerprint FROM material_requests "
            "WHERE state = ? AND fingerprint IS NOT NULL"
        )
        params: list[Any] = [MaterialState.COMMITTED.value]
        if purpose is not None:
            query += " AND purpose = ?"
            params.append(MaterialPurpose.coerce(purpose).value)
        with self._lock:
            rows = self._conn.execute(query, params).fetchall()
        return {(row["purpose"], int(row["length"]), row["fingerprint"]) for row in rows}


@dataclass(frozen=True)
class MaterialAttempt:
    """A single execution attempt of a logical wrapping operation."""

    attempt_id: str
    operation_id: str
    attempt: int
    state: MaterialState


class MaterialOperation:
    """Issue one-shot material for a single OOXML wrapping attempt."""

    def __init__(
        self,
        provider: "RandomMaterialProvider",
        attempt: MaterialAttempt,
        session_id: str,
    ) -> None:
        self._provider = provider
        self.attempt_id = attempt.attempt_id
        self.operation_id = attempt.operation_id
        self.attempt = attempt.attempt
        self.session_id = session_id
        self.state = MaterialState.RESERVED
        self._closed = False
        self._poisoned = False
        self._session_finalizer = weakref.finalize(
            self, _mark_session_inactive, session_id
        )

    def request(self, purpose: MaterialPurpose | str, length: int) -> bytes:
        """Reserve, consume and return fresh material for ``purpose``."""

        if self._closed:
            raise exceptions.MaterialLedgerError("material operation is closed")
        if self._poisoned:
            raise exceptions.MaterialLedgerError(
                "material operation is poisoned; abandon it and retry"
            )
        purpose = MaterialPurpose.coerce(purpose)
        request_id = self._provider.ledger.register_request(
            self.attempt_id, purpose, length
        )
        try:
            value = self._provider.draw(purpose, length)
            fingerprint = _fingerprint(purpose, length, value)
            self._provider.ledger.activate_request(request_id, fingerprint)
        except BaseException as exc:
            self._poisoned = True
            try:
                self._provider.ledger.fail_request(request_id, exc)
            finally:
                raise
        logger.debug(
            "material reserved operation=%s attempt=%d purpose=%s length=%d "
            "request=%d fingerprint=%s",
            self.operation_id,
            self.attempt,
            purpose.value,
            length,
            request_id,
            fingerprint[:8],
        )
        return value

    def commit(self) -> None:
        if self._closed:
            if self.state == MaterialState.COMMITTED:
                return
            raise exceptions.MaterialLedgerError("material operation is closed")
        if self._poisoned:
            raise exceptions.MaterialLedgerError(
                "material operation is poisoned; abandon it and retry"
            )
        self._provider.ledger.commit_operation(self.attempt_id)
        self.state = MaterialState.COMMITTED
        self._closed = True
        _mark_session_inactive(self.session_id)
        logger.debug(
            "material committed operation=%s attempt=%d", self.operation_id, self.attempt
        )

    def abandon(self, reason: Any = None) -> None:
        if self._closed and self.state == MaterialState.ABANDONED:
            return
        if self._closed and self.state == MaterialState.COMMITTED:
            raise exceptions.MaterialLedgerError("cannot abandon committed material")
        try:
            self._provider.ledger.abandon_operation(self.attempt_id, reason)
        finally:
            self.state = MaterialState.ABANDONED
            self._closed = True
            _mark_session_inactive(self.session_id)
        logger.debug(
            "material abandoned operation=%s attempt=%d",
            self.operation_id,
            self.attempt,
        )

    def __enter__(self) -> "MaterialOperation":
        return self

    def __exit__(self, exc_type, exc, traceback) -> None:
        if exc_type is None:
            try:
                self.commit()
            except BaseException:
                self.abandon("commit_failed")
                raise
        else:
            self.abandon(exc)


class RandomMaterialProvider:
    """Injectable source + ledger used by the OOXML encryption entry points.

    ``source`` may be any object implementing ``get_material(purpose, length)``
    (or one of the common ``token_bytes``/``randbytes``/callable shapes).  It
    is called once per material request; no value is cached or retried.
    """

    def __init__(
        self,
        source: Any = None,
        ledger: MaterialLedger | None = None,
    ) -> None:
        self.source = SecretsMaterialSource() if source is None else source
        if ledger is None:
            ledger = MaterialLedger()
        elif isinstance(ledger, (str, os.PathLike)):
            ledger = MaterialLedger(ledger)
        self.ledger = ledger
        self._source_lock = threading.Lock()
        self._closed = False

    def draw(self, purpose: MaterialPurpose | str, length: int) -> bytes:
        purpose = MaterialPurpose.coerce(purpose)
        with self._source_lock:
            try:
                return _draw_material(self.source, purpose, length)
            except exceptions.MaterialError:
                raise
            except Exception as exc:
                raise exceptions.MaterialSourceError(
                    "random material source failed"
                ) from exc

    def open_operation(
        self,
        operation_id: str | None = None,
        *,
        metadata: Mapping[str, Any] | None = None,
    ) -> MaterialOperation:
        if self._closed:
            raise exceptions.MaterialLedgerError("material provider is closed")
        operation_id = operation_id or "enc-{}".format(uuid.uuid4().hex)
        session_id = uuid.uuid4().hex
        _mark_session_active(session_id)
        try:
            attempt = self.ledger.begin_operation(
                operation_id, session_id=session_id, metadata=metadata
            )
        except BaseException:
            _mark_session_inactive(session_id)
            raise
        return MaterialOperation(self, attempt, session_id)

    @contextmanager
    def operation(
        self,
        operation_id: str | None = None,
        *,
        metadata: Mapping[str, Any] | None = None,
    ) -> Iterator[MaterialOperation]:
        operation = self.open_operation(operation_id, metadata=metadata)
        with operation:
            yield operation

    def close(self) -> None:
        self._closed = True

    def __enter__(self) -> "RandomMaterialProvider":
        return self

    def __exit__(self, exc_type, exc, traceback) -> None:
        self.close()


MaterialProvider = RandomMaterialProvider
SecretsRandomMaterialProvider = RandomMaterialProvider


def make_provider(
    material_provider: Any = None,
    *,
    ledger: MaterialLedger | None = None,
    ledger_path: str | None = None,
    random_source: Any = None,
) -> RandomMaterialProvider:
    """Normalise the injection spellings accepted by the encryption API."""

    injected_ledger = ledger
    if injected_ledger is None and ledger_path is not None:
        injected_ledger = MaterialLedger(ledger_path)
    elif isinstance(injected_ledger, (str, os.PathLike)):
        injected_ledger = MaterialLedger(injected_ledger)
    if isinstance(material_provider, RandomMaterialProvider):
        if injected_ledger is not None and material_provider.ledger is not injected_ledger:
            raise ValueError("material_provider and ledger refer to different ledgers")
        if random_source is not None and material_provider.source is not random_source:
            raise ValueError("material_provider and random_source specify different sources")
        return material_provider
    if material_provider is not None:
        if random_source is not None and random_source is not material_provider:
            raise ValueError("material_provider and random_source specify different sources")
        random_source = material_provider
    return RandomMaterialProvider(source=random_source, ledger=injected_ledger)
