"""Reproducible, publication-gated SQLite WAL source-column migration.

The canonical records name keeps the old three-column schema until the
cutover. A complete records_v2 table is filled in small batches and kept
current by row triggers. Publication is one transaction that checks
consistency, renames the old table to records_v1, renames the complete new
table to records, and records the released generation in migration_state.
"""

from __future__ import annotations

import hashlib
import os
import sqlite3
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Sequence

DEFAULT_ROW_COUNT = 180
DEFAULT_PAYLOAD_SIZE = 2048
DEFAULT_BATCH_ROWS = 2
DEFAULT_WRITE_LOCK_LIMIT_MS = 50.0
DEFAULT_UPDATED_AT_BASE = 1_700_000_000

STATE_TABLE = "migration_state"
LEGACY_TABLE = "records"
STAGING_TABLE = "records_v2"
ARCHIVE_TABLE = "records_v1"
SOURCE_COLUMN = "source"

SEED_SOURCE = "backfill"
LIVE_SOURCE = "live-writer"
COMPAT_SOURCE = "compat-writer"

EventSink = Callable[[dict[str, Any]], None]


class MigrationError(RuntimeError):
    """Base class for migration failures."""


class MigrationConsistencyError(MigrationError):
    """Raised when the staged table is not ready for atomic publication."""


def deterministic_payload(row_id: int, size: int = DEFAULT_PAYLOAD_SIZE) -> bytes:
    """Return a deterministic, exactly size-byte payload for a seed row."""
    size = int(size)
    if size < 16:
        raise ValueError("payload size must be at least 16 bytes")
    row_id = int(row_id)
    prefix = row_id.to_bytes(8, "little", signed=False)
    filler = bytes([row_id & 0xFF]) * (size - len(prefix))
    return prefix + filler


def seed_checksum(
    row_count: int = DEFAULT_ROW_COUNT,
    payload_size: int = DEFAULT_PAYLOAD_SIZE,
    updated_at_base: int = DEFAULT_UPDATED_AT_BASE,
) -> str:
    """Checksum the deterministic initial seed visible before migration."""
    digest = hashlib.sha256()
    for row_id in range(1, int(row_count) + 1):
        digest.update(str(row_id).encode("ascii"))
        digest.update(deterministic_payload(row_id, payload_size))
        digest.update(str(int(updated_at_base) + row_id).encode("ascii"))
    return digest.hexdigest()


def checksum_legacy_rows(rows: Sequence[Any]) -> str:
    """Checksum (id, payload, updated_at) rows in read order."""
    digest = hashlib.sha256()
    for row in rows:
        digest.update(str(row[0]).encode("ascii"))
        digest.update(bytes(row[1]))
        digest.update(str(row[2]).encode("ascii"))
    return digest.hexdigest()


def connect_sqlite(
    db_path: str | Path,
    *,
    busy_timeout_ms: int = 5_000,
) -> sqlite3.Connection:
    """Open a WAL connection with explicit-transaction autocommit mode."""
    path = Path(db_path)
    if str(path) != ":memory:":
        path.parent.mkdir(parents=True, exist_ok=True)

    connection = sqlite3.connect(
        str(path),
        timeout=busy_timeout_ms / 1_000.0,
        isolation_level=None,
    )
    connection.row_factory = sqlite3.Row
    connection.execute(f"PRAGMA busy_timeout={int(busy_timeout_ms)}")
    journal_mode = connection.execute("PRAGMA journal_mode=WAL").fetchone()[0]
    if str(journal_mode).lower() != "wal":
        connection.close()
        raise MigrationError(f"SQLite did not enable WAL mode: {journal_mode!r}")
    connection.execute("PRAGMA synchronous=NORMAL")
    return connection


def seed_database(
    db_path: str | Path,
    *,
    row_count: int = DEFAULT_ROW_COUNT,
    payload_size: int = DEFAULT_PAYLOAD_SIZE,
    updated_at_base: int = DEFAULT_UPDATED_AT_BASE,
    reset: bool = False,
) -> Path:
    """Create the required 180 x 2 KiB baseline dataset."""
    path = Path(db_path)
    if reset:
        for suffix in ("", "-wal", "-shm", "-journal"):
            try:
                Path(str(path) + suffix).unlink()
            except FileNotFoundError:
                pass

    connection = connect_sqlite(path)
    try:
        connection.execute(
            f"""
            CREATE TABLE IF NOT EXISTS {LEGACY_TABLE} (
                id INTEGER PRIMARY KEY,
                payload BLOB NOT NULL,
                updated_at INTEGER NOT NULL
            )
            """
        )
        count = connection.execute(f"SELECT COUNT(*) FROM {LEGACY_TABLE}").fetchone()[0]
        if count == 0:
            connection.execute("BEGIN IMMEDIATE")
            connection.executemany(
                f"INSERT INTO {LEGACY_TABLE}(id, payload, updated_at) VALUES (?, ?, ?)",
                [
                    (
                        row_id,
                        deterministic_payload(row_id, payload_size),
                        int(updated_at_base) + row_id,
                    )
                    for row_id in range(1, int(row_count) + 1)
                ],
            )
            connection.execute("COMMIT")
        return path
    finally:
        connection.close()


def database_status(db_path: str | Path) -> dict[str, Any]:
    """Return a small JSON-serializable recovery/status snapshot."""
    connection = connect_sqlite(db_path)
    try:
        state_row = connection.execute(
            f"SELECT * FROM {STATE_TABLE} WHERE id = 1"
        ).fetchone()
        columns = [
            row["name"]
            for row in connection.execute(f"PRAGMA table_info({LEGACY_TABLE})").fetchall()
        ]
        status: dict[str, Any] = {
            "db_path": str(Path(db_path)),
            "records_columns": columns,
            "has_archive_table": bool(
                connection.execute(
                    "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?",
                    (ARCHIVE_TABLE,),
                ).fetchone()
            ),
        }
        status["state"] = dict(state_row) if state_row is not None else None
        try:
            status["records_count"] = connection.execute(
                f"SELECT COUNT(*) FROM {LEGACY_TABLE}"
            ).fetchone()[0]
        except sqlite3.Error:
            status["records_count"] = None
        return status
    finally:
        connection.close()


@dataclass(frozen=True)
class BatchResult:
    index: int
    selected_rows: int
    cursor_id: int
    wait_ms: float
    lock_hold_ms: float
    ready: bool


@dataclass
class MigrationReport:
    db_path: str
    migration_id: str
    state: str
    batch_count: int
    swept_rows: int
    cursor_id: int
    max_batch_lock_ms: float
    cutover_lock_ms: float | None
    recovered: bool
    release_token: str | None
    checks: dict[str, int] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "db_path": self.db_path,
            "migration_id": self.migration_id,
            "state": self.state,
            "batch_count": self.batch_count,
            "swept_rows": self.swept_rows,
            "cursor_id": self.cursor_id,
            "max_batch_lock_ms": round(self.max_batch_lock_ms, 3),
            "cutover_lock_ms": (
                None if self.cutover_lock_ms is None else round(self.cutover_lock_ms, 3)
            ),
            "recovered": self.recovered,
            "release_token": self.release_token,
            "checks": self.checks,
        }


def assert_lock_limit(events: Sequence[dict[str, Any]], limit_ms: float) -> float:
    """Return the maximum measured lock-hold time and enforce the SLO."""
    maximum = max(
        (
            float(event["lock_hold_ms"])
            for event in events
            if "lock_hold_ms" in event
        ),
        default=0.0,
    )
    if maximum > limit_ms:
        raise MigrationError(
            f"write-lock hold {maximum:.3f} ms exceeds {limit_ms:.3f} ms"
        )
    return maximum


class SourceMigration:
    """Run or resume the staged, trigger-mirrored source-column migration."""

    def __init__(
        self,
        db_path: str | Path,
        *,
        batch_rows: int = DEFAULT_BATCH_ROWS,
        source_label: str = SEED_SOURCE,
        event_sink: EventSink | None = None,
        busy_timeout_ms: int = 5_000,
        batch_delay_ms: float = 0.0,
    ) -> None:
        self.db_path = Path(db_path)
        self.batch_rows = max(1, int(batch_rows))
        self.source_label = str(source_label)
        self.event_sink = event_sink
        self.busy_timeout_ms = int(busy_timeout_ms)
        self.batch_delay_ms = max(0.0, float(batch_delay_ms))
        self.connection = connect_sqlite(
            self.db_path,
            busy_timeout_ms=self.busy_timeout_ms,
        )
        self.migration_id = uuid.uuid4().hex
        self.local_batch_count = 0
        self.local_swept_rows = 0
        self.max_batch_lock_ms = 0.0
        self.cutover_lock_ms: float | None = None
        self.recovered = False
        self.release_token: str | None = None
        self.last_checks: dict[str, int] = {}
        self._closed = False

    def close(self) -> None:
        if not self._closed:
            self.connection.close()
            self._closed = True

    def __enter__(self) -> "SourceMigration":
        return self

    def __exit__(self, exc_type: Any, exc: Any, traceback: Any) -> None:
        self.close()

    def emit(self, event: dict[str, Any]) -> None:
        if self.event_sink is not None:
            self.event_sink({"time": time.time(), **event})

    def get_state(self) -> dict[str, Any] | None:
        row = self.connection.execute(
            f"SELECT * FROM {STATE_TABLE} WHERE id = 1"
        ).fetchone()
        return dict(row) if row is not None else None

    def setup_schema(self) -> dict[str, Any]:
        self.connection.execute(
            f"""
            CREATE TABLE IF NOT EXISTS {STATE_TABLE} (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                migration_id TEXT NOT NULL,
                state TEXT NOT NULL CHECK (state IN ('copying', 'ready', 'published')),
                cursor_id INTEGER NOT NULL DEFAULT 0,
                swept_rows INTEGER NOT NULL DEFAULT 0,
                batch_count INTEGER NOT NULL DEFAULT 0,
                source_label TEXT NOT NULL,
                release_generation INTEGER NOT NULL DEFAULT 1,
                release_token TEXT,
                started_at TEXT NOT NULL DEFAULT (CURRENT_TIMESTAMP),
                updated_at TEXT NOT NULL DEFAULT (CURRENT_TIMESTAMP),
                published_at TEXT
            )
            """
        )
        state = self.get_state()

        if state is not None and state["state"] == "published":
            self.recovered = True
            self.migration_id = state["migration_id"]
            self.release_token = state["release_token"]
            self._verify_published_schema()
            self.emit(
                {
                    "event": "already-published",
                    "migration_id": self.migration_id,
                    "release_token": self.release_token,
                }
            )
            return state

        self._create_staging_schema()

        if state is None:
            self.connection.execute("BEGIN IMMEDIATE")
            self.connection.execute(
                f"""
                INSERT INTO {STATE_TABLE} (
                    id, migration_id, state, cursor_id, swept_rows,
                    batch_count, source_label, release_generation
                ) VALUES (1, ?, 'copying', 0, 0, 0, ?, 1)
                """,
                (self.migration_id, self.source_label),
            )
            self.connection.execute("COMMIT")
            state = self.get_state()
        else:
            self.recovered = True
            self.migration_id = state["migration_id"]
            if state["source_label"]:
                self.source_label = state["source_label"]

        self.emit(
            {
                "event": "schema-ready",
                "migration_id": self.migration_id,
                "state": state["state"],
                "cursor_id": state["cursor_id"],
                "recovered": self.recovered,
                "batch_rows": self.batch_rows,
            }
        )
        return state  # type: ignore[return-value]

    def _create_staging_schema(self) -> None:
        self.connection.execute(
            f"""
            CREATE TABLE IF NOT EXISTS {STAGING_TABLE} (
                id INTEGER PRIMARY KEY,
                payload BLOB NOT NULL,
                updated_at INTEGER NOT NULL,
                source TEXT NOT NULL DEFAULT '{COMPAT_SOURCE}'
                    CHECK (length(source) > 0)
            )
            """
        )
        self.connection.execute(
            f"""
            CREATE TRIGGER IF NOT EXISTS records_mirror_ai
            AFTER INSERT ON {LEGACY_TABLE}
            BEGIN
                INSERT INTO {STAGING_TABLE}
                    (id, payload, updated_at, source)
                VALUES (NEW.id, NEW.payload, NEW.updated_at, '{LIVE_SOURCE}')
                ON CONFLICT(id) DO UPDATE SET
                    payload = excluded.payload,
                    updated_at = excluded.updated_at;
            END
            """
        )
        self.connection.execute(
            f"""
            CREATE TRIGGER IF NOT EXISTS records_mirror_au
            AFTER UPDATE ON {LEGACY_TABLE}
            BEGIN
                INSERT INTO {STAGING_TABLE}
                    (id, payload, updated_at, source)
                VALUES (NEW.id, NEW.payload, NEW.updated_at, '{LIVE_SOURCE}')
                ON CONFLICT(id) DO UPDATE SET
                    payload = excluded.payload,
                    updated_at = excluded.updated_at;
                DELETE FROM {STAGING_TABLE}
                WHERE id = OLD.id AND OLD.id != NEW.id;
            END
            """
        )
        self.connection.execute(
            f"""
            CREATE TRIGGER IF NOT EXISTS records_mirror_ad
            AFTER DELETE ON {LEGACY_TABLE}
            BEGIN
                DELETE FROM {STAGING_TABLE} WHERE id = OLD.id;
            END
            """
        )

    def _verify_published_schema(self) -> None:
        columns = [
            row["name"]
            for row in self.connection.execute(
                f"PRAGMA table_info({LEGACY_TABLE})"
            ).fetchall()
        ]
        if SOURCE_COLUMN not in columns:
            raise MigrationError(
                f"published state exists but {LEGACY_TABLE} has columns {columns}"
            )
        archive = self.connection.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?",
            (ARCHIVE_TABLE,),
        ).fetchone()
        if archive is None:
            raise MigrationError("published state exists but archive table is missing")

    def copy_next_batch(self) -> BatchResult:
        state = self.get_state()
        if state is None:
            raise MigrationError("migration state is missing")
        cursor_id = int(state["cursor_id"])

        wait_started = time.perf_counter()
        self.connection.execute("BEGIN IMMEDIATE")
        lock_acquired = time.perf_counter()
        try:
            rows = self.connection.execute(
                f"""
                SELECT id, payload, updated_at
                FROM {LEGACY_TABLE}
                WHERE id > ?
                ORDER BY id
                LIMIT ?
                """,
                (cursor_id, self.batch_rows),
            ).fetchall()

            if not rows:
                self.connection.execute(
                    f"""
                    UPDATE {STATE_TABLE}
                    SET state = 'ready', updated_at = CURRENT_TIMESTAMP
                    WHERE id = 1 AND state != 'published'
                    """
                )
                self.connection.execute("COMMIT")
                lock_released = time.perf_counter()
                return BatchResult(
                    index=self.local_batch_count + 1,
                    selected_rows=0,
                    cursor_id=cursor_id,
                    wait_ms=(lock_acquired - wait_started) * 1_000.0,
                    lock_hold_ms=(lock_released - lock_acquired) * 1_000.0,
                    ready=True,
                )

            self.connection.executemany(
                f"""
                INSERT OR IGNORE INTO {STAGING_TABLE}
                    (id, payload, updated_at, source)
                VALUES (?, ?, ?, ?)
                """,
                [
                    (row["id"], row["payload"], row["updated_at"], self.source_label)
                    for row in rows
                ],
            )
            last_id = int(rows[-1]["id"])
            self.connection.execute(
                f"""
                UPDATE {STATE_TABLE}
                SET cursor_id = ?,
                    swept_rows = swept_rows + ?,
                    batch_count = batch_count + 1,
                    state = 'copying',
                    updated_at = CURRENT_TIMESTAMP
                WHERE id = 1
                """,
                (last_id, len(rows)),
            )
            self.connection.execute("COMMIT")
        except Exception:
            try:
                self.connection.rollback()
            except sqlite3.Error:
                pass
            raise

        lock_released = time.perf_counter()
        lock_hold_ms = (lock_released - lock_acquired) * 1_000.0
        wait_ms = (lock_acquired - wait_started) * 1_000.0
        self.local_batch_count += 1
        self.local_swept_rows += len(rows)
        self.max_batch_lock_ms = max(self.max_batch_lock_ms, lock_hold_ms)
        result = BatchResult(
            index=self.local_batch_count,
            selected_rows=len(rows),
            cursor_id=last_id,
            wait_ms=wait_ms,
            lock_hold_ms=lock_hold_ms,
            ready=False,
        )
        self.emit(
            {
                "event": "batch",
                "batch": result.index,
                "selected_rows": result.selected_rows,
                "cursor_id": result.cursor_id,
                "wait_ms": round(result.wait_ms, 3),
                "lock_hold_ms": round(result.lock_hold_ms, 3),
            }
        )
        return result

    def consistency_checks(self) -> dict[str, int]:
        checks = {
            "legacy_rows": self.connection.execute(
                f"SELECT COUNT(*) FROM {LEGACY_TABLE}"
            ).fetchone()[0],
            "staging_rows": self.connection.execute(
                f"SELECT COUNT(*) FROM {STAGING_TABLE}"
            ).fetchone()[0],
            "missing_in_staging": self.connection.execute(
                f"""
                SELECT COUNT(*)
                FROM {LEGACY_TABLE} r
                LEFT JOIN {STAGING_TABLE} v ON v.id = r.id
                WHERE v.id IS NULL
                """
            ).fetchone()[0],
            "orphan_in_staging": self.connection.execute(
                f"""
                SELECT COUNT(*)
                FROM {STAGING_TABLE} v
                LEFT JOIN {LEGACY_TABLE} r ON r.id = v.id
                WHERE r.id IS NULL
                """
            ).fetchone()[0],
            "payload_mismatches": self.connection.execute(
                f"""
                SELECT COUNT(*)
                FROM {LEGACY_TABLE} r
                JOIN {STAGING_TABLE} v ON v.id = r.id
                WHERE r.payload <> v.payload
                   OR r.updated_at <> v.updated_at
                """
            ).fetchone()[0],
            "blank_sources": self.connection.execute(
                f"""
                SELECT COUNT(*) FROM {STAGING_TABLE}
                WHERE source IS NULL OR length(source) = 0
                """
            ).fetchone()[0],
        }
        if (
            checks["legacy_rows"] != checks["staging_rows"]
            or checks["missing_in_staging"]
            or checks["orphan_in_staging"]
            or checks["payload_mismatches"]
            or checks["blank_sources"]
        ):
            raise MigrationConsistencyError(
                f"publication consistency check failed: {checks}"
            )
        self.last_checks = checks
        return checks

    def publish(self) -> dict[str, int]:
        state = self.get_state()
        if state is not None and state["state"] == "published":
            self.release_token = state["release_token"]
            self._verify_published_schema()
            self.emit({"event": "already-published"})
            return self.last_checks

        wait_started = time.perf_counter()
        self.connection.execute("BEGIN IMMEDIATE")
        lock_acquired = time.perf_counter()
        token = uuid.uuid4().hex
        try:
            checks = self.consistency_checks()
            self.connection.execute(
                f"ALTER TABLE {LEGACY_TABLE} RENAME TO {ARCHIVE_TABLE}"
            )
            self.connection.execute(
                f"ALTER TABLE {STAGING_TABLE} RENAME TO {LEGACY_TABLE}"
            )
            self.connection.execute(
                f"""
                UPDATE {STATE_TABLE}
                SET state = 'published',
                    release_generation = 2,
                    release_token = ?,
                    published_at = CURRENT_TIMESTAMP,
                    updated_at = CURRENT_TIMESTAMP
                WHERE id = 1
                """,
                (token,),
            )
            self.connection.execute("COMMIT")
        except Exception:
            try:
                self.connection.rollback()
            except sqlite3.Error:
                pass
            raise

        lock_released = time.perf_counter()
        self.cutover_lock_ms = (lock_released - lock_acquired) * 1_000.0
        self.release_token = token
        self.emit(
            {
                "event": "published",
                "release_token": token,
                "wait_ms": round((lock_acquired - wait_started) * 1_000.0, 3),
                "lock_hold_ms": round(self.cutover_lock_ms, 3),
                "checks": checks,
            }
        )
        return checks

    def build_report(self) -> MigrationReport:
        state = self.get_state()
        if state is None:
            raise MigrationError("migration state disappeared")
        return MigrationReport(
            db_path=str(self.db_path),
            migration_id=state["migration_id"],
            state=state["state"],
            batch_count=int(state["batch_count"]),
            swept_rows=int(state["swept_rows"]),
            cursor_id=int(state["cursor_id"]),
            max_batch_lock_ms=self.max_batch_lock_ms,
            cutover_lock_ms=self.cutover_lock_ms,
            recovered=self.recovered,
            release_token=state["release_token"],
            checks=self.last_checks,
        )

    def run(
        self,
        *,
        max_batches: int | None = None,
        crash_after_batches: int | None = None,
    ) -> MigrationReport:
        self.setup_schema()
        state = self.get_state()
        if state is not None and state["state"] == "published":
            return self.build_report()

        while True:
            state = self.get_state()
            if state is not None and state["state"] == "published":
                break

            batch = self.copy_next_batch()
            if self.batch_delay_ms > 0:
                time.sleep(self.batch_delay_ms / 1_000.0)
            if crash_after_batches is not None and (
                self.local_batch_count >= int(crash_after_batches)
            ):
                self.emit(
                    {
                        "event": "crash-point",
                        "batch": self.local_batch_count,
                        "reason": "simulated process loss after durable commit",
                    }
                )
                self.close()
                os._exit(7)

            if batch.ready:
                break
            if max_batches is not None and self.local_batch_count >= int(max_batches):
                self.emit({"event": "paused", "batch": self.local_batch_count})
                return self.build_report()

        self.publish()
        return self.build_report()
