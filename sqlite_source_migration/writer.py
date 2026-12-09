"""Deterministic independent writer used by the reproducible verification."""

from __future__ import annotations

import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from .migration import DEFAULT_PAYLOAD_SIZE, connect_sqlite

WriterEventSink = Callable[[dict[str, Any]], None]


@dataclass(frozen=True)
class WriterConfig:
    db_path: str | Path
    operations: int = 300
    interval_ms: float = 10.0
    payload_size: int = DEFAULT_PAYLOAD_SIZE
    insert_every: int = 5
    insert_id_base: int = 20_000
    updated_at_base: int = 1_700_000_000
    busy_timeout_ms: int = 5_000


def writer_payload(seq: int, size: int = DEFAULT_PAYLOAD_SIZE) -> bytes:
    """Build a deterministic payload whose bytes identify the operation."""
    prefix = f"SW{int(seq):010d}".encode("ascii")
    size = int(size)
    if size < len(prefix):
        raise ValueError("payload size is too small for the operation prefix")
    filler = bytes([(int(seq) * 31 + 7) & 0xFF]) * (size - len(prefix))
    return prefix + filler


def run_writer(
    config: WriterConfig,
    *,
    event_sink: WriterEventSink | None = None,
    stop_event: Any | None = None,
) -> dict[str, Any]:
    """Run old-column writes through one long-lived SQLite connection."""
    connection = connect_sqlite(
        config.db_path,
        busy_timeout_ms=config.busy_timeout_ms,
    )
    max_lock_hold_ms = 0.0
    updates = 0
    inserts = 0
    completed = 0

    try:
        seed_ids = [
            row[0]
            for row in connection.execute("SELECT id FROM records ORDER BY id").fetchall()
        ]
        if not seed_ids:
            raise RuntimeError("writer requires at least one existing record")

        for seq in range(int(config.operations)):
            if stop_event is not None and stop_event.is_set():
                break

            is_insert = (
                config.insert_every > 0
                and seq % config.insert_every == config.insert_every - 1
            )
            if is_insert:
                operation = "insert"
                row_id = int(config.insert_id_base) + seq
                inserts += 1
            else:
                operation = "update"
                row_id = int(seed_ids[seq % len(seed_ids)])
                updates += 1

            payload = writer_payload(seq, config.payload_size)
            updated_at = int(config.updated_at_base) + seq
            wait_started = time.perf_counter()
            connection.execute("BEGIN IMMEDIATE")
            lock_acquired = time.perf_counter()

            try:
                if operation == "insert":
                    connection.execute(
                        "INSERT INTO records(id, payload, updated_at) "
                        "VALUES (?, ?, ?)",
                        (row_id, payload, updated_at),
                    )
                else:
                    connection.execute(
                        "UPDATE records SET payload = ?, updated_at = ? WHERE id = ?",
                        (payload, updated_at, row_id),
                    )
                connection.execute("COMMIT")
            except Exception:
                try:
                    connection.rollback()
                except Exception:
                    pass
                raise

            lock_released = time.perf_counter()
            lock_hold_ms = (lock_released - lock_acquired) * 1_000.0
            wait_ms = (lock_acquired - wait_started) * 1_000.0
            max_lock_hold_ms = max(max_lock_hold_ms, lock_hold_ms)
            completed += 1

            if event_sink is not None:
                event_sink(
                    {
                        "time": time.time(),
                        "event": "operation",
                        "seq": seq,
                        "operation": operation,
                        "id": row_id,
                        "payload_size": len(payload),
                        "updated_at": updated_at,
                        "wait_ms": round(wait_ms, 3),
                        "lock_hold_ms": round(lock_hold_ms, 3),
                    }
                )

            if config.interval_ms > 0:
                time.sleep(config.interval_ms / 1_000.0)

        return {
            "operations": completed,
            "updates": updates,
            "inserts": inserts,
            "max_lock_hold_ms": round(max_lock_hold_ms, 3),
        }
    finally:
        connection.close()
