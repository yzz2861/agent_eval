"""The reopenable, atomic batch replication engine (aiosqlite)."""

from __future__ import annotations

import asyncio
import logging
import uuid
from datetime import datetime, timezone
from typing import Callable, Optional, Sequence

import aiosqlite

from .errors import BatchAborted
from .model import BatchResult, CopyStats, FetchBatch, SourceChange, TargetOperation
from .order import check_stream_order, quote_ident

logger = logging.getLogger("replication")


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


async def _safe_rollback(connection: aiosqlite.Connection) -> None:
    try:
        await connection.execute("ROLLBACK")
    except Exception:  # pragma: no cover - best-effort cleanup
        logger.debug("rollback failed", exc_info=True)


class Replicator:
    """Copy monotonic source changes into a target SQLite database in batches.

    Durable contract
    ---------------
    For every batch, apply_batch opens one explicit BEGIN IMMEDIATE
    transaction and commits atomically:

    1. the caller-supplied target modification for every source change;
    2. one row per applied sequence in the confirmation ledger
       (repl_applied);
    3. the watermark row (repl_watermark.last_seq) advanced to the batch's
       highest strictly-monotonic source sequence.

    A failure before COMMIT rolls the whole batch back, leaving the
    watermark at the last fully confirmed batch; reopening and running
    copy_from therefore replays exactly the missing batch.  A disconnect
    after COMMIT leaves data and watermark durable; the reopened replicator
    resumes with seq > watermark and never copies the committed batch again.

    The caller supplies the monotonic sequence on each SourceChange and the
    per-change TargetOperation.  Connect with
    aiosqlite.connect(path, isolation_level=None) so transaction control is
    fully explicit.
    """

    def __init__(
        self,
        source: aiosqlite.Connection,
        target: aiosqlite.Connection,
        *,
        watermark_table: str = "repl_watermark",
        ledger_table: str = "repl_applied",
        state_key: str = "default",
        initial_watermark: int = 0,
    ) -> None:
        self.source = source
        self.target = target
        self.watermark_table = quote_ident(watermark_table)
        self.ledger_table = quote_ident(ledger_table)
        self.state_key = state_key
        self.initial_watermark = initial_watermark
        self._batch_number = 0

    async def setup(self) -> None:
        """Create the watermark and ledger tables in the target (idempotent)."""
        await self.target.execute(
            f"CREATE TABLE IF NOT EXISTS {self.watermark_table} ("
            "key TEXT PRIMARY KEY, "
            "last_seq INTEGER NOT NULL, "
            "updated_at TEXT NOT NULL)"
        )
        await self.target.execute(
            f"CREATE TABLE IF NOT EXISTS {self.ledger_table} ("
            "seq INTEGER PRIMARY KEY, "
            "batch_id TEXT NOT NULL, "
            "applied_at TEXT NOT NULL)"
        )
        await self.target.execute(
            f"INSERT INTO {self.watermark_table}(key, last_seq, updated_at) "
            "VALUES (?, ?, ?) "
            "ON CONFLICT(key) DO NOTHING",
            (self.state_key, self.initial_watermark, _now_iso()),
        )
        await self.target.commit()

    async def get_watermark(self) -> int:
        """Return the durable confirmed sequence (the resume frontier)."""
        async with self.target.execute(
            f"SELECT last_seq FROM {self.watermark_table} WHERE key = ?",
            (self.state_key,),
        ) as cursor:
            row = await cursor.fetchone()
        if row is None:
            return self.initial_watermark
        return int(row[0])

    async def applied_sequences(self) -> list[int]:
        """Return all sequences recorded in the atomic confirmation ledger."""
        rows = await self.target.execute_fetchall(
            f"SELECT seq FROM {self.ledger_table} ORDER BY seq ASC"
        )
        return [int(row[0]) for row in rows]

    async def reconcile_watermark(self) -> int:
        """Repair a stale progress row from the durable per-sequence ledger.

        Data modifications, ledger rows and the watermark commit together, so
        they normally agree.  If the application's progress record was lost
        or rolled back out-of-band (the target-is-written/progress-is-stale
        symptom), this advances the watermark to the ledger frontier inside a
        single small transaction.  Nothing is copied.
        """
        rows = await self.target.execute_fetchall(
            f"SELECT COALESCE(MAX(seq), 0) FROM {self.ledger_table}"
        )
        ledger_max = int(rows[0][0])
        current = await self.get_watermark()
        target = max(current, ledger_max, self.initial_watermark)
        if target == current:
            return current
        await self.target.execute("BEGIN IMMEDIATE")
        try:
            await self.target.execute(
                f"INSERT INTO {self.watermark_table}(key, last_seq, updated_at) "
                "VALUES (?, ?, ?) "
                "ON CONFLICT(key) DO UPDATE SET "
                "last_seq = excluded.last_seq, "
                "updated_at = excluded.updated_at",
                (self.state_key, target, _now_iso()),
            )
            await self.target.execute("COMMIT")
        except BaseException:
            await _safe_rollback(self.target)
            raise
        logger.info("watermark reconciled %s -> %s", current, target)
        return target

    async def apply_batch(
        self,
        changes: Sequence[SourceChange],
        apply_op: TargetOperation,
        *,
        batch_id: Optional[str] = None,
        on_committed: Optional[Callable[[BatchResult], object]] = None,
    ) -> BatchResult:
        """Validate, apply and confirm one batch atomically.

        The observed order is checked against the durable watermark before
        any target write.  Then every target operation, the ledger rows and
        the watermark upsert share one transaction and are confirmed by a
        single COMMIT.  A failure before commit rolls back and raises
        BatchAborted; on_committed runs after commit and may raise to model
        a disconnect -- the batch remains committed.
        """
        if not changes:
            watermark = await self.get_watermark()
            return BatchResult(
                batch_id=batch_id or "empty",
                seq_start=watermark,
                seq_end=watermark,
                count=0,
                watermark=watermark,
                sequences=(),
            )

        watermark = await self.get_watermark()
        check_stream_order(changes, after_seq=watermark)

        sequences = tuple(change.seq for change in changes)
        seq_start = sequences[0]
        seq_end = sequences[-1]
        if batch_id is None:
            self._batch_number += 1
            batch_id = f"{self.state_key}-b{self._batch_number:06d}-{uuid.uuid4().hex[:10]}"

        transaction_open = False
        try:
            await self.target.execute("BEGIN IMMEDIATE")
            transaction_open = True

            for change in changes:
                await apply_op(self.target, change)

            applied_at = _now_iso()
            await self.target.executemany(
                f"INSERT INTO {self.ledger_table}(seq, batch_id, applied_at) "
                "VALUES (?, ?, ?) "
                "ON CONFLICT(seq) DO UPDATE SET "
                "batch_id = excluded.batch_id, "
                "applied_at = excluded.applied_at",
                [(seq, batch_id, applied_at) for seq in sequences],
            )
            await self.target.execute(
                f"INSERT INTO {self.watermark_table}(key, last_seq, updated_at) "
                "VALUES (?, ?, ?) "
                "ON CONFLICT(key) DO UPDATE SET "
                "last_seq = excluded.last_seq, "
                "updated_at = excluded.updated_at",
                (self.state_key, seq_end, applied_at),
            )
            await self.target.execute("COMMIT")
            transaction_open = False
        except asyncio.CancelledError:
            if transaction_open:
                await _safe_rollback(self.target)
            raise
        except Exception as exc:
            if transaction_open:
                await _safe_rollback(self.target)
            raise BatchAborted(batch_id, sequences, exc) from exc

        result = BatchResult(
            batch_id=batch_id,
            seq_start=seq_start,
            seq_end=seq_end,
            count=len(changes),
            watermark=seq_end,
            sequences=sequences,
        )
        logger.info(
            "batch %s committed: seq %s..%s (%d changes), watermark=%s",
            batch_id,
            seq_start,
            seq_end,
            len(changes),
            seq_end,
        )
        if on_committed is not None:
            await on_committed(result)
        return result

    async def copy_from(
        self,
        fetch_batch: FetchBatch,
        apply_op: TargetOperation,
        *,
        batch_size: int = 100,
        max_batches: Optional[int] = None,
        on_batch_committed: Optional[Callable[[BatchResult], object]] = None,
    ) -> CopyStats:
        """Fetch pages after the watermark and apply until the source drains.

        Each iteration re-reads the durable watermark, so a fresh
        Replicator opened after a restart resumes at the first sequence that
        is not confirmed.  Batch failures and post-commit hook errors
        propagate to the caller after the batch transaction is resolved.
        """
        if not isinstance(batch_size, int) or batch_size <= 0:
            raise ValueError("batch_size must be a positive integer")

        stats = CopyStats()
        while True:
            if max_batches is not None and stats.batches >= max_batches:
                break
            after_seq = await self.get_watermark()
            changes = await fetch_batch(after_seq, batch_size)
            if not changes:
                break
            result = await self.apply_batch(
                changes,
                apply_op,
                on_committed=on_batch_committed,
            )
            stats.add(result)
        return stats
