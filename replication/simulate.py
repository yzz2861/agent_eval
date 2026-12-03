"""End-to-end fault simulation for the reopenable reconciliation copy.

Run from the repository root with the worker virtualenv::

    .venv/bin/python -m replication.simulate

The script builds a source SQLite change log and a target replica under the
worker temporary directory, then walks through five phases:

Phase 0  Audit the row order observed at the source.
Phase 1  Inject a failure in the middle of batch 2 (seq 10): the whole
         batch transaction rolls back; the watermark stays at 7.
Phase 2  Reopen the target; the rolled-back batch (seq 8..14) is replayed;
         after batch seq 15..21 commits, the post-commit hook closes the
         connection and raises, modelling an immediate disconnect.
Phase 3  Reopen again; the watermark is 21, so only the truly missing
         seq 22..40 are copied; source and target are compared row by row.
Phase 4  Roll the progress row back by one batch (the stale-progress
         symptom) and repair the watermark from the atomic ledger.
Phase 5  Feed out-of-order / stale streams to the interface and prove they
         are rejected without touching the target.

The process exits with status 1 if any invariant check fails.
"""

from __future__ import annotations

import asyncio
import os
import sys
import tempfile
import time
from pathlib import Path
from typing import Optional

import aiosqlite

from . import (
    BatchAborted,
    InjectedMidBatchError,
    MidBatchFault,
    Replicator,
    SimulatedDisconnect,
    SourceChange,
    SourceOrderViolation,
    audit_source_order,
    disconnect_after_commit,
)

TOTAL_CHANGES = 40
BATCH_SIZE = 7
MID_FAIL_SEQ = 10
DISCONNECT_SEQ_END = 21

TARGET_DDL = """
CREATE TABLE IF NOT EXISTS events_copy (
    seq        INTEGER PRIMARY KEY,
    entity_id  TEXT NOT NULL,
    op         TEXT NOT NULL,
    payload    TEXT NOT NULL,
    copied_at  TEXT NOT NULL
)
"""

UPSERT_SQL = (
    "INSERT INTO events_copy(seq, entity_id, op, payload, copied_at) "
    "VALUES (?, ?, ?, ?, ?) "
    "ON CONFLICT(seq) DO UPDATE SET "
    "entity_id = excluded.entity_id, "
    "op = excluded.op, "
    "payload = excluded.payload, "
    "copied_at = excluded.copied_at"
)


class Reporter:
    """Tiny pass/fail transcript collector."""

    def __init__(self) -> None:
        self.checks = 0
        self.failures: list[str] = []

    def step(self, title: str) -> None:
        print(f"\n=== {title} ===", flush=True)

    def info(self, message: str) -> None:
        print(f"    | {message}", flush=True)

    def check(self, condition: bool, passed: str, failed: Optional[str] = None) -> None:
        self.checks += 1
        if condition:
            print(f"    [PASS] {passed}", flush=True)
        else:
            message = failed or passed
            self.failures.append(message)
            print(f"    [FAIL] {message}", flush=True)


def simulation_dir() -> Path:
    base = os.environ.get("TMPDIR") or tempfile.gettempdir()
    path = Path(base) / f"repl-sim-{os.getpid()}-{int(time.time() * 1000)}"
    path.mkdir(parents=True, exist_ok=True)
    return path


def stamp() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime()) + "Z"


async def build_source(path: Path) -> aiosqlite.Connection:
    """Create the source change log with monotonic seq 1..TOTAL_CHANGES."""
    connection = await aiosqlite.connect(str(path), isolation_level=None)
    connection.row_factory = aiosqlite.Row
    await connection.execute(
        "CREATE TABLE source_changes ("
        "id INTEGER PRIMARY KEY AUTOINCREMENT, "
        "seq INTEGER NOT NULL UNIQUE, "
        "entity_id TEXT NOT NULL, "
        "op TEXT NOT NULL, "
        "payload TEXT NOT NULL)"
    )
    rows = []
    for seq in range(1, TOTAL_CHANGES + 1):
        op = "INSERT" if seq % 3 != 0 else "UPDATE"
        rows.append(
            (
                seq,
                f"entity-{seq % 11:02d}",
                op,
                f'{{"n": {seq}, "value": "payload-{seq}"}}',
            )
        )
    await connection.executemany(
        "INSERT INTO source_changes(seq, entity_id, op, payload) "
        "VALUES (?, ?, ?, ?)",
        rows,
    )
    return connection


def make_fetcher(source: aiosqlite.Connection, fetch_log: list[tuple[int, int]]):
    """Return the caller-supplied monotonic source page fetcher."""

    async def fetch_batch(after_seq: int, limit: int) -> list[SourceChange]:
        fetch_log.append((after_seq, limit))
        rows = await source.execute_fetchall(
            "SELECT seq, entity_id, op, payload FROM source_changes "
            "WHERE seq > ? ORDER BY seq ASC LIMIT ?",
            (after_seq, limit),
        )
        return [SourceChange(seq=int(row["seq"]), row=dict(row)) for row in rows]

    return fetch_batch


class RecordingTargetOp:
    """The caller's target operation: idempotent upsert plus call logging."""

    def __init__(
        self,
        calls: list[int],
        fault: Optional[MidBatchFault] = None,
    ) -> None:
        self.calls = calls
        self.fault = fault

    async def __call__(self, connection: aiosqlite.Connection, change: SourceChange) -> None:
        self.calls.append(change.seq)
        if self.fault is not None:
            self.fault.maybe_fail(change)
        await connection.execute(
            UPSERT_SQL,
            (
                change.seq,
                change.row["entity_id"],
                change.row["op"],
                change.row["payload"],
                stamp(),
            ),
        )


async def open_target(path: Path) -> aiosqlite.Connection:
    connection = await aiosqlite.connect(str(path), isolation_level=None)
    connection.row_factory = aiosqlite.Row
    await connection.execute("PRAGMA busy_timeout = 5000")
    await connection.execute(TARGET_DDL)
    return connection


async def table_count(connection: aiosqlite.Connection, table: str) -> int:
    rows = await connection.execute_fetchall(f"SELECT COUNT(*) FROM {table}")
    return int(rows[0][0])


async def target_snapshot(connection: aiosqlite.Connection) -> list[tuple]:
    rows = await connection.execute_fetchall(
        "SELECT seq, entity_id, op, payload FROM events_copy ORDER BY seq ASC"
    )
    return [(int(row[0]), row[1], row[2], row[3]) for row in rows]


async def source_snapshot(source: aiosqlite.Connection) -> list[tuple]:
    rows = await source.execute_fetchall(
        "SELECT seq, entity_id, op, payload FROM source_changes ORDER BY seq ASC"
    )
    return [(int(row[0]), row[1], row[2], row[3]) for row in rows]


def change(seq: int) -> SourceChange:
    return SourceChange(
        seq=seq,
        row={
            "seq": seq,
            "entity_id": f"entity-{seq % 11:02d}",
            "op": "INSERT",
            "payload": f'{{"n": {seq}}}',
        },
    )


async def run_simulation() -> int:
    report = Reporter()
    workdir = simulation_dir()
    source_path = workdir / "source.db"
    target_path = workdir / "target.db"
    print("Replication failure simulation (aiosqlite + Replicator)")
    print(f"work directory: {workdir}")

    source = await build_source(source_path)
    fetch_log: list[tuple[int, int]] = []
    fetch_batch = make_fetcher(source, fetch_log)

    # ------------------------------------------------------------------
    # Phase 0: validate the order observed at the source.
    # ------------------------------------------------------------------
    report.step("Phase 0 - source order audit")
    audit = await audit_source_order(source, "source_changes", "seq")
    report.check(
        audit.ok and audit.count == TOTAL_CHANGES,
        f"source stream strictly ordered: {audit.count} rows, "
        f"seq {audit.min_seq}..{audit.max_seq}",
        f"source audit failed: {audit}",
    )
    report.info(f"natural-scan inversions={audit.natural_inversions}")

    # ------------------------------------------------------------------
    # Phase 1: mid-batch failure.  Batch 1 (1..7) commits; batch 2
    # (8..14) fails while applying seq 10 and must roll back entirely.
    # ------------------------------------------------------------------
    report.step(f"Phase 1 - mid-batch failure at seq {MID_FAIL_SEQ}")
    target1 = await open_target(target_path)
    replicator1 = Replicator(source, target1)
    await replicator1.setup()

    calls1: list[int] = []
    fault = MidBatchFault(MID_FAIL_SEQ)
    operation1 = RecordingTargetOp(calls1, fault=fault)
    aborted: Optional[BatchAborted] = None
    try:
        await replicator1.copy_from(fetch_batch, operation1, batch_size=BATCH_SIZE)
    except BatchAborted as exc:
        aborted = exc

    report.check(aborted is not None, "BatchAborted surfaced to the caller",
                 "expected BatchAborted from the injected failure")
    report.check(fault.triggered, f"injected fault fired at seq {MID_FAIL_SEQ}",
                 "fault injector never triggered")
    if aborted is not None:
        report.check(
            aborted.sequences == tuple(range(8, 15)),
            f"aborted batch is seq 8..14 (got {aborted.sequences[0]}.."
            f"{aborted.sequences[-1]}, {len(aborted.sequences)} rows)",
            f"unexpected aborted batch sequences: {aborted.sequences}",
        )
        report.check(
            isinstance(aborted.cause, InjectedMidBatchError),
            "BatchAborted wraps the original injected error",
            f"unexpected cause: {aborted.cause!r}",
        )

    watermark1 = await replicator1.get_watermark()
    count1 = await table_count(target1, "events_copy")
    seqs1 = [int(row[0]) for row in await target1.execute_fetchall(
        "SELECT seq FROM events_copy ORDER BY seq ASC")]
    ledger1 = await replicator1.applied_sequences()
    report.check(watermark1 == 7, f"watermark unchanged at 7 (got {watermark1})",
                 f"watermark advanced after rollback: {watermark1}")
    report.check(count1 == 7 and seqs1 == list(range(1, 8)),
                 f"only committed batch 1 is durable: seq 1..7 (count={count1})",
                 f"rollback leaked rows: count={count1}, seqs={seqs1}")
    report.check(ledger1 == list(range(1, 8)),
                 f"confirmation ledger contains exactly 1..7 (got {ledger1})",
                 f"ledger after failed batch: {ledger1}")
    report.check(
        calls1 == list(range(1, 8)) + [8, 9, 10],
        f"operation attempt log stops at the fault: {calls1}",
        f"unexpected attempt log: {calls1}",
    )
    await target1.close()
    report.info("target connection closed; process-level restart boundary")

    # ------------------------------------------------------------------
    # Phase 2: reopen target, replay the missing batch, then disconnect
    # immediately after the batch ending at seq 21 commits.
    # ------------------------------------------------------------------
    report.step(f"Phase 2 - reopen, replay 8..14, disconnect after commit at "
                f"seq {DISCONNECT_SEQ_END}")
    target2 = await open_target(target_path)
    replicator2 = Replicator(source, target2)
    await replicator2.setup()
    watermark_open = await replicator2.get_watermark()
    report.check(watermark_open == 7,
                 f"reopened target reads durable watermark 7 (got {watermark_open})",
                 f"reopen watermark mismatch: {watermark_open}")

    calls2: list[int] = []
    operation2 = RecordingTargetOp(calls2)
    disconnect_hook = disconnect_after_commit(target2, at_seq_end=DISCONNECT_SEQ_END)
    disconnected: Optional[SimulatedDisconnect] = None
    try:
        await replicator2.copy_from(
            fetch_batch,
            operation2,
            batch_size=BATCH_SIZE,
            on_batch_committed=disconnect_hook,
        )
    except SimulatedDisconnect as exc:
        disconnected = exc

    report.check(disconnected is not None,
                 "post-commit hook raised SimulatedDisconnect",
                 "disconnect hook did not fire")
    if disconnected is not None:
        report.check(
            str(DISCONNECT_SEQ_END) in str(disconnected),
            f"disconnect happened after committing seq ..{DISCONNECT_SEQ_END}",
            f"disconnect at wrong point: {disconnected}",
        )

    # The hook closed target2; inspect durability through a fresh connection.
    verify2 = await open_target(target_path)
    watermark2 = int((await verify2.execute_fetchall(
        "SELECT last_seq FROM repl_watermark WHERE key = 'default'"))[0][0])
    count2 = await table_count(verify2, "events_copy")
    seqs2 = [int(row[0]) for row in await verify2.execute_fetchall(
        "SELECT seq FROM events_copy ORDER BY seq ASC")]
    ledger2 = [int(row[0]) for row in await verify2.execute_fetchall(
        "SELECT seq FROM repl_applied ORDER BY seq ASC")]
    report.check(watermark2 == DISCONNECT_SEQ_END,
                 f"data + watermark survived the immediate disconnect: "
                 f"watermark={watermark2}",
                 f"watermark lost across disconnect: {watermark2}")
    report.check(count2 == DISCONNECT_SEQ_END
                 and seqs2 == list(range(1, DISCONNECT_SEQ_END + 1)),
                 f"target contains exactly seq 1..{DISCONNECT_SEQ_END} after "
                 f"disconnect (count={count2})",
                 f"target state after disconnect wrong: count={count2}, "
                 f"seqs={seqs2}")
    report.check(ledger2 == list(range(1, DISCONNECT_SEQ_END + 1)),
                 f"ledger confirms exactly 1..{DISCONNECT_SEQ_END}",
                 f"ledger after disconnect: {ledger2}")
    report.check(
        calls2 == list(range(8, DISCONNECT_SEQ_END + 1)),
        f"reopened run applied exactly the missing 8..21, once each "
        f"(calls={calls2})",
        f"reopened run applied unexpected sequences: {calls2}",
    )
    report.check(
        fetch_log == [(0, BATCH_SIZE), (7, BATCH_SIZE), (7, BATCH_SIZE),
                      (14, BATCH_SIZE)],
        f"fetch boundaries show the failed batch re-fetched from watermark 7 "
        f"and the next page from 14: {fetch_log}",
        f"unexpected fetch log: {fetch_log}",
    )
    await verify2.close()
    report.info("verification connection closed; second restart boundary")

    # ------------------------------------------------------------------
    # Phase 3: reopen after the disconnect and drain only 22..40.
    # ------------------------------------------------------------------
    report.step("Phase 3 - reopen after disconnect: copy only truly missing 22..40")
    target3 = await open_target(target_path)
    replicator3 = Replicator(source, target3)
    await replicator3.setup()
    watermark3 = await replicator3.get_watermark()
    report.check(watermark3 == DISCONNECT_SEQ_END,
                 f"third open resumes at watermark {DISCONNECT_SEQ_END} "
                 f"(got {watermark3})",
                 f"third-open watermark mismatch: {watermark3}")

    calls3: list[int] = []
    operation3 = RecordingTargetOp(calls3)
    stats3 = await replicator3.copy_from(fetch_batch, operation3, batch_size=BATCH_SIZE)
    report.check(
        calls3 == list(range(DISCONNECT_SEQ_END + 1, TOTAL_CHANGES + 1)),
        f"resume applied exactly seq {DISCONNECT_SEQ_END + 1}..{TOTAL_CHANGES} "
        f"with no replay of committed batches",
        f"resume applied wrong sequences: {calls3}",
    )
    report.check(stats3.batches == 3 and stats3.changes == TOTAL_CHANGES - DISCONNECT_SEQ_END,
                f"drain used 3 batches / {stats3.changes} changes "
                f"(stats={stats3.as_dict()})",
                f"unexpected copy stats: {stats3.as_dict()}")

    watermark_final = await replicator3.get_watermark()
    ledger_final = await replicator3.applied_sequences()
    source_rows = await source_snapshot(source)
    target_rows = await target_snapshot(target3)
    report.check(watermark_final == TOTAL_CHANGES,
                 f"final watermark = {TOTAL_CHANGES} (got {watermark_final})",
                 f"final watermark wrong: {watermark_final}")
    report.check(ledger_final == list(range(1, TOTAL_CHANGES + 1)),
                 "ledger contains every source sequence exactly once",
                 f"ledger mismatch: len={len(ledger_final)}")
    report.check(
        source_rows == target_rows,
        f"full row-by-row equivalence: {len(target_rows)} target rows match "
        f"the source (seq/entity/op/payload)",
        "source/target content mismatch",
    )

    # ------------------------------------------------------------------
    # Phase 4: stale progress row repair from the atomic ledger.
    # ------------------------------------------------------------------
    report.step("Phase 4 - stale progress record repair")
    await target3.execute(
        "UPDATE repl_watermark SET last_seq = 14 WHERE key = 'default'"
    )
    await target3.commit()
    stale_watermark = await replicator3.get_watermark()
    report.check(stale_watermark == 14,
                 f"simulated lost progress row reads 14 (got {stale_watermark})",
                 f"failed to stage stale watermark: {stale_watermark}")
    repaired = await replicator3.reconcile_watermark()
    report.check(repaired == TOTAL_CHANGES,
                 f"reconcile restores the true frontier {TOTAL_CHANGES} from "
                 f"the ledger (got {repaired})",
                 f"reconcile returned {repaired}")
    calls4: list[int] = []
    operation4 = RecordingTargetOp(calls4)
    stats4 = await replicator3.copy_from(fetch_batch, operation4, batch_size=BATCH_SIZE)
    report.check(calls4 == [] and stats4.changes == 0,
                 "copy after repair fetches nothing and applies no operations",
                 f"repair caused re-copy: calls={calls4}, stats={stats4.as_dict()}")

    # ------------------------------------------------------------------
    # Phase 5: order validation rejects bad source observations.
    # ------------------------------------------------------------------
    report.step("Phase 5 - source order validation")
    rejected_reversal: Optional[SourceOrderViolation] = None
    rejected_calls: list[int] = []
    try:
        await replicator3.apply_batch(
            [change(99), change(50)],
            RecordingTargetOp(rejected_calls),
        )
    except SourceOrderViolation as exc:
        rejected_reversal = exc
    report.check(rejected_reversal is not None,
                 "reversed batch [99, 50] rejected with SourceOrderViolation",
                 "reversed batch was accepted")
    report.check(rejected_calls == [],
                 "order validation runs before any target operation",
                 f"target ops ran despite order violation: {rejected_calls}")

    rejected_stale: Optional[SourceOrderViolation] = None
    try:
        await replicator3.apply_batch([change(40), change(41)], RecordingTargetOp([]))
    except SourceOrderViolation as exc:
        rejected_stale = exc
    report.check(rejected_stale is not None,
                 "batch starting at/below watermark (40 <= 40) rejected",
                 "stale batch was accepted")

    rejected_dup: Optional[SourceOrderViolation] = None
    try:
        await replicator3.apply_batch([change(41), change(41)], RecordingTargetOp([]))
    except SourceOrderViolation as exc:
        rejected_dup = exc
    report.check(rejected_dup is not None,
                 "duplicate sequence within a batch rejected",
                 "duplicate batch was accepted")

    watermark_after_rejects = await replicator3.get_watermark()
    count_after_rejects = await table_count(target3, "events_copy")
    report.check(watermark_after_rejects == TOTAL_CHANGES
                 and count_after_rejects == TOTAL_CHANGES,
                 "rejected batches left watermark and target data untouched",
                 f"state changed after rejects: wm={watermark_after_rejects}, "
                 f"count={count_after_rejects}")

    bad_source_path = workdir / "bad_source.db"
    bad_source = await aiosqlite.connect(str(bad_source_path), isolation_level=None)
    await bad_source.execute(
        "CREATE TABLE source_changes ("
        "id INTEGER PRIMARY KEY AUTOINCREMENT, seq INTEGER NOT NULL, label TEXT)"
    )
    await bad_source.executemany(
        "INSERT INTO source_changes(seq, label) VALUES (?, ?)",
        [(3, "first-inserted"), (1, "second-inserted"), (2, "third-inserted")],
    )
    bad_audit = await audit_source_order(bad_source, "source_changes", "seq")
    report.check(
        not bad_audit.natural_order_strict and bad_audit.ordered_stream_strict,
        f"source audit flags physical inversion {bad_audit.natural_inversions} "
        f"while ORDER BY seq remains canonical",
        f"bad source audit behaved unexpectedly: {bad_audit}",
    )
    await bad_source.close()

    await source.close()
    await target3.close()

    print("\n" + "=" * 72, flush=True)
    passed = report.checks - len(report.failures)
    print(f"checks: {passed}/{report.checks} passed", flush=True)
    if report.failures:
        print("SIMULATION FAILED:", flush=True)
        for failure in report.failures:
            print(f"  - {failure}", flush=True)
        return 1
    print("SIMULATION OK", flush=True)
    print("verified: mid-batch rollback replay; commit+disconnect resume from "
          "the true frontier; full source/target equivalence", flush=True)
    print(f"artifacts retained under: {workdir}", flush=True)
    return 0


def main() -> int:
    return asyncio.run(run_simulation())


if __name__ == "__main__":
    sys.exit(main())
