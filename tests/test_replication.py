"""Checks for the replication package.

These are synchronous test functions that drive asyncio themselves, so the
file runs with or without pytest / pytest-asyncio:

    .venv/bin/python tests/test_replication.py
    .venv/bin/python -m pytest tests/
"""

from __future__ import annotations

import asyncio
import os
import sys
import tempfile
import traceback
from pathlib import Path
from typing import Optional

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import aiosqlite  # noqa: E402

from replication import (  # noqa: E402
    BatchAborted,
    InjectedMidBatchError,
    MidBatchFault,
    Replicator,
    SimulatedDisconnect,
    SourceChange,
    SourceOrderViolation,
    assert_source_order,
    audit_source_order,
    disconnect_after_commit,
)

UPSERT_SQL = (
    "INSERT INTO events_copy(seq, entity_id, op, payload, copied_at) "
    "VALUES (?, ?, ?, ?, 't') "
    "ON CONFLICT(seq) DO UPDATE SET entity_id = excluded.entity_id, "
    "op = excluded.op, payload = excluded.payload"
)


def run(coro):
    return asyncio.run(coro)


def tmpdir() -> tempfile.TemporaryDirectory:
    return tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR"))


async def build_source(path: Path, total: int = 20) -> aiosqlite.Connection:
    connection = await aiosqlite.connect(str(path), isolation_level=None)
    connection.row_factory = aiosqlite.Row
    await connection.execute(
        "CREATE TABLE source_changes ("
        "id INTEGER PRIMARY KEY AUTOINCREMENT, "
        "seq INTEGER NOT NULL UNIQUE, "
        "entity_id TEXT NOT NULL, op TEXT NOT NULL, payload TEXT NOT NULL)"
    )
    rows = [
        (seq, f"entity-{seq:02d}", "INSERT" if seq % 2 else "UPDATE", f"payload-{seq}")
        for seq in range(1, total + 1)
    ]
    await connection.executemany(
        "INSERT INTO source_changes(seq, entity_id, op, payload) VALUES (?, ?, ?, ?)",
        rows,
    )
    return connection


def make_fetcher(source: aiosqlite.Connection, log: Optional[list[tuple[int, int]]] = None):
    async def fetch_batch(after_seq: int, limit: int):
        if log is not None:
            log.append((after_seq, limit))
        rows = await source.execute_fetchall(
            "SELECT seq, entity_id, op, payload FROM source_changes "
            "WHERE seq > ? ORDER BY seq ASC LIMIT ?",
            (after_seq, limit),
        )
        return [SourceChange(seq=int(row["seq"]), row=dict(row)) for row in rows]

    return fetch_batch


class RecordingOp:
    def __init__(self, calls: list[int], fault: Optional[MidBatchFault] = None) -> None:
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
            ),
        )


async def open_target(path: Path) -> aiosqlite.Connection:
    connection = await aiosqlite.connect(str(path), isolation_level=None)
    await connection.execute(
        "CREATE TABLE IF NOT EXISTS events_copy ("
        "seq INTEGER PRIMARY KEY, entity_id TEXT NOT NULL, "
        "op TEXT NOT NULL, payload TEXT NOT NULL, copied_at TEXT NOT NULL)"
    )
    return connection


async def target_rows(connection: aiosqlite.Connection) -> list[tuple]:
    rows = await connection.execute_fetchall(
        "SELECT seq, entity_id, op, payload FROM events_copy ORDER BY seq ASC"
    )
    return [(int(row[0]), row[1], row[2], row[3]) for row in rows]


def expected_rows(total: int) -> list[tuple]:
    return [
        (seq, f"entity-{seq:02d}", "INSERT" if seq % 2 else "UPDATE", f"payload-{seq}")
        for seq in range(1, total + 1)
    ]


def test_happy_path_commits_rows_ledger_and_watermark() -> None:
    async def scenario() -> None:
        with tmpdir() as directory:
            base = Path(directory)
            source = await build_source(base / "source.db", total=23)
            target = await open_target(base / "target.db")
            replicator = Replicator(source, target)
            await replicator.setup()

            calls: list[int] = []
            stats = await replicator.copy_from(
                make_fetcher(source), RecordingOp(calls), batch_size=6
            )

            assert stats.batches == 4
            assert stats.changes == 23
            assert calls == list(range(1, 24))
            assert await replicator.get_watermark() == 23
            assert await replicator.applied_sequences() == list(range(1, 24))
            assert await target_rows(target) == expected_rows(23)
            await source.close()
            await target.close()

    run(scenario())


def test_mid_batch_failure_rolls_back_and_replays_missing_batch() -> None:
    async def scenario() -> None:
        with tmpdir() as directory:
            base = Path(directory)
            source = await build_source(base / "source.db", total=20)
            target_path = base / "target.db"

            target1 = await open_target(target_path)
            replicator1 = Replicator(source, target1)
            await replicator1.setup()
            calls1: list[int] = []
            fault = MidBatchFault(fail_seq=8)
            try:
                await replicator1.copy_from(
                    make_fetcher(source), RecordingOp(calls1, fault), batch_size=5
                )
            except BatchAborted as exc:
                assert exc.sequences == tuple(range(6, 11))
                assert isinstance(exc.cause, InjectedMidBatchError)
            else:  # pragma: no cover - assertion guard
                raise AssertionError("BatchAborted was not raised")

            assert fault.triggered
            assert await replicator1.get_watermark() == 5
            assert await replicator1.applied_sequences() == list(range(1, 6))
            assert await target_rows(target1) == expected_rows(5)
            assert calls1 == [1, 2, 3, 4, 5, 6, 7, 8]
            await target1.close()

            # Reopen the target exactly as a restart would.
            target2 = await open_target(target_path)
            replicator2 = Replicator(source, target2)
            await replicator2.setup()
            assert await replicator2.get_watermark() == 5
            calls2: list[int] = []
            stats = await replicator2.copy_from(
                make_fetcher(source), RecordingOp(calls2), batch_size=5
            )

            assert calls2 == list(range(6, 21))
            assert stats.changes == 15
            assert await replicator2.get_watermark() == 20
            assert await replicator2.applied_sequences() == list(range(1, 21))
            assert await target_rows(target2) == expected_rows(20)
            await source.close()
            await target2.close()

    run(scenario())


def test_disconnect_after_commit_resumes_at_watermark() -> None:
    async def scenario() -> None:
        with tmpdir() as directory:
            base = Path(directory)
            source = await build_source(base / "source.db", total=20)
            target_path = base / "target.db"

            target1 = await open_target(target_path)
            replicator1 = Replicator(source, target1)
            await replicator1.setup()
            calls1: list[int] = []
            hook = disconnect_after_commit(target1, at_seq_end=10)
            try:
                await replicator1.copy_from(
                    make_fetcher(source),
                    RecordingOp(calls1),
                    batch_size=5,
                    on_batch_committed=hook,
                )
            except SimulatedDisconnect:
                pass
            else:  # pragma: no cover - assertion guard
                raise AssertionError("SimulatedDisconnect was not raised")
            assert calls1 == list(range(1, 11))

            # Hook closed target1; reopen and continue.
            target2 = await open_target(target_path)
            replicator2 = Replicator(source, target2)
            await replicator2.setup()
            assert await replicator2.get_watermark() == 10
            assert await replicator2.applied_sequences() == list(range(1, 11))
            assert await target_rows(target2) == expected_rows(10)

            calls2: list[int] = []
            stats = await replicator2.copy_from(
                make_fetcher(source), RecordingOp(calls2), batch_size=5
            )
            assert calls2 == list(range(11, 21))
            assert stats.changes == 10
            assert await target_rows(target2) == expected_rows(20)
            assert await replicator2.get_watermark() == 20
            await source.close()
            await target2.close()

    run(scenario())


def test_order_violations_are_rejected_before_writes() -> None:
    async def scenario() -> None:
        with tmpdir() as directory:
            base = Path(directory)
            source = await build_source(base / "source.db", total=10)
            target = await open_target(base / "target.db")
            replicator = Replicator(source, target)
            try:
                await replicator.setup()

                rejected: list[int] = []
                with _expect(SourceOrderViolation):
                    await replicator.apply_batch(
                        [SourceChange(9, {}), SourceChange(2, {})],
                        RecordingOp(rejected),
                    )
                assert rejected == []
                assert await replicator.get_watermark() == 0
                assert await target_rows(target) == []

                # Copy exactly the first batch (seq 1..5) to fix the frontier.
                await replicator.copy_from(
                    make_fetcher(source),
                    RecordingOp([]),
                    batch_size=5,
                    max_batches=1,
                )
                assert await replicator.get_watermark() == 5

                with _expect(SourceOrderViolation):
                    await replicator.apply_batch(
                        [SourceChange(5, {}), SourceChange(6, {})],
                        RecordingOp([]),
                    )
                with _expect(SourceOrderViolation):
                    await replicator.apply_batch(
                        [SourceChange(6, {}), SourceChange(6, {})],
                        RecordingOp([]),
                    )
                with _expect(SourceOrderViolation):
                    await replicator.apply_batch(
                        [SourceChange(7, {}), SourceChange(6, {})],
                        RecordingOp([]),
                    )
                with _expect(SourceOrderViolation):
                    await replicator.apply_batch(
                        [SourceChange("not-an-int", {})],  # type: ignore[arg-type]
                        RecordingOp([]),
                    )

                assert await replicator.get_watermark() == 5
                assert len(await target_rows(target)) == 5
            finally:
                await source.close()
                await target.close()

    run(scenario())


def test_source_audit_detects_physical_order_inversion() -> None:
    async def scenario() -> None:
        with tmpdir() as directory:
            base = Path(directory)
            good = await build_source(base / "good.db", total=8)
            good_report = await audit_source_order(good, "source_changes", "seq")
            assert good_report.ok and good_report.count == 8
            await assert_source_order(good, "source_changes", "seq")
            await good.close()

            bad = await aiosqlite.connect(str(base / "bad.db"), isolation_level=None)
            await bad.execute(
                "CREATE TABLE source_changes ("
                "id INTEGER PRIMARY KEY AUTOINCREMENT, seq INTEGER NOT NULL, label TEXT)"
            )
            await bad.executemany(
                "INSERT INTO source_changes(seq, label) VALUES (?, ?)",
                [(3, "a"), (1, "b"), (2, "c")],
            )
            report = await audit_source_order(bad, "source_changes", "seq")
            assert report.natural_order_strict is False
            assert report.ordered_stream_strict is True
            assert report.natural_inversions == ((3, 1),)
            try:
                await assert_source_order(bad, "source_changes", "seq")
            except SourceOrderViolation:
                pass
            else:  # pragma: no cover - assertion guard
                raise AssertionError("assert_source_order should raise")
            await bad.close()

    run(scenario())


def test_reconcile_watermark_from_ledger_avoids_recopy() -> None:
    async def scenario() -> None:
        with tmpdir() as directory:
            base = Path(directory)
            source = await build_source(base / "source.db", total=12)
            target = await open_target(base / "target.db")
            replicator = Replicator(source, target)
            await replicator.setup()
            await replicator.copy_from(
                make_fetcher(source), RecordingOp([]), batch_size=4
            )
            assert await replicator.get_watermark() == 12

            await target.execute(
                "UPDATE repl_watermark SET last_seq = 4 WHERE key = 'default'"
            )
            await target.commit()
            assert await replicator.get_watermark() == 4

            repaired = await replicator.reconcile_watermark()
            assert repaired == 12

            calls: list[int] = []
            stats = await replicator.copy_from(
                make_fetcher(source), RecordingOp(calls), batch_size=4
            )
            assert calls == []
            assert stats.changes == 0
            await source.close()
            await target.close()

    run(scenario())


def test_batch_size_must_be_positive() -> None:
    async def scenario() -> None:
        with tmpdir() as directory:
            base = Path(directory)
            source = await build_source(base / "source.db", total=3)
            target = await open_target(base / "target.db")
            replicator = Replicator(source, target)
            await replicator.setup()
            try:
                await replicator.copy_from(
                    make_fetcher(source), RecordingOp([]), batch_size=0
                )
            except ValueError:
                pass
            else:  # pragma: no cover - assertion guard
                raise AssertionError("ValueError expected for batch_size=0")
            await source.close()
            await target.close()

    run(scenario())


class _expect:
    """Tiny context manager asserting an exception type (pytest-free)."""

    def __init__(self, expected: type[BaseException]) -> None:
        self.expected = expected

    def __enter__(self) -> None:
        return None

    def __exit__(self, exc_type, exc, tb) -> bool:
        if exc_type is None:
            raise AssertionError(f"expected {self.expected.__name__}")
        if not issubclass(exc_type, self.expected):
            raise AssertionError(
                f"expected {self.expected.__name__}, got {exc_type.__name__}: {exc}"
            )
        return True


def main() -> int:
    tests = sorted(
        name
        for name, value in globals().items()
        if name.startswith("test_") and callable(value)
    )
    failures = 0
    for name in tests:
        try:
            globals()[name]()
        except Exception:
            failures += 1
            print(f"FAIL - {name}")
            traceback.print_exc()
        else:
            print(f"ok   - {name}")
    print()
    print(f"{len(tests) - failures}/{len(tests)} tests passed")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
