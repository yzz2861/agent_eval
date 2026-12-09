"""
crash_recovery_test.py — crash/durability guarantees for the LSM engine.

Covers the failure modes where an import service keeps accepting writes across restarts:

  1. A batch whose process died before COMMIT is never published; its keys stay absent and any
     previously confirmed value for the same keys is preserved.
  2. A standalone write that succeeds after recovery survives the NEXT restart (it must not be
     swallowed by a stale, dangling BEGIN left in the WAL).
  3. Confirmed single writes and confirmed batches each appear exactly once across many restarts.
  4. Recovery of a 70-entry pending batch (mixed with already-confirmed keys) is cheap: the first
     new standalone write afterwards is acknowledged well under 60 ms without rewriting old data.
  5. After a second restart, write_origin() still attributes each key to its standalone write or
     to the specific batch that produced it.

Run: python3 crash_recovery_test.py
"""

import os
import shutil
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _loader  # noqa: F401, E402
from lsm_engine import LSMEngine  # type: ignore
from storage_engine import WriteOp  # type: ignore

HI = chr(0x10FFFF)
SINGLE_WRITE_DEADLINE_MS = 60.0


def crash(engine: LSMEngine) -> None:
    """Abnormal exit: drop the process state without the graceful memtable flush."""
    engine._wal.close()


def live_map(engine: LSMEngine) -> dict:
    return dict(engine.scan("", HI))


def test_uncommitted_batch_never_publishes(base: str) -> None:
    d = os.path.join(base, "uncommitted")
    e1 = LSMEngine(d)
    e1.set("shared", "confirmed-v1")
    e1.write_batch_simulate_crash([
        WriteOp.put("pending_a", "pa"),
        WriteOp.put("shared", "pending-overwrite"),
    ])
    crash(e1)

    e2 = LSMEngine(d)
    assert e2.get("pending_a") is None, "uncommitted batch key must not be published"
    assert e2.get("shared") == "confirmed-v1", "previously confirmed value must be preserved"
    e2.close()


def test_post_recovery_write_survives_next_restart(base: str) -> None:
    d = os.path.join(base, "independent_write")
    e1 = LSMEngine(d)
    e1.write_batch_simulate_crash([WriteOp.put("p1", "x"), WriteOp.put("p2", "y")])
    crash(e1)

    e2 = LSMEngine(d)
    assert e2.get("p1") is None and e2.get("p2") is None
    e2.set("after_recovery", "durable")  # standalone write after recovery reports success
    crash(e2)

    e3 = LSMEngine(d)  # the restart that used to lose the new standalone write
    assert e3.get("after_recovery") == "durable", "post-recovery write vanished on next restart"
    assert e3.get("p1") is None and e3.get("p2") is None, "pending batch leaked into new state"
    e3.close()


def test_confirmed_data_appears_once_across_restarts(base: str) -> None:
    d = os.path.join(base, "dedup")
    e1 = LSMEngine(d)
    e1.set("single", "s")
    e1.write_batch([WriteOp.put("b1", "1"), WriteOp.put("b2", "2")])
    crash(e1)

    expected = {"single": "s", "b1": "1", "b2": "2"}
    for _ in range(5):
        eng = LSMEngine(d)
        assert live_map(eng) == expected, "replay duplicated or dropped confirmed data"
        crash(eng)


def test_large_pending_recovery_is_cheap_and_attributable(base: str) -> None:
    d = os.path.join(base, "large_pending")
    e1 = LSMEngine(d)

    # A set of keys already confirmed before the doomed import batch starts.
    confirmed = {f"confirmed_{i:02d}": f"old_{i:02d}" for i in range(20)}
    for key, value in confirmed.items():
        e1.set(key, value)

    # 70 pending writes, the first 20 overwriting already-confirmed keys (mix of old + new).
    pending_ops = []
    for i in range(70):
        if i < 20:
            pending_ops.append(WriteOp.put(f"confirmed_{i:02d}", f"pending_{i:02d}"))
        else:
            pending_ops.append(WriteOp.put(f"new_{i:02d}", f"pending_{i:02d}"))
    e1.write_batch_simulate_crash(pending_ops)
    crash(e1)

    # Recovery must discard the 70-entry pending batch and keep all old confirmed values.
    e2 = LSMEngine(d)
    recovered = live_map(e2)
    assert recovered == confirmed, "pending batch content must not appear; confirmed data must stay"

    # The first new standalone write after recovery must be fast (no full old-data rewrite) and
    # durable on the following restart.
    start = time.perf_counter()
    e2.set("fresh_single", "fast")
    elapsed_ms = (time.perf_counter() - start) * 1000.0
    assert elapsed_ms < SINGLE_WRITE_DEADLINE_MS, (
        f"post-recovery write took {elapsed_ms:.2f} ms, expected < {SINGLE_WRITE_DEADLINE_MS} ms"
    )
    fresh_origin = e2.write_origin("fresh_single")
    assert fresh_origin["kind"] == "standalone"
    assert isinstance(fresh_origin["seq"], int)
    crash(e2)

    e3 = LSMEngine(d)
    assert e3.get("fresh_single") == "fast"
    assert live_map(e3) == {**confirmed, "fresh_single": "fast"}

    # Provenance must still be checkable after the second restart.
    origin = e3.write_origin("fresh_single")
    assert origin["kind"] == "standalone", origin

    # A confirmed batch on a fresh engine is attributed by its stable batch id and survives.
    e3.write_batch([WriteOp.put("batch_k", "batch_v")])
    batch_origin_before = e3.write_origin("batch_k")
    assert batch_origin_before["kind"] == "batch"
    crash(e3)

    e4 = LSMEngine(d)
    assert e4.get("batch_k") == "batch_v"
    assert e4.write_origin("batch_k") == batch_origin_before, "batch attribution lost on restart"
    assert e4.write_origin("fresh_single")["kind"] == "standalone"
    e4.close()


def test_flush_then_restart_keeps_data(base: str) -> None:
    d = os.path.join(base, "flush")
    e1 = LSMEngine(d)
    for i in range(25):
        e1.set(f"k{i:02d}", f"v{i:02d}")
    e1.flush()  # durable SSTable + WAL truncate
    e1.set("post_flush", "wal_only")
    crash(e1)

    e2 = LSMEngine(d)
    for i in range(25):
        assert e2.get(f"k{i:02d}") == f"v{i:02d}"
    assert e2.get("post_flush") == "wal_only"
    assert not [f for f in os.listdir(d) if f.endswith(".tmp")], "unpublished temp SSTable left behind"
    e2.close()


def test_torn_wal_tail_is_dropped(base: str) -> None:
    d = os.path.join(base, "torn")
    e1 = LSMEngine(d)
    e1.set("good", "1")
    crash(e1)

    # Append a garbage partial record to simulate a write torn by power loss.
    with open(os.path.join(d, "wal.log"), "ab") as f:
        f.write(b"\x00\x00\x00\xff{not-a-complete-record")
        f.flush()
        os.fsync(f.fileno())

    e2 = LSMEngine(d)
    assert e2.get("good") == "1", "valid prefix must survive a torn trailing record"
    e2.set("after_torn", "2")
    crash(e2)

    e3 = LSMEngine(d)
    assert e3.get("good") == "1"
    assert e3.get("after_torn") == "2", "write after torn-tail recovery must persist"
    e3.close()


def test_orphan_staging_sstable_is_removed(base: str) -> None:
    d = os.path.join(base, "staging")
    e1 = LSMEngine(d)
    e1.set("real", "v")
    e1.flush()
    e1.close()

    # Simulate a crash after writing the staging file but before its atomic rename.
    with open(os.path.join(d, "sst_l0_999999.sst.tmp"), "wb") as f:
        f.write(b"partial")

    e2 = LSMEngine(d)
    assert e2.get("real") == "v"
    assert not os.path.exists(os.path.join(d, "sst_l0_999999.sst.tmp"))
    e2.close()


def main() -> None:
    base = tempfile.mkdtemp(prefix="litedb_crash_test_")
    tests = [
        test_uncommitted_batch_never_publishes,
        test_post_recovery_write_survives_next_restart,
        test_confirmed_data_appears_once_across_restarts,
        test_large_pending_recovery_is_cheap_and_attributable,
        test_flush_then_restart_keeps_data,
        test_torn_wal_tail_is_dropped,
        test_orphan_staging_sstable_is_removed,
    ]
    try:
        for test in tests:
            test(base)
            print(f"PASS {test.__name__}")
        print(f"\nAll {len(tests)} crash-recovery tests passed.")
    finally:
        shutil.rmtree(base, ignore_errors=True)


if __name__ == "__main__":
    main()
