"""Measure startup heap for recovery when all acknowledged data is WAL-only.

Builds 2,800 x 1 KiB put records directly as WAL frames (no SSTables, no
manifest), then opens the database while tracemalloc is active.  The budget is
tied to that exact record scale: additional Python heap during open must stay
at or below 2 MiB.

Run:  python bench/recovery_memory.py [--records 2800] [--value-size 1024]
                                      [--budget-mib 2]
"""

import argparse
import os
import resource
import shutil
import sys
import tempfile
import time
import tracemalloc

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import lsmdb
from lsmdb.record import OP_PUT, encode
from lsmdb.wal import WALWriter


def build_wal_only(path, records, value_size, sync=False):
    os.makedirs(path, exist_ok=True)
    writer = WALWriter(os.path.join(path, "wal_000000.log"), sync=sync)
    try:
        value = b"x" * value_size
        for i in range(records):
            writer.append(encode(OP_PUT, i, b"k%06d" % i, value))
    finally:
        writer.close()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--records", type=int, default=2800)
    ap.add_argument("--value-size", type=int, default=1024)
    ap.add_argument("--budget-mib", type=float, default=2.0)
    ap.add_argument("--sync", action="store_true")
    args = ap.parse_args()

    path = tempfile.mkdtemp(prefix="lsm-recovery-mem-")
    try:
        build_wal_only(path, args.records, args.value_size, sync=args.sync)
        wal_path = os.path.join(path, "wal_000000.log")
        print("WAL-only recovery: records=%d value=%dB wal=%dB" % (
            args.records, args.value_size, os.path.getsize(wal_path)
        ))

        rss_before = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        tracemalloc.start()
        base, _ = tracemalloc.get_traced_memory()
        t0 = time.perf_counter()
        db = lsmdb.open(path)
        t1 = time.perf_counter()
        current, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()

        extra_peak = peak - base
        extra_current = current - base
        budget = int(args.budget_mib * (1 << 20))
        print("open %.2fs  extra heap: current=%dB peak=%dB  budget=%dB" % (
            t1 - t0, extra_current, extra_peak, budget
        ))
        print("recovery report: %r" % (db.recovery_report,))
        print("maxrss before/after (platform units): %d / %d" % (
            rss_before, resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        ))

        assert db.recovery_report["complete_records"] == args.records
        assert not db.recovery_report["torn_tail"]
        assert sum(1 for _ in db.scan(None, None)) == args.records
        db.close()

        db = lsmdb.open(path)
        assert db.recovery_report["replayed"] is False, (
            "successfully recovered WALs must not be replayed on the next open"
        )
        db.close()

        if extra_peak > budget:
            raise SystemExit(
                "recovery heap %dB exceeds budget %dB" % (extra_peak, budget)
            )
        print("PASS: startup heap <= %.1f MiB at the measured record scale"
              % args.budget_mib)
    finally:
        shutil.rmtree(path, ignore_errors=True)


if __name__ == "__main__":
    main()
