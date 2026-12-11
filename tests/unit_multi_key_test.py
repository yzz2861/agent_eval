"""Regression tests for coherent exact-key multi-key reads.

The occupancy test builds 32 SSTables whose key ranges are disjoint from the
two report keys plus four target-related segments (two versions for each of
the two keys).  A batch read must pin only those four relevant readers.
"""

import os
import shutil
import sys
import tempfile
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import lsmdb  # noqa: E402
from lsmdb.sstable import SSTableReader  # noqa: E402

KEY_A = b"report:orders"
KEY_B = b"report:users"
MISSING = b"report:missing"
BASE_A = b"orders-base"
BASE_B = b"users-base"
NEXT_A = b"orders-new"
NEXT_B = b"users-new"


def _options():
    return lsmdb.Options(
        memtable_max_bytes=4096,
        block_size=256,
        l0_compaction_trigger=100,
        base_level_bytes=1 << 30,
        target_file_size=1 << 20,
        bloom_fp_rate=0.01,
        sync=False,
        compaction="hybrid",
    )


def _seed_occupancy_database(path):
    db = lsmdb.open(path, options=_options())

    # Thirty-two live segments whose ranges are all outside the report keys.
    for index in range(32):
        db.put(b"segment:%02d" % index, b"unrelated-%02d" % index)
        db.flush()

    # Two report keys, each with an older and a newer segment: exactly four
    # relevant data segments for the batch.
    db.put(KEY_A, BASE_A)
    db.flush()
    db.put(KEY_B, BASE_B)
    db.flush()
    db.put(KEY_A, NEXT_A)
    db.flush()
    db.put(KEY_B, NEXT_B)
    db.flush()
    return db


class PinRecorder:
    """Record real reader pins and the query's concurrent pinned-set peak."""

    def __init__(self):
        self.readers = []
        self.paths = []
        self.active = set()
        self.peak = 0
        self.acquire_calls = 0
        self.release_calls = 0
        self._orig_acquire = SSTableReader.acquire
        self._orig_release = SSTableReader.release

    def __enter__(self):
        recorder = self

        def acquire(self):
            pinned = recorder._orig_acquire(self)
            if pinned:
                recorder.acquire_calls += 1
                recorder.readers.append(self)
                recorder.paths.append(self.path)
                recorder.active.add(id(self))
                recorder.peak = max(recorder.peak, len(recorder.active))
            return pinned

        def release(self):
            recorder._orig_release(self)
            recorder.release_calls += 1
            recorder.active.discard(id(self))

        SSTableReader.acquire = acquire
        SSTableReader.release = release
        return self

    def __exit__(self, exc_type, exc, traceback):
        SSTableReader.acquire = self._orig_acquire
        SSTableReader.release = self._orig_release
        return False


def test_multi_get_aligned_values_missing_default_and_key_mapping():
    path = tempfile.mkdtemp(prefix="lsm-multi-basic-")
    db = None
    try:
        db = _seed_occupancy_database(path)
        values = db.multi_get([KEY_A, MISSING, KEY_B], default=b"absent")

        assert values == [NEXT_A, b"absent", NEXT_B]
        assert values[0] == NEXT_A
        assert values[1] == b"absent"
        assert values[2] == NEXT_B
        assert values[KEY_A] == NEXT_A
        assert values[KEY_B] == NEXT_B
        assert values.get(MISSING) == b"absent"
        assert values.get(b"report:not-requested", b"custom") == b"custom"
        assert values.as_dict() == {
            KEY_A: NEXT_A,
            MISSING: b"absent",
            KEY_B: NEXT_B,
        }
        assert list(values.items()) == [
            (KEY_A, NEXT_A),
            (MISSING, b"absent"),
            (KEY_B, NEXT_B),
        ]

        assert db.multi_get([KEY_A, KEY_A]) == [NEXT_A, NEXT_A]
        assert db.get_many([KEY_B])[KEY_B] == NEXT_B
        assert db.mget([KEY_A]) == [NEXT_A]
        assert db.consistent_multi_get([KEY_B]) == [NEXT_B]
    finally:
        if db is not None:
            db.close()
        shutil.rmtree(path, ignore_errors=True)


def test_multi_get_pins_at_most_four_relevant_segments():
    path = tempfile.mkdtemp(prefix="lsm-multi-occ-")
    db = None
    try:
        db = _seed_occupancy_database(path)
        with PinRecorder() as pins:
            values = db.multi_get([KEY_A, KEY_B])

        assert values == [NEXT_A, NEXT_B]
        assert pins.acquire_calls == 4
        assert pins.release_calls == 4
        assert len(pins.paths) == 4
        assert len(set(pins.paths)) == 4
        assert pins.peak == 4

        actual_ids = {
            int(os.path.basename(reader_path)[4:-4])
            for reader_path in pins.paths
        }
        assert actual_ids == {32, 33, 34, 35}
        assert all(os.path.basename(path).startswith("sst_") for path in pins.paths)
        assert all(reader._refs == 0 for reader in pins.readers)

        # Single-key reads remain independently reliable after the batch.
        assert db.get(KEY_A) == NEXT_A
        assert db.get(KEY_B) == NEXT_B
    finally:
        if db is not None:
            db.close()
        shutil.rmtree(path, ignore_errors=True)


def test_multi_get_missing_and_tombstone_have_deterministic_result():
    path = tempfile.mkdtemp(prefix="lsm-multi-missing-")
    db = None
    try:
        db = lsmdb.open(path, options=_options())
        db.put(b"live", b"value")
        db.flush()
        db.put(b"gone", b"old-value")
        db.flush()
        db.delete(b"gone")
        db.flush()

        assert db.multi_get([b"live", b"gone", b"never"]) == [
            b"value", None, None,
        ]
        assert db.multi_get([b"gone"], default=b"deleted-default") == [
            b"deleted-default",
        ]
        assert db.get(b"gone") is None
    finally:
        if db is not None:
            db.close()
        shutil.rmtree(path, ignore_errors=True)


def test_batch_remains_one_version_when_flush_and_compaction_interleave():
    path = tempfile.mkdtemp(prefix="lsm-multi-interleave-")
    db = None
    try:
        db = _seed_occupancy_database(path)
        original_get = SSTableReader.get
        state = {"triggered": False}

        def interleaved_get(self, key):
            result = original_get(self, key)
            if (
                key == KEY_A
                and result is not None
                and not state["triggered"]
            ):
                state["triggered"] = True
                # A new report version lands while the batch is reading.
                db.put(KEY_A, b"interleaved-a")
                db.put(KEY_B, b"interleaved-b")
                db.flush()
                # Background-style segment retirement merges the whole L0 set.
                with db._lock:
                    db._force_l0()
            return result

        with patch.object(SSTableReader, "get", interleaved_get):
            values = db.multi_get([KEY_A, KEY_B])

        assert state["triggered"] is True
        # Both keys were resolved from the pre-interleaving snapshot.
        assert values == [NEXT_A, NEXT_B]
        # Reads started after the batch see the newly committed version.
        assert db.get(KEY_A) == b"interleaved-a"
        assert db.get(KEY_B) == b"interleaved-b"
    finally:
        if db is not None:
            db.close()
        shutil.rmtree(path, ignore_errors=True)


if __name__ == "__main__":
    for name, function in sorted(globals().items()):
        if name.startswith("test_") and callable(function):
            function()
            print("PASS", name)
    print("ALL multi-key tests passed")
