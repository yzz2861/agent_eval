import threading
import time
import tracemalloc

import pytest

from lsm_engine import LSMEngine

MAX_KEY = chr(0x10FFFF)


def key(index: int) -> str:
    return f"k{index:04d}"


def value(index: int) -> str:
    return f"value-{index:04d}"


def test_paused_900_key_scan_allows_fast_write_and_uses_little_heap(tmp_path):
    engine = LSMEngine(str(tmp_path))
    initial = {key(i): value(i) for i in range(900)}
    for item_key, item_value in initial.items():
        engine.set(item_key, item_value)

    tracemalloc.start(25)
    cursor = engine.scan("", MAX_KEY)
    first = next(cursor)
    current, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    assert first == (key(0), value(0))
    assert current < 128 * 1024
    assert peak < 128 * 1024

    write_result = {}

    def write_during_scan():
        started = time.perf_counter()
        engine.set("write-during-scan", "committed")
        write_result["elapsed_ms"] = (time.perf_counter() - started) * 1000

    writer = threading.Thread(target=write_during_scan)
    writer.start()
    time.sleep(0.08)
    writer.join(0.05)

    assert not writer.is_alive()
    assert write_result["elapsed_ms"] < 40

    rows = [first, *cursor]
    assert len(rows) == 900
    assert [row_key for row_key, _ in rows] == [key(i) for i in range(900)]
    assert dict(rows) == initial

    fresh = dict(engine.scan("", MAX_KEY))
    assert fresh["write-during-scan"] == "committed"
    assert len(fresh) == 901

    engine.close()
    reopened = LSMEngine(str(tmp_path))
    try:
        assert reopened.get("write-during-scan") == "committed"
        assert reopened.get(key(899)) == value(899)
        assert sum(1 for _ in reopened.scan("", MAX_KEY)) == 901
    finally:
        reopened.close()


def test_paused_scan_keeps_start_commit_view(tmp_path):
    engine = LSMEngine(str(tmp_path))
    for i in range(120):
        engine.set(key(i), value(i))

    cursor = engine.scan("", MAX_KEY)
    first = next(cursor)
    engine.set(key(0), "updated-0")
    engine.set(key(60), "updated-60")
    engine.delete(key(90))
    engine.set("new-after-scan", "new-value")

    old_rows = dict([first, *cursor])
    assert len(old_rows) == 120
    assert old_rows[key(0)] == value(0)
    assert old_rows[key(60)] == value(60)
    assert old_rows[key(90)] == value(90)
    assert "new-after-scan" not in old_rows

    current = dict(engine.scan("", MAX_KEY))
    assert current[key(0)] == "updated-0"
    assert current[key(60)] == "updated-60"
    assert key(90) not in current
    assert engine.get(key(90)) is None
    assert current["new-after-scan"] == "new-value"
    assert len(current) == 120

    engine.close()


def test_closing_cursor_releases_scan_snapshot_refs(tmp_path):
    engine = LSMEngine(str(tmp_path))
    for i in range(900):
        engine.set(key(i), value(i))

    cursor = engine.scan("", MAX_KEY)
    assert next(cursor) == (key(0), value(0))
    cursor.close()

    assert engine._memtable._scan_refs == 0
    assert engine._memtable._old_versions == {}

    engine.set("after-close", "ok")
    assert engine.get("after-close") == "ok"
    engine.close()


def test_streaming_merge_combines_memtable_and_sst(tmp_path):
    engine = LSMEngine(str(tmp_path))
    for i in range(120):
        engine.set(key(i), value(i))
    engine.flush()

    cursor = engine.scan("", MAX_KEY)
    first = next(cursor)
    assert first == (key(0), value(0))

    engine.set(key(0), "after-flush-update")
    engine.set("after-flush-new", "x")

    old_rows = dict([first, *cursor])
    assert old_rows == {key(i): value(i) for i in range(120)}

    current = dict(engine.scan("", MAX_KEY))
    assert current[key(0)] == "after-flush-update"
    assert current["after-flush-new"] == "x"
    assert len(current) == 121

    cursor.close()
    engine.close()

    reopened = LSMEngine(str(tmp_path))
    try:
        assert reopened.get(key(0)) == "after-flush-update"
        assert reopened.get("after-flush-new") == "x"
        assert len(list(reopened.scan("", MAX_KEY))) == 121
    finally:
        reopened.close()


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-v"]))
