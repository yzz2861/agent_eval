import os
import subprocess
import sys

import pytest

from pydb import Database

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="needs flock and SIGKILL")

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CHILD = os.path.join(ROOT, "tests", "snapshot_child.py")


def spawn(directory, start, end, failpoint=None):
    env = dict(os.environ, PYTHONPATH=ROOT)
    if failpoint:
        env["PYDB_FAILPOINT"] = failpoint
    return subprocess.Popen(
        [sys.executable, CHILD, str(directory), str(start), str(end), "close"],
        stdout=subprocess.PIPE,
        text=True,
        env=env,
    )


def expected(i):
    return (i, f"user{i}", f"user{i}@example.com")


def sizes(directory):
    return tuple((directory / name).stat().st_size for name in ("mydb.db", "email.idx"))


def test_old_reader_keeps_its_view_and_release_writes_no_data_bytes(tmp_path):
    db = Database(str(tmp_path))
    for i in range(1, 257):
        db.insert(i, f"user{i}", f"user{i}@example.com")
    db.close()

    reader = Database.open_read_only(str(tmp_path))
    child = spawn(tmp_path, 257, 512)
    assert child.wait() == 0
    child.stdout.close()

    # New handles see the whole imported batch through both indexes.
    fresh = Database(str(tmp_path))
    for i in range(257, 513):
        assert fresh.get(i) == expected(i)
        assert fresh.find_by_email(f"user{i}@example.com") == expected(i)
    fresh.close()

    # The old handle still sees its complete snapshot, including rows first
    # touched after the writer finished, and none of the newer rows.
    for i in range(1, 257):
        assert reader.get(i) == expected(i)
        assert reader.find_by_email(f"user{i}@example.com") == expected(i)
    for i in range(257, 513):
        assert reader.get(i) is None
        assert reader.find_by_email(f"user{i}@example.com") is None

    before = sizes(tmp_path)
    reader.close()
    assert sizes(tmp_path) == before

    # Closing the old reader must not remove the imported rows.
    reopened = Database(str(tmp_path))
    for i in range(1, 513):
        assert reopened.get(i) == expected(i)
        assert reopened.find_by_email(f"user{i}@example.com") == expected(i)
    reopened.close()


@pytest.mark.parametrize("failpoint", ["between_checkpoints", "before_wal_truncate"])
def test_recovery_after_handoff_keeps_acknowledged_rows_and_old_snapshot(tmp_path, failpoint):
    db = Database(str(tmp_path))
    for i in range(1, 257):
        db.insert(i, f"user{i}", f"user{i}@example.com")
    db.close()

    reader = Database(str(tmp_path), read_only=True)
    child = spawn(tmp_path, 257, 512, failpoint=failpoint)
    assert child.wait() == 1
    child.stdout.close()

    for i in range(1, 257):
        assert reader.get(i) == expected(i)
        assert reader.find_by_email(f"user{i}@example.com") == expected(i)
    for i in range(257, 513):
        assert reader.get(i) is None

    before = sizes(tmp_path)
    reader.close()
    assert sizes(tmp_path) == before

    recovered = Database(str(tmp_path))
    for i in range(1, 513):
        assert recovered.get(i) == expected(i)
        assert recovered.find_by_email(f"user{i}@example.com") == expected(i)
    recovered.close()

    final = Database.open_read_only(str(tmp_path))
    assert final.get(512) == expected(512)
    assert final.find_by_email("user512@example.com") == expected(512)
    final.close()
