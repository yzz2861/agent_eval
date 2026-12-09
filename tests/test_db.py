import struct
import tracemalloc

import pytest

from pydb import Database
from pydb.btree import BTree
from pydb.db import DB_FILE_NAME, IDX_FILE_NAME, ROW_SIZE, hash_email, serialize_row
from pydb.pager import RollbackJournal
from pydb.wal import WAL


def build_checkpointed_database(path, row_count):
    row_path = str(path / DB_FILE_NAME)
    index_path = str(path / IDX_FILE_NAME)
    rows = BTree(row_path, ROW_SIZE)
    index = BTree(index_path, 4)
    for i in range(1, row_count + 1):
        email = f"user{i}@example.com"
        rows.insert(i, serialize_row(i, f"user{i}", email))
        index.insert(hash_email(email), struct.pack("I", i))
    rows.pager.checkpoint()
    index.pager.checkpoint()
    rows.close()
    index.close()
    WAL(str(path / "wal.log")).close()


def test_insert_get_and_find_by_email(tmp_path):
    db = Database(str(tmp_path))
    db.insert(1, "anirudh", "anirudh@example.com")

    assert db.get(1) == (1, "anirudh", "anirudh@example.com")
    assert db.find_by_email("anirudh@example.com") == (1, "anirudh", "anirudh@example.com")
    assert db.get(2) is None
    assert db.find_by_email("nobody@example.com") is None


def test_duplicate_id_is_rejected_and_not_logged(tmp_path):
    db = Database(str(tmp_path))
    db.insert(1, "a", "a@example.com")
    wal_size = (tmp_path / "wal.log").stat().st_size

    with pytest.raises(KeyError):
        db.insert(1, "b", "b@example.com")
    assert db.get(1) == (1, "a", "a@example.com")
    assert (tmp_path / "wal.log").stat().st_size == wal_size


@pytest.mark.parametrize("row_id,user,email", [
    (-1, "a", "a@example.com"),
    (2**32, "a", "a@example.com"),
    (1, "u" * 33, "a@example.com"),
    (1, "a", "e" * 256),
])
def test_values_that_do_not_fit_the_row_format_are_rejected(tmp_path, row_id, user, email):
    db = Database(str(tmp_path))
    with pytest.raises(ValueError):
        db.insert(row_id, user, email)
    assert (tmp_path / "wal.log").stat().st_size == 0


def test_clean_close_checkpoints_and_empties_the_wal(tmp_path):
    db = Database(str(tmp_path))
    for i in range(1, 101):
        db.insert(i, f"user{i}", f"user{i}@example.com")
    db.close()

    assert (tmp_path / "wal.log").stat().st_size == 0
    reopened = Database(str(tmp_path))
    assert reopened.recovered == 0
    assert reopened.get(100) == (100, "user100", "user100@example.com")


def test_local_insert_checkpoint_avoids_loading_unchanged_pages(tmp_path):
    build_checkpointed_database(tmp_path, 3100)
    db = Database(str(tmp_path))
    assert db.rows.pager.disk_num_pages > 200

    row_unchanged_before = db.rows.pager.unchanged_page_loads
    index_unchanged_before = db.index.pager.unchanged_page_loads
    db.insert(3101, "user3101", "user3101@example.com")

    tracemalloc.start()
    before = tracemalloc.take_snapshot()
    db.checkpoint()
    after = tracemalloc.take_snapshot()
    heap_growth = sum(stat.size_diff for stat in after.compare_to(before, "lineno"))
    tracemalloc.stop()

    assert db.rows.pager.unchanged_page_loads - row_unchanged_before < 20
    assert db.index.pager.unchanged_page_loads - index_unchanged_before < 20
    assert heap_growth < 384 * 1024
    assert not db.rows.pager.dirty_pages
    assert not db.index.pager.dirty_pages
    db.close()

    reopened = Database(str(tmp_path))
    assert reopened.get(3101) == (3101, "user3101", "user3101@example.com")
    assert reopened.find_by_email("user3101@example.com") == (
        3101, "user3101", "user3101@example.com")


def test_checkpoint_rollback_restores_both_trees_together(tmp_path):
    db = Database(str(tmp_path))
    db.insert(1, "old-user", "old@example.com")
    db.checkpoint()
    original_rows = (tmp_path / DB_FILE_NAME).read_bytes()
    original_index = (tmp_path / IDX_FILE_NAME).read_bytes()

    db.insert(2, "new-user", "new@example.com")
    journal = RollbackJournal(str(tmp_path))
    journal.begin([(DB_FILE_NAME, db.rows.pager), (IDX_FILE_NAME, db.index.pager)])
    db.rows.pager.apply_checkpoint()

    assert RollbackJournal.recover(str(tmp_path))
    assert (tmp_path / DB_FILE_NAME).read_bytes() == original_rows
    assert (tmp_path / IDX_FILE_NAME).read_bytes() == original_index
    assert not (tmp_path / "checkpoint.journal").exists()

    reopened = Database(str(tmp_path))
    assert reopened.get(1) == (1, "old-user", "old@example.com")
    assert reopened.get(2) == (2, "new-user", "new@example.com")
    assert reopened.find_by_email("new@example.com") == (
        2, "new-user", "new@example.com")


def test_torn_checkpoint_journal_is_ignored(tmp_path):
    build_checkpointed_database(tmp_path, 10)
    original_rows = (tmp_path / DB_FILE_NAME).read_bytes()
    original_index = (tmp_path / IDX_FILE_NAME).read_bytes()
    (tmp_path / "checkpoint.journal").write_bytes(b"PYDBJRN1" + b"\x00" * 20)

    assert RollbackJournal.recover(str(tmp_path)) is False
    assert not (tmp_path / "checkpoint.journal").exists()
    assert (tmp_path / DB_FILE_NAME).read_bytes() == original_rows
    assert (tmp_path / IDX_FILE_NAME).read_bytes() == original_index
