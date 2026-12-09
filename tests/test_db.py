import pytest

from pydb import Database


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


def test_failed_commit_leaves_no_trace(tmp_path, monkeypatch):
    db = Database(str(tmp_path))
    for i in range(1, 251):
        db.insert(i, f"user{i}", f"user{i}@example.com")
    db.close()
    db = Database(str(tmp_path))

    original_commit = db.wal.log_commit
    monkeypatch.setattr(db.wal, "log_commit", lambda txn_id: (_ for _ in ()).throw(OSError("read-only")))
    with pytest.raises(OSError):
        db.insert(251, "user251", "user251@example.com")
    monkeypatch.setattr(db.wal, "log_commit", original_commit)

    assert db.get(251) is None
    assert db.find_by_email("user251@example.com") is None
    assert (tmp_path / "wal.log").stat().st_size == 0
    assert db.get(250) == (250, "user250", "user250@example.com")

    db.insert(251, "user251", "user251@example.com")
    db.insert(252, "user252", "user252@example.com")
    assert db.get(251) == (251, "user251", "user251@example.com")
    assert db.find_by_email("user251@example.com") == (251, "user251", "user251@example.com")

    db.close()
    reopened = Database(str(tmp_path))
    assert reopened.recovered == 0
    assert reopened.get(251) == (251, "user251", "user251@example.com")


def test_failure_after_primary_apply_rolls_back_both_trees(tmp_path, monkeypatch):
    db = Database(str(tmp_path))

    original_insert = db.index.insert

    def fail_after_apply(key, value):
        original_insert(key, value)
        raise OSError("read-only")

    monkeypatch.setattr(db.index, "insert", fail_after_apply)
    with pytest.raises(OSError):
        db.insert(7, "user7", "user7@example.com")

    assert db.get(7) is None
    assert db.find_by_email("user7@example.com") is None

    monkeypatch.setattr(db.index, "insert", original_insert)
    db.insert(8, "user8", "user8@example.com")
    assert db.get(8) == (8, "user8", "user8@example.com")
    assert db.find_by_email("user8@example.com") == (8, "user8", "user8@example.com")
