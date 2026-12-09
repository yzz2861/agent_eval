import os

from pydb import Database
from pydb.pager import PAGE_SIZE


def populate(directory, count=540):
    db = Database(str(directory))
    for i in range(1, count + 1):
        db.insert(i, f"user{i}", f"user{i}@example.com")
    db.close()


def expected(i):
    return (i, f"user{i}", f"user{i}@example.com")


def test_short_tail_inside_zero_padding_keeps_all_540_rows(tmp_path):
    populate(tmp_path)
    data_file = tmp_path / "mydb.db"
    os.truncate(data_file, data_file.stat().st_size - 500)

    db = Database(str(tmp_path))
    report = db.recovery_report

    assert report.truncated
    assert report.truncated_bytes == 500
    assert not report.damaged
    assert not report.rebuilt
    assert report.missing_ids == []
    assert all(db.get(i) == expected(i) for i in range(1, 541))
    assert all(db.find_by_email(f"user{i}@example.com") == expected(i)
               for i in range(1, 541))
    assert any(page.status == "complete-short-tail" for page in report.pages)
    db.close()


def test_tail_gap_cutting_cells_marks_only_lost_rows(tmp_path):
    populate(tmp_path)
    data_file = tmp_path / "mydb.db"
    os.truncate(data_file, data_file.stat().st_size - 3000)

    db = Database(str(tmp_path))
    report = db.recovery_report

    assert report.damaged
    assert report.rebuilt
    assert report.truncated_bytes == 3000
    assert report.missing_ids
    assert report.missing_ids == list(range(536, 541))
    assert report.unresolved_lost_cells == len(report.missing_ids)
    assert all(db.get(i) == expected(i) for i in range(1, 536))
    assert all(db.get(i) is None for i in range(536, 541))
    assert all(db.find_by_email(f"user{i}@example.com") is None
               for i in range(536, 541))
    db.close()


def test_wal_confirms_rows_lost_from_the_tail(tmp_path):
    db = Database(str(tmp_path))
    for i in range(1, 501):
        db.insert(i, f"user{i}", f"user{i}@example.com")
    db.checkpoint()
    for i in range(501, 541):
        db.insert(i, f"user{i}", f"user{i}@example.com")

    # Crash without another checkpoint, then damage the checkpointed main file.
    db.rows.pager.close()
    db.index.pager.close()
    db.wal.close()
    data_file = tmp_path / "mydb.db"
    os.truncate(data_file, data_file.stat().st_size - 6000)

    recovered = Database(str(tmp_path))
    report = recovered.recovery_report
    assert report.wal_recovered == 40
    assert all(recovered.get(i) == expected(i) for i in range(501, 541))
    assert all(recovered.find_by_email(f"user{i}@example.com") == expected(i)
               for i in range(501, 541))
    assert all(row_id <= 500 for row_id in report.missing_ids)
    assert len(report.missing_ids) == 17
    recovered.close()


def test_missing_rows_stay_marked_after_a_clean_restart(tmp_path):
    populate(tmp_path)
    data_file = tmp_path / "mydb.db"
    os.truncate(data_file, data_file.stat().st_size - 3000)

    first = Database(str(tmp_path))
    missing = first.missing_ids
    first.close()

    second = Database(str(tmp_path))
    assert second.missing_ids == missing
    assert second.get(540) is None
    second.close()


def test_verifying_a_good_page_reads_only_that_page(tmp_path):
    populate(tmp_path)
    data_file = tmp_path / "mydb.db"
    os.truncate(data_file, data_file.stat().st_size - 3000)
    db = Database(str(tmp_path))
    size_before = data_file.stat().st_size

    db.rows.pager.bytes_read = 0
    db.rows.pager.read_calls = 0
    result = db.verify_page(1)

    assert result.complete
    assert result.bytes_read == PAGE_SIZE
    assert db.rows.pager.bytes_read == PAGE_SIZE
    assert db.rows.pager.read_calls == 1
    assert data_file.stat().st_size == size_before
    assert not (tmp_path / "mydb.db.tmp").exists()
    db.close()
