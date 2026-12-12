"""Scale regression: internal B-tree splitting at the 14,321-record boundary.

The original engine kept page 0 as a two-level root and refused to split an
internal node.  With 291-byte primary rows that boundary is reached while
appending the records after a 14,000-record checkpoint.
"""

from pydb import Database

BASELINE_COUNT = 14_000
INCREMENT_COUNT = 500
TOTAL_COUNT = BASELINE_COUNT + INCREMENT_COUNT
MIDDLE_ID = (1 + TOTAL_COUNT) // 2
MISSING_ID = TOTAL_COUNT + 1
MISSING_EMAIL = "missing-user@example.com"
READ_PAGE_LIMIT = 24


def username(row_id):
    return f"user{row_id}"


def email(row_id):
    return f"user{row_id}@example.com"


def expected_row(row_id):
    return row_id, username(row_id), email(row_id)


def write_baseline(directory):
    db = Database(str(directory))
    try:
        for row_id in range(1, BASELINE_COUNT + 1):
            db.insert(row_id, username(row_id), email(row_id))
    finally:
        db.close()


def crash_after_increment(directory):
    """Commit the increment, then drop handles without a checkpoint."""
    db = Database(str(directory))
    for row_id in range(BASELINE_COUNT + 1, TOTAL_COUNT + 1):
        db.insert(row_id, username(row_id), email(row_id))
    db.rows.close()
    db.index.close()
    db.wal.close()


def assert_all_records(db):
    for row_id in range(1, TOTAL_COUNT + 1):
        assert db.get(row_id) == expected_row(row_id)
        assert db.find_by_email(email(row_id)) == expected_row(row_id)

    assert db.get(MISSING_ID) is None
    assert db.find_by_email(MISSING_EMAIL) is None


def test_scaled_crash_recovery_and_cold_read_budget(tmp_path):
    write_baseline(tmp_path)
    crash_after_increment(tmp_path)

    first_reopen = Database(str(tmp_path))
    assert first_reopen.recovered == INCREMENT_COUNT
    assert_all_records(first_reopen)
    first_reopen.close()

    second_cold_open = Database(str(tmp_path))
    assert second_cold_open.recovered == 0

    for row_id in (1, MIDDLE_ID, TOTAL_COUNT):
        assert second_cold_open.get(row_id) == expected_row(row_id)
        assert second_cold_open.find_by_email(email(row_id)) == expected_row(row_id)

    assert second_cold_open.get(MISSING_ID) is None
    assert second_cold_open.find_by_email(MISSING_EMAIL) is None

    pages_read = (
        second_cold_open.rows.pager.pages_read
        + second_cold_open.index.pager.pages_read
    )
    assert pages_read <= READ_PAGE_LIMIT, pages_read

    second_cold_open.close()
