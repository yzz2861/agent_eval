"""Secondary-index buckets must keep distinct emails that share a CRC32 hash."""
import struct

from pydb import Database
from pydb.db import hash_email
from pydb.pager import Pager


# Two valid emails with the same CRC32: a 32-bit hash collision.
EMAIL_A = "gnyijstj@example.com"
EMAIL_B = "etislvlf@example.com"


def test_colliding_emails_keep_both_primary_records_after_reopen(tmp_path):
    assert hash_email(EMAIL_A) == hash_email(EMAIL_B)

    db = Database(str(tmp_path))
    db.insert(1, "first", EMAIL_A)
    db.insert(2, "second", EMAIL_B)

    assert db.find_by_email(EMAIL_A) == (1, "first", EMAIL_A)
    assert db.find_by_email(EMAIL_B) == (2, "second", EMAIL_B)
    assert db.find_all_by_email(EMAIL_A) == [(1, "first", EMAIL_A)]
    assert db.find_all_by_email(EMAIL_B) == [(2, "second", EMAIL_B)]

    bucket = {struct.unpack("I", value)[0]
              for value in db.index.search_all(hash_email(EMAIL_A))}
    assert bucket == {1, 2}
    db.close()

    reopened = Database(str(tmp_path))
    assert reopened.recovered == 0
    assert reopened.find_by_email(EMAIL_A) == (1, "first", EMAIL_A)
    assert reopened.find_by_email(EMAIL_B) == (2, "second", EMAIL_B)


def test_duplicate_email_still_keeps_only_the_latest_mapping(tmp_path):
    db = Database(str(tmp_path))
    db.insert(1, "old", "same@example.com")
    db.insert(2, "new", "same@example.com")

    assert db.find_all_by_email("same@example.com") == [(2, "new", "same@example.com")]
    assert db.find_by_email("same@example.com") == (2, "new", "same@example.com")


def test_collision_lookup_touches_a_bounded_number_of_pages(tmp_path):
    db = Database(str(tmp_path))
    for row_id in range(1, 351):
        db.insert(row_id, f"user{row_id}", f"user{row_id}@example.com")
    db.insert(351, "first", EMAIL_A)
    db.insert(352, "second", EMAIL_B)

    assert db.rows.pager.num_pages > 8
    original_get_page = Pager.get_page
    calls = []

    def counting_get_page(pager, page_num):
        calls.append(page_num)
        return original_get_page(pager, page_num)

    Pager.get_page = counting_get_page
    try:
        calls.clear()
        assert db.find_by_email(EMAIL_A) == (351, "first", EMAIL_A)
        assert len(calls) <= 8

        calls.clear()
        assert db.find_by_email(EMAIL_B) == (352, "second", EMAIL_B)
        assert len(calls) <= 8
    finally:
        Pager.get_page = original_get_page


def test_collision_is_rebuilt_idempotently_from_the_wal(tmp_path):
    db = Database(str(tmp_path))
    db.insert(1, "first", EMAIL_A)
    db.insert(2, "second", EMAIL_B)

    # Drop the process state without checkpointing, as a kill -9 would.
    db.rows.close()
    db.index.close()
    db.wal.close()

    recovered = Database(str(tmp_path))
    assert recovered.recovered == 2
    assert recovered.find_by_email(EMAIL_A) == (1, "first", EMAIL_A)
    assert recovered.find_by_email(EMAIL_B) == (2, "second", EMAIL_B)
