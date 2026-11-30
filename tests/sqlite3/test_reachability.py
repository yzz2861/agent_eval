from __future__ import annotations

import sqlite3
import struct
from io import BytesIO

from dissect.database.sqlite3.reachability import analyze_reachability, analyze_snapshots
from dissect.database.sqlite3.sqlite3 import SQLite3

PAGE_SIZE = 512

# Offsets in the database header, see https://sqlite.org/fileformat2.html#database_header
FIRST_FREELIST_PAGE_OFFSET = 32
FREELIST_PAGE_COUNT_OFFSET = 36

# See https://sqlite.org/fileformat2.html#wal_file_format
WAL_HEADER_MAGIC_LE = 0x377F0682
WAL_VERSION = 3007000


def _generate_db() -> bytes:
    """Generate a small SQLite3 database image in memory, with an index and a freelist."""
    conn = sqlite3.connect(":memory:")
    conn.execute(f"PRAGMA page_size = {PAGE_SIZE}")
    conn.execute("CREATE TABLE test (id INTEGER PRIMARY KEY, value TEXT)")
    conn.execute("CREATE INDEX idx_value ON test (value)")
    conn.executemany(
        "INSERT INTO test (id, value) VALUES (?, ?)",
        [(i, f"value-{i:04d}-" + "x" * 40) for i in range(1, 201)],
    )
    # A disposable table that is dropped again, leaving its pages on the freelist.
    conn.execute("CREATE TABLE disposable (id INTEGER PRIMARY KEY, value TEXT)")
    conn.executemany(
        "INSERT INTO disposable (id, value) VALUES (?, ?)",
        [(i, "y" * 100) for i in range(1, 301)],
    )
    conn.commit()
    conn.execute("DROP TABLE disposable")
    conn.commit()
    data = conn.serialize()
    conn.close()
    return data


def _generate_wal(data: bytes, page_number: int = 2) -> bytes:
    """Generate a minimal WAL image in memory with a single commit for the given page of the image."""
    salt1 = 0x11111111
    salt2 = 0x22222222
    page_count = len(data) // PAGE_SIZE
    header = struct.pack(">8I", WAL_HEADER_MAGIC_LE, WAL_VERSION, PAGE_SIZE, 0, salt1, salt2, 0, 0)
    page_data = data[(page_number - 1) * PAGE_SIZE : page_number * PAGE_SIZE]
    frame = struct.pack(">6I", page_number, page_count, salt1, salt2, 0, 0) + page_data
    return header + frame


def _claim_page_as_free(data: bytes, page: int, times: int = 1) -> bytes:
    """Return a copy of the image with the given page appended one or more times to the freelist trunk."""
    buf = bytearray(data)
    trunk = int.from_bytes(buf[FIRST_FREELIST_PAGE_OFFSET : FIRST_FREELIST_PAGE_OFFSET + 4], "big")
    assert trunk > 0, "generated image has no freelist trunk"

    trunk_offset = (trunk - 1) * PAGE_SIZE
    leaf_count = int.from_bytes(buf[trunk_offset + 4 : trunk_offset + 8], "big")
    assert leaf_count + times <= (PAGE_SIZE - 8) // 4, "freelist trunk leaf capacity exceeded"

    for i in range(times):
        offset = trunk_offset + 8 + (leaf_count + i) * 4
        buf[offset : offset + 4] = page.to_bytes(4, "big")
    buf[trunk_offset + 4 : trunk_offset + 8] = (leaf_count + times).to_bytes(4, "big")

    claimed = int.from_bytes(buf[FREELIST_PAGE_COUNT_OFFSET : FREELIST_PAGE_COUNT_OFFSET + 4], "big")
    buf[FREELIST_PAGE_COUNT_OFFSET : FREELIST_PAGE_COUNT_OFFSET + 4] = (claimed + times).to_bytes(4, "big")
    return bytes(buf)


def _drop_freelist_claim(data: bytes) -> bytes:
    """Return a copy of the image with the freelist claim removed from the header."""
    buf = bytearray(data)
    buf[FIRST_FREELIST_PAGE_OFFSET : FREELIST_PAGE_COUNT_OFFSET + 4] = b"\x00" * 8
    return bytes(buf)


def _freelist_leaf(image: bytes) -> int:
    """Return a freelist leaf page of the image, i.e. a claimed page that is not the trunk."""
    trunk = int.from_bytes(image[FIRST_FREELIST_PAGE_OFFSET : FIRST_FREELIST_PAGE_OFFSET + 4], "big")
    report = analyze_reachability(SQLite3(BytesIO(image)))
    return next(page for page in report.freelist_pages if page != trunk)


def test_reachability_clean_image() -> None:
    """A healthy image partitions into active and freelist pages without conflicts."""
    db = SQLite3(BytesIO(_generate_db()))
    assert db.header.freelist_page_count > 0

    report = analyze_reachability(db)

    assert report.label == "current"
    assert report.active_pages
    assert report.freelist_pages
    assert not report.conflicts
    assert not report.unverifiable_pages
    assert not report.duplicate_freelist_references
    assert report.freelist_claimed_count == len(report.freelist_pages)

    # The schema, table and index roots are all part of the active tree.
    assert 1 in report.active_pages
    assert db.table("test").page in report.active_pages
    assert db.index("idx_value").page in report.active_pages


def test_reachability_conflicting_cleanup_claim() -> None:
    """A freelist claim on a page still referenced by the active index conflicts with the evidence."""
    data = _generate_db()
    index_root = SQLite3(BytesIO(data)).index("idx_value").page

    db = SQLite3(BytesIO(_claim_page_as_free(data, index_root)))
    report = analyze_reachability(db)

    # The page is reachable from the active index tree, yet claimed free by the freelist.
    assert index_root in report.active_pages
    assert index_root in report.freelist_pages
    assert report.conflicts == {index_root}


def test_reachability_duplicate_freelist_pointers() -> None:
    """Repeated pointers to the same page do not prove multiple free slots."""
    data = _generate_db()
    clean = analyze_reachability(SQLite3(BytesIO(data)))
    leaf = _freelist_leaf(data)

    db = SQLite3(BytesIO(_claim_page_as_free(data, leaf, times=2)))
    report = analyze_reachability(db)

    assert leaf in report.freelist_pages
    assert len(report.freelist_pages) == len(clean.freelist_pages)
    assert report.duplicate_freelist_references == 2
    assert report.freelist_claimed_count == clean.freelist_claimed_count + 2
    assert not report.conflicts


def test_reachability_unverifiable_pages() -> None:
    """Pages neither reachable nor claimed free end up in the unverifiable range."""
    data = _generate_db()
    clean = analyze_reachability(SQLite3(BytesIO(data)))

    report = analyze_reachability(SQLite3(BytesIO(_drop_freelist_claim(data))))

    assert not report.freelist_pages
    assert report.unverifiable_pages == clean.freelist_pages
    assert not report.conflicts


def test_analyze_snapshots() -> None:
    """Every confirmed snapshot gets its own reachability report."""
    data = _generate_db()
    db = SQLite3(BytesIO(data), wal=BytesIO(_generate_wal(data)))
    assert len(db.wal.checkpoints) == 1

    reports = analyze_snapshots(db)

    assert [report.label for report in reports] == ["checkpoint-1", "current"]
    for report in reports:
        assert report.active_pages
        assert 1 in report.active_pages
        assert not report.conflicts


def test_analyze_snapshots_without_wal() -> None:
    """An image without a WAL only has the current snapshot."""
    reports = analyze_snapshots(SQLite3(BytesIO(_generate_db())))

    assert len(reports) == 1
    assert reports[0].label == "current"
