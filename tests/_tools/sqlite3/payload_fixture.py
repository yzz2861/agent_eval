from __future__ import annotations

import sqlite3
import struct
from typing import TYPE_CHECKING

from dissect.database.sqlite3 import SQLite3

if TYPE_CHECKING:
    from pathlib import Path

    from dissect.database.sqlite3.sqlite3 import Cell


def _create_rows(path: Path) -> None:
    connection = sqlite3.connect(path)
    connection.execute("PRAGMA page_size=512")
    connection.execute("PRAGMA journal_mode=DELETE")
    connection.execute("VACUUM")
    connection.execute("CREATE TABLE payload (id INTEGER PRIMARY KEY, value TEXT NOT NULL)")
    connection.executemany(
        "INSERT INTO payload (id, value) VALUES (?, ?)",
        [
            (1, "A" * 900),
            (2, "B" * 900),
            (3, "C" * 1200),
            (4, "D" * 1500),
        ],
    )
    connection.commit()
    connection.close()


def _pointer_location(cell: Cell) -> tuple[tuple[int, int], int]:
    local = cell.payload_proof.local
    if local is None or local.next_page is None:
        raise ValueError("cell has no overflow pointer")
    return (cell.page.num, local.offset + local.length), local.next_page


def _write_pointer(path: Path, page_size: int, location: tuple[int, int], target: int) -> None:
    page, offset = location
    with path.open("r+b") as fh:
        fh.seek((page - 1) * page_size + offset)
        fh.write(struct.pack(">I", target))


def create_payload_fixture(path: Path) -> Path:
    """Create a small DB with a valid long value, shared overflow and a broken chain."""
    _create_rows(path)

    db = SQLite3(path)
    table = db.table("payload")
    if table is None:
        raise ValueError("payload table was not created")

    rows = {row.id: row for row in table.rows()}
    _first_pointer, first_overflow = _pointer_location(rows[1]._cell)
    second_pointer, _ = _pointer_location(rows[2]._cell)
    fourth_pointer, fourth_overflow = _pointer_location(rows[4]._cell)
    page_size = db.page_size
    page_count = db.page_count
    db.close()

    _write_pointer(path, page_size, second_pointer, first_overflow)
    _write_pointer(path, page_size, (fourth_overflow, 0), page_count + 100)

    with path.open("r+b") as fh:
        fh.seek((fourth_pointer[0] - 1) * page_size + fourth_pointer[1])
        assert struct.unpack(">I", fh.read(4))[0] == fourth_overflow

    return path


def patch_loop(path: Path) -> tuple[int, int]:
    """Patch the last overflow page of id 3 to point back to its first overflow page."""
    db = SQLite3(path)
    table = db.table("payload")
    rows = {row.id: row for row in table.rows()}
    proof = rows[3].payload_proof
    first = proof.overflow[0].source_page
    last = proof.overflow[-1].source_page
    page_size = db.page_size
    db.close()

    _write_pointer(path, page_size, (last, 0), first)
    return first, last


def append_tail_page(path: Path) -> tuple[int, int, int]:
    """Append a terminator page and point the id 3 chain at it as an overlong tail."""
    db = SQLite3(path)
    table = db.table("payload")
    rows = {row.id: row for row in table.rows()}
    proof = rows[3].payload_proof
    last = proof.overflow[-1].source_page
    page_size = db.page_size
    page_count = db.page_count
    db.close()

    tail_page = page_count + 1
    with path.open("ab") as fh:
        fh.write(b"\x00" * page_size)
    with path.open("r+b") as fh:
        fh.seek(28)
        fh.write(struct.pack(">I", tail_page))
    _write_pointer(path, page_size, (last, 0), tail_page)
    return last, tail_page, page_size
