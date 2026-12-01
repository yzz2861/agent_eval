#!/usr/bin/env python3
"""
Sample: version-guarded merge write for uploaded maintenance procedures.

Two upload calls carry the same expected version (3). PyPika builds an UPDATE
that matches the old version, increments the version column and returns the
changed columns. SQLite executes the statement: the database accepts only the
first call, and the RETURNING row (together with cursor.rowcount) distinguishes
which call succeeded.

Run from the repository root with the project virtualenv:

    .venv/bin/python examples/versioned_procedure_merge.py
"""

from __future__ import annotations

import os
import sqlite3
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from pypika import Table
from pypika.versioning import versioned_update


def main() -> None:
    database = sqlite3.connect(":memory:")
    database.execute(
        "CREATE TABLE maintenance_procedures ("
        "id INTEGER PRIMARY KEY, code TEXT, title TEXT, content TEXT, version INTEGER NOT NULL)"
    )
    database.execute(
        "INSERT INTO maintenance_procedures (id, code, title, content, version) "
        "VALUES (1, 'PROC-001', '检修规程（旧版）', '旧版正文', 3)"
    )
    database.commit()

    procedures = Table("maintenance_procedures")
    expected_version = 3

    for caller, title, content in (
        ("upload-A", "检修规程修订-A", "A 上传的修订正文"),
        ("upload-B", "检修规程修订-B", "B 上传的修订正文"),
    ):
        query = versioned_update(
            procedures,
            {"title": title, "content": content},
            expected_version=expected_version,
            where=procedures.id == 1,
        )
        print(f"[{caller}] SQL: {query}")

        cursor = database.execute(str(query))
        returned = cursor.fetchone()
        database.commit()

        if returned is not None:
            print(f"[{caller}] ACCEPTED  rowcount={cursor.rowcount} returning={returned}")
        else:
            print(f"[{caller}] REJECTED (stale version) rowcount={cursor.rowcount} returning=None")

    final_row = database.execute(
        "SELECT code, title, content, version FROM maintenance_procedures WHERE id = 1"
    ).fetchone()
    print("FINAL ROW:", final_row)
    database.close()


if __name__ == "__main__":
    main()
