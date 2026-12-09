"""Long-lived old-version read transaction for publication verification."""

from __future__ import annotations

import json
import os
import time
from pathlib import Path
from typing import Any

from .migration import checksum_legacy_rows, connect_sqlite


def hold_old_snapshot(
    db_path: str | Path,
    started_file: str | Path,
    release_file: str | Path,
    result_file: str | Path,
    *,
    timeout_seconds: float = 30.0,
    poll_interval_seconds: float = 0.01,
) -> dict[str, Any]:
    """Open an old-column snapshot, span cutover, and compare the snapshot.

    The explicit read transaction establishes its WAL snapshot before the
    release signal. Re-reading the original columns after publication must still
    return the same pre-publication data version.
    """
    started_path = Path(started_file)
    release_path = Path(release_file)
    result_path = Path(result_file)
    connection = connect_sqlite(db_path)

    try:
        connection.execute("BEGIN")
        before_rows = connection.execute(
            "SELECT id, payload, updated_at FROM records ORDER BY id"
        ).fetchall()
        before_checksum = checksum_legacy_rows(before_rows)

        started = {
            "pid": os.getpid(),
            "count": len(before_rows),
            "sha256": before_checksum,
            "columns": ["id", "payload", "updated_at"],
        }
        started_path.write_text(json.dumps(started, indent=2), encoding="utf-8")

        deadline = time.monotonic() + float(timeout_seconds)
        while not release_path.exists():
            if time.monotonic() >= deadline:
                raise TimeoutError(f"timed out waiting for {release_path}")
            time.sleep(float(poll_interval_seconds))

        after_rows = connection.execute(
            "SELECT id, payload, updated_at FROM records ORDER BY id"
        ).fetchall()
        after_checksum = checksum_legacy_rows(after_rows)
        result = {
            "pid": os.getpid(),
            "count_before": len(before_rows),
            "count_after": len(after_rows),
            "sha256_before": before_checksum,
            "sha256_after": after_checksum,
            "same_snapshot": (
                before_checksum == after_checksum
                and len(before_rows) == len(after_rows)
            ),
            "columns_after_publication": ["id", "payload", "updated_at"],
        }
        result_path.write_text(json.dumps(result, indent=2), encoding="utf-8")
        connection.execute("COMMIT")
        return result
    finally:
        connection.close()
