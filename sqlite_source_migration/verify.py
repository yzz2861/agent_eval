"""End-to-end, reproducible verification for the WAL source migration.

Run from the repository root:

    python -m sqlite_source_migration.verify

The script creates disposable databases under TMPDIR, exercises hard process
loss and concurrent publication, collects lock hold times, and writes
verification-report.json under the generated work directory.
"""

from __future__ import annotations

import argparse
import json
import os
import sqlite3
import subprocess
import sys
import threading
import time
import traceback
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .migration import (
    DEFAULT_WRITE_LOCK_LIMIT_MS,
    connect_sqlite,
    seed_checksum,
    seed_database,
)
from .writer import writer_payload

ROOT = Path(__file__).resolve().parents[1]


def repository_environment() -> dict[str, str]:
    environment = os.environ.copy()
    python_path = str(ROOT)
    if environment.get("PYTHONPATH"):
        python_path += os.pathsep + environment["PYTHONPATH"]
    environment["PYTHONPATH"] = python_path
    return environment


def module_command(*arguments: Any) -> list[str]:
    return [sys.executable, "-m", "sqlite_source_migration", *map(str, arguments)]


def wait_for_path(path: Path, timeout_seconds: float = 30.0) -> None:
    deadline = time.monotonic() + timeout_seconds
    while not path.exists():
        if time.monotonic() >= deadline:
            raise TimeoutError(f"timed out waiting for file: {path}")
        time.sleep(0.01)


def read_json(path: Path) -> dict[str, Any]:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def read_jsonl(path: Path | str) -> list[dict[str, Any]]:
    path = Path(path)
    if not path.exists():
        return []
    events: list[dict[str, Any]] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(event, dict):
            events.append(event)
    return events


def log_tail(path: Path | str, limit: int = 40) -> str:
    try:
        lines = Path(path).read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return "<log unavailable>"
    return "\n".join(lines[-limit:])


def query_state(db_path: Path) -> dict[str, Any]:
    connection = connect_sqlite(db_path)
    try:
        row = connection.execute(
            "SELECT * FROM migration_state WHERE id = 1"
        ).fetchone()
        if row is None:
            raise RuntimeError("migration state row is missing")
        return dict(row)
    finally:
        connection.close()


def maximum_lock(events: list[dict[str, Any]], event_names: set[str]) -> float:
    values = [
        float(event["lock_hold_ms"])
        for event in events
        if event.get("event") in event_names and "lock_hold_ms" in event
    ]
    return max(values, default=0.0)


class SchemaWatcher(threading.Thread):
    """Poll the canonical table schema and migration state during cutover."""

    def __init__(self, db_path: Path) -> None:
        super().__init__(name="schema-watcher", daemon=True)
        self.db_path = db_path
        self.stop_event = threading.Event()
        self.observations: list[dict[str, Any]] = []
        self.errors = 0

    def run(self) -> None:
        connection = connect_sqlite(self.db_path)
        try:
            while not self.stop_event.is_set():
                try:
                    columns = [
                        column[1]
                        for column in connection.execute(
                            f"PRAGMA table_info(records)"
                        ).fetchall()
                    ]
                    try:
                        state_row = connection.execute(
                            "SELECT state, release_generation "
                            "FROM migration_state WHERE id = 1"
                        ).fetchone()
                    except sqlite3.OperationalError as state_error:
                        if "no such table: migration_state" not in str(state_error):
                            raise
                        state_row = None
                    self.observations.append(
                        {
                            "time": time.time(),
                            "has_source": "source" in columns,
                            "columns": columns,
                            "state": state_row["state"] if state_row else None,
                            "generation": (
                                state_row["release_generation"] if state_row else None
                            ),
                        }
                    )
                except sqlite3.Error:
                    self.errors += 1
                    try:
                        connection.close()
                    except sqlite3.Error:
                        pass
                    connection = connect_sqlite(self.db_path)
                self.stop_event.wait(0.001)
        finally:
            connection.close()


def run_kill_recovery(work_dir: Path, lock_limit_ms: float) -> dict[str, Any]:
    scenario_dir = work_dir / "kill-recovery"
    scenario_dir.mkdir(parents=True, exist_ok=True)
    db_path = scenario_dir / "app.db"
    seed_database(db_path, reset=True)

    first_metrics = scenario_dir / "migration-killed.jsonl"
    first_log = scenario_dir / "migration-killed.log"
    first_handle = first_log.open("wb")
    process = subprocess.Popen(
            module_command(
                "migrate",
                "--db",
                db_path,
                "--batch-rows",
                "1",
                "--batch-delay-ms",
                "20",
                "--metrics-path",
                first_metrics,
            ),
        cwd=ROOT,
        env=repository_environment(),
        stdout=first_handle,
        stderr=subprocess.STDOUT,
    )

    try:
        deadline = time.monotonic() + 20.0
        while True:
            batch_events = [
                event
                for event in read_jsonl(first_metrics)
                if event.get("event") == "batch"
            ]
            if len(batch_events) >= 10 or process.poll() is not None:
                break
            if time.monotonic() >= deadline:
                raise TimeoutError("migration did not produce ten batches")
            time.sleep(0.01)

        if process.poll() is not None:
            raise RuntimeError(
                f"migration exited before SIGKILL: {log_tail(first_log)}"
            )
        process.kill()
        return_code = process.wait(timeout=10)
    finally:
        first_handle.close()

    if return_code != -9:
        raise AssertionError(f"expected SIGKILL exit -9, got {return_code}")

    interrupted_state = query_state(db_path)
    if interrupted_state["state"] != "copying":
        raise AssertionError(
            f"interrupted state should remain copying, got {interrupted_state['state']}"
        )
    if int(interrupted_state["cursor_id"]) < 10:
        raise AssertionError(
            f"durable cursor should be at least 10, got {interrupted_state['cursor_id']}"
        )

    resume_metrics = scenario_dir / "migration-resumed.jsonl"
    result_path = scenario_dir / "migration-result.json"
    resume_log = scenario_dir / "migration-resumed.log"
    with resume_log.open("wb") as log_handle:
        resumed = subprocess.run(
            module_command(
                "migrate",
                "--db",
                db_path,
                "--batch-rows",
                "4",
                "--metrics-path",
                resume_metrics,
                "--result-path",
                result_path,
            ),
            cwd=ROOT,
            env=repository_environment(),
            stdout=log_handle,
            stderr=subprocess.STDOUT,
            timeout=40,
            check=False,
        )
    if resumed.returncode != 0:
        raise RuntimeError(f"resume failed: {log_tail(resume_log)}")

    report = read_json(result_path)
    if report["state"] != "published" or report["recovered"] is not True:
        raise AssertionError(f"unexpected resumed report: {report}")

    events = read_jsonl(first_metrics) + read_jsonl(resume_metrics)
    max_lock_ms = maximum_lock(events, {"batch", "published"})
    if max_lock_ms > lock_limit_ms:
        raise AssertionError(
            f"kill-recovery lock {max_lock_ms:.3f} ms > {lock_limit_ms} ms"
        )

    connection = connect_sqlite(db_path)
    try:
        source_counts = dict(
            connection.execute(
                "SELECT source, COUNT(*) FROM records GROUP BY source"
            ).fetchall()
        )
        bad_payloads = connection.execute(
            "SELECT COUNT(*) FROM records WHERE length(payload) != 2048"
        ).fetchone()[0]
        staging_exists = connection.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'records_v2'"
        ).fetchone()
    finally:
        connection.close()

    if source_counts != {"backfill": 180}:
        raise AssertionError(f"unexpected kill-recovery sources: {source_counts}")
    if bad_payloads != 0 or staging_exists is not None:
        raise AssertionError(
            f"bad_payloads={bad_payloads}, staging_exists={staging_exists is not None}"
        )

    return {
        "sigkill_return_code": return_code,
        "interrupted_cursor_id": interrupted_state["cursor_id"],
        "interrupted_batch_count": interrupted_state["batch_count"],
        "resumed_report": {
            "state": report["state"],
            "recovered": report["recovered"],
            "total_batch_count": report["batch_count"],
            "cutover_lock_ms": report["cutover_lock_ms"],
        },
        "max_write_lock_ms": round(max_lock_ms, 3),
        "source_counts": source_counts,
    }


def run_concurrent_publication(
    work_dir: Path, lock_limit_ms: float, writer_operations: int = 300
) -> dict[str, Any]:
    scenario_dir = work_dir / "concurrent-publication"
    scenario_dir.mkdir(parents=True, exist_ok=True)
    db_path = scenario_dir / "app.db"
    seed_database(db_path, reset=True)

    started_file = scenario_dir / "old-reader.started.json"
    release_file = scenario_dir / "release.signal"
    reader_result_file = scenario_dir / "old-reader.result.json"
    reader_log = scenario_dir / "old-reader.log"

    reader_handle = reader_log.open("wb")
    reader_process = subprocess.Popen(
        module_command(
            "hold-reader",
            "--db",
            db_path,
            "--started-file",
            started_file,
            "--release-file",
            release_file,
            "--result-file",
            reader_result_file,
            "--timeout",
            "45",
        ),
        cwd=ROOT,
        env=repository_environment(),
        stdout=reader_handle,
        stderr=subprocess.STDOUT,
    )

    writer_process: subprocess.Popen[bytes] | None = None
    writer_handle = None
    migration_process: subprocess.Popen[bytes] | None = None
    migration_handle = None
    watcher = SchemaWatcher(db_path)

    try:
        wait_for_path(started_file)
        reader_started = read_json(started_file)
        if reader_started["count"] != 180:
            raise AssertionError(reader_started)
        if reader_started["sha256"] != seed_checksum():
            raise AssertionError("old reader did not observe the exact seed checksum")

        watcher.start()

        writer_metrics = scenario_dir / "writer.jsonl"
        writer_log = scenario_dir / "writer.log"
        writer_handle = writer_log.open("wb")
        writer_process = subprocess.Popen(
            module_command(
                "writer",
                "--db",
                db_path,
                "--operations",
                writer_operations,
                "--interval-ms",
                "10",
                "--metrics-path",
                writer_metrics,
            ),
            cwd=ROOT,
            env=repository_environment(),
            stdout=writer_handle,
            stderr=subprocess.STDOUT,
        )

        writer_deadline = time.monotonic() + 20.0
        while not any(
            event.get("event") == "operation"
            for event in read_jsonl(writer_metrics)
        ):
            if writer_process.poll() is not None:
                raise RuntimeError(f"writer failed early: {log_tail(writer_log)}")
            if time.monotonic() >= writer_deadline:
                raise TimeoutError("writer did not record an operation")
            time.sleep(0.01)

        migration_metrics = scenario_dir / "migration.jsonl"
        migration_result = scenario_dir / "migration-result.json"
        migration_log = scenario_dir / "migration.log"
        migration_handle = migration_log.open("wb")
        migration_process = subprocess.Popen(
            module_command(
                "migrate",
                "--db",
                db_path,
                "--batch-rows",
                "2",
                "--batch-delay-ms",
                "2",
                "--metrics-path",
                migration_metrics,
                "--result-path",
                migration_result,
            ),
            cwd=ROOT,
            env=repository_environment(),
            stdout=migration_handle,
            stderr=subprocess.STDOUT,
        )
        migration_return = migration_process.wait(timeout=45)
        if migration_return != 0:
            raise RuntimeError(f"migration failed: {log_tail(migration_log)}")
        migration_report = read_json(migration_result)
        if migration_report["state"] != "published":
            raise AssertionError(migration_report)

        writer_return = writer_process.wait(timeout=45)
        if writer_return != 0:
            raise RuntimeError(f"writer failed: {log_tail(writer_log)}")

        release_file.write_text("publication and writer workload completed\n", encoding="utf-8")
        wait_for_path(reader_result_file, timeout_seconds=15)
        reader_return = reader_process.wait(timeout=15)
        if reader_return != 0:
            raise RuntimeError(f"old reader failed: {log_tail(reader_log)}")
        reader_result = read_json(reader_result_file)
    finally:
        watcher.stop_event.set()
        watcher.join(timeout=2.0)
        for handle in (reader_handle, writer_handle, migration_handle):
            if handle is not None:
                handle.close()
        if reader_process.poll() is None:
            reader_process.kill()
        if writer_process is not None and writer_process.poll() is None:
            writer_process.kill()
        if migration_process is not None and migration_process.poll() is None:
            migration_process.kill()

    if not reader_result["same_snapshot"]:
        raise AssertionError(f"old read snapshot changed across publication: {reader_result}")
    if reader_result["sha256_after"] != seed_checksum():
        raise AssertionError("post-publication old-column read differs from seed")

    migration_events = read_jsonl(scenario_dir / "migration.jsonl")
    writer_events = read_jsonl(scenario_dir / "writer.jsonl")
    migration_lock_ms = maximum_lock(migration_events, {"batch", "published"})
    writer_lock_ms = maximum_lock(writer_events, {"operation"})
    if migration_lock_ms > lock_limit_ms:
        raise AssertionError(
            f"migration lock {migration_lock_ms:.3f} ms > {lock_limit_ms} ms"
        )
    if writer_lock_ms > lock_limit_ms:
        raise AssertionError(
            f"writer lock {writer_lock_ms:.3f} ms > {lock_limit_ms} ms"
        )

    bad_early_source = [
        observation
        for observation in watcher.observations
        if observation["has_source"] and observation["state"] != "published"
    ]
    copying_observations = [
        observation
        for observation in watcher.observations
        if observation["state"] == "copying"
    ]
    if bad_early_source:
        raise AssertionError(
            f"canonical records exposed source before published: {bad_early_source[:5]}"
        )
    if not copying_observations:
        raise AssertionError("schema watcher did not observe the copying phase")

    connection = connect_sqlite(db_path)
    try:
        columns = [row["name"] for row in connection.execute("PRAGMA table_info(records)")]
        archive_columns = [
            row["name"] for row in connection.execute("PRAGMA table_info(records_v1)")
        ]
        state = dict(
            connection.execute("SELECT * FROM migration_state WHERE id = 1").fetchone()
        )
        final_rows = {
            row["id"]: row
            for row in connection.execute(
                "SELECT id, payload, updated_at, source FROM records"
            ).fetchall()
        }
        blank_sources = connection.execute(
            "SELECT COUNT(*) FROM records WHERE source IS NULL OR length(source) = 0"
        ).fetchone()[0]
        source_counts = dict(
            connection.execute(
                "SELECT source, COUNT(*) FROM records GROUP BY source ORDER BY source"
            ).fetchall()
        )
    finally:
        connection.close()

    if columns != ["id", "payload", "updated_at", "source"]:
        raise AssertionError(f"unexpected published columns: {columns}")
    if archive_columns != ["id", "payload", "updated_at"]:
        raise AssertionError(f"unexpected archive columns: {archive_columns}")
    if state["state"] != "published" or state["release_generation"] != 2:
        raise AssertionError(f"unexpected release state: {state}")
    if blank_sources != 0:
        raise AssertionError(f"{blank_sources} blank source values after release")

    expected_latest: dict[int, tuple[bytes, int]] = {}
    insert_events = 0
    for event in writer_events:
        if event.get("event") != "operation":
            continue
        payload = writer_payload(int(event["seq"]), int(event.get("payload_size", 2048)))
        expected_latest[int(event["id"])] = (payload, int(event["updated_at"]))
        if event.get("operation") == "insert":
            insert_events += 1

    mismatches: list[dict[str, Any]] = []
    for row_id, (expected_payload, expected_updated_at) in expected_latest.items():
        row = final_rows.get(row_id)
        if (
            row is None
            or bytes(row["payload"]) != expected_payload
            or int(row["updated_at"]) != expected_updated_at
        ):
            mismatches.append({"id": row_id})
    if mismatches:
        raise AssertionError(f"writer writes missing or stale after cutover: {mismatches[:10]}")
    if len(final_rows) != 180 + insert_events:
        raise AssertionError(
            f"final count {len(final_rows)} != 180 + {insert_events} inserts"
        )

    migration_batches = [
        event for event in migration_events if event.get("event") == "batch"
    ]
    published_event = next(
        event for event in migration_events if event.get("event") == "published"
    )
    writer_overlap = any(
        migration_batches[0]["time"] <= event["time"] <= migration_batches[-1]["time"]
        for event in writer_events
        if event.get("event") == "operation" and "time" in event
    )
    if not writer_overlap:
        raise AssertionError("writer operations did not overlap migration batches")

    return {
        "writer_operations": len(writer_events),
        "writer_insert_events": insert_events,
        "writer_overlaps_batch_window": writer_overlap,
        "migration_batches": len(migration_batches),
        "migration_report": {
            "state": migration_report["state"],
            "batch_count": migration_report["batch_count"],
            "max_batch_lock_ms": migration_report["max_batch_lock_ms"],
            "cutover_lock_ms": migration_report["cutover_lock_ms"],
        },
        "max_migration_write_lock_ms": round(migration_lock_ms, 3),
        "max_writer_write_lock_ms": round(writer_lock_ms, 3),
        "published_lock_hold_ms": published_event["lock_hold_ms"],
        "old_reader": reader_result,
        "schema_watcher_observations": len(watcher.observations),
        "schema_watcher_errors": watcher.errors,
        "source_counts": source_counts,
        "final_row_count": len(final_rows),
        "reconciled_writer_ids": len(expected_latest),
    }


def build_argument_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m sqlite_source_migration.verify",
        description="Verify crash recovery, atomic publication, and lock SLO.",
    )
    default_work = (
        Path(os.environ.get("TMPDIR", "/tmp"))
        / f"sqlite-wal-source-verify-{os.getpid()}"
    )
    parser.add_argument("--work-dir", type=Path, default=default_work)
    parser.add_argument(
        "--limit-ms",
        type=float,
        default=DEFAULT_WRITE_LOCK_LIMIT_MS,
        help="Maximum measured write-lock hold in milliseconds.",
    )
    parser.add_argument("--writer-operations", type=int, default=300)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_argument_parser().parse_args(argv)
    args.work_dir.mkdir(parents=True, exist_ok=True)
    report: dict[str, Any] = {
        "ok": False,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "python_version": sys.version.split()[0],
        "sqlite_version": sqlite3.sqlite_version,
        "lock_limit_ms": args.limit_ms,
        "work_dir": str(args.work_dir),
        "scenarios": {},
    }

    try:
        report["scenarios"]["kill_recovery"] = run_kill_recovery(
            args.work_dir, args.limit_ms
        )
        report["scenarios"]["concurrent_publication"] = run_concurrent_publication(
            args.work_dir,
            args.limit_ms,
            writer_operations=args.writer_operations,
        )
        report["ok"] = True
        print("VERIFICATION PASSED")
        print(f"work_dir={args.work_dir}")
        for name, scenario in report["scenarios"].items():
            print(f"[{name}]")
            for key, value in scenario.items():
                if key in {"old_reader", "resumed_report", "migration_report"}:
                    continue
                print(f"  {key}: {value}")
        concurrent = report["scenarios"]["concurrent_publication"]
        print(
            "old_reader_same_snapshot="
            f"{concurrent['old_reader']['same_snapshot']}"
        )
        print(
            f"max locks migration={concurrent['max_migration_write_lock_ms']} ms, "
            f"writer={concurrent['max_writer_write_lock_ms']} ms"
        )
    except Exception as exc:  # noqa: BLE001 - report and exit non-zero
        report["error"] = f"{type(exc).__name__}: {exc}"
        report["traceback"] = traceback.format_exc()
        print("VERIFICATION FAILED", file=sys.stderr)
        print(report["error"], file=sys.stderr)
        print(f"work_dir={args.work_dir}", file=sys.stderr)
    finally:
        report_path = args.work_dir / "verification-report.json"
        report_path.write_text(
            json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True),
            encoding="utf-8",
        )
        print(f"report={report_path}")

    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
