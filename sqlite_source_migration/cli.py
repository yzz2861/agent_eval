"""Command-line interface for the reproducible WAL migration lab."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from .migration import (
    DEFAULT_BATCH_ROWS,
    DEFAULT_PAYLOAD_SIZE,
    DEFAULT_ROW_COUNT,
    SEED_SOURCE,
    SourceMigration,
    database_status,
    seed_database,
)
from .reader import hold_old_snapshot
from .writer import WriterConfig, run_writer


def _jsonl_sink(path: str | Path | None):
    if path is None:
        return None, None
    handle = Path(path).open("w", encoding="utf-8", buffering=1)

    def sink(event: dict[str, Any]) -> None:
        handle.write(json.dumps(event, ensure_ascii=False, sort_keys=True) + "\n")
        handle.flush()

    return sink, handle


def _print_json(value: Any) -> None:
    print(json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True))


def command_seed(args: argparse.Namespace) -> int:
    path = seed_database(
        args.db,
        row_count=args.rows,
        payload_size=args.payload_size,
        reset=args.reset,
    )
    _print_json({"ok": True, "db_path": str(path), "rows": args.rows,
                 "payload_size": args.payload_size})
    return 0


def command_migrate(args: argparse.Namespace) -> int:
    sink, handle = _jsonl_sink(args.metrics_path)
    migration = SourceMigration(
        args.db,
        batch_rows=args.batch_rows,
        source_label=args.source_label,
        event_sink=sink,
        batch_delay_ms=args.batch_delay_ms,
    )
    try:
        report = migration.run(crash_after_batches=args.crash_after_batches)
    finally:
        if handle is not None:
            handle.close()
        migration.close()

    payload = report.to_dict()
    if args.result_path:
        Path(args.result_path).write_text(
            json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True),
            encoding="utf-8",
        )
    _print_json(payload)
    return 0


def command_writer(args: argparse.Namespace) -> int:
    sink, handle = _jsonl_sink(args.metrics_path)
    config = WriterConfig(
        db_path=args.db,
        operations=args.operations,
        interval_ms=args.interval_ms,
        payload_size=args.payload_size,
        insert_every=args.insert_every,
    )
    try:
        summary = run_writer(config, event_sink=sink)
    finally:
        if handle is not None:
            handle.close()
    _print_json(summary)
    return 0


def command_reader(args: argparse.Namespace) -> int:
    result = hold_old_snapshot(
        args.db,
        started_file=args.started_file,
        release_file=args.release_file,
        result_file=args.result_file,
        timeout_seconds=args.timeout,
    )
    _print_json(result)
    return 0 if result["same_snapshot"] else 3


def command_status(args: argparse.Namespace) -> int:
    _print_json(database_status(args.db))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m sqlite_source_migration",
        description="Reproducible SQLite WAL source-column migration.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    seed_parser = subparsers.add_parser("seed", help="Create the baseline database.")
    seed_parser.add_argument("--db", required=True)
    seed_parser.add_argument("--rows", type=int, default=DEFAULT_ROW_COUNT)
    seed_parser.add_argument("--payload-size", type=int, default=DEFAULT_PAYLOAD_SIZE)
    seed_parser.add_argument("--reset", action="store_true")
    seed_parser.set_defaults(func=command_seed)

    migrate_parser = subparsers.add_parser("migrate", help="Run or resume migration.")
    migrate_parser.add_argument("--db", required=True)
    migrate_parser.add_argument("--batch-rows", type=int, default=DEFAULT_BATCH_ROWS)
    migrate_parser.add_argument(
        "--batch-delay-ms",
        type=float,
        default=0.0,
        help="Verification pacing only; sleeps after commit and outside the lock.",
    )
    migrate_parser.add_argument("--source-label", default=SEED_SOURCE)
    migrate_parser.add_argument("--metrics-path")
    migrate_parser.add_argument("--result-path")
    migrate_parser.add_argument("--crash-after-batches", type=int)
    migrate_parser.set_defaults(func=command_migrate)

    writer_parser = subparsers.add_parser("writer", help="Run an old-schema writer.")
    writer_parser.add_argument("--db", required=True)
    writer_parser.add_argument("--operations", type=int, default=300)
    writer_parser.add_argument("--interval-ms", type=float, default=10.0)
    writer_parser.add_argument("--payload-size", type=int, default=DEFAULT_PAYLOAD_SIZE)
    writer_parser.add_argument("--insert-every", type=int, default=5)
    writer_parser.add_argument("--metrics-path")
    writer_parser.set_defaults(func=command_writer)

    reader_parser = subparsers.add_parser(
        "hold-reader", help="Hold an old read transaction across publication."
    )
    reader_parser.add_argument("--db", required=True)
    reader_parser.add_argument("--started-file", required=True)
    reader_parser.add_argument("--release-file", required=True)
    reader_parser.add_argument("--result-file", required=True)
    reader_parser.add_argument("--timeout", type=float, default=30.0)
    reader_parser.set_defaults(func=command_reader)

    status_parser = subparsers.add_parser("status", help="Show persistent state.")
    status_parser.add_argument("--db", required=True)
    status_parser.set_defaults(func=command_status)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except Exception as exc:  # noqa: BLE001 - CLI boundary reports all failures
        print(f"error: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
