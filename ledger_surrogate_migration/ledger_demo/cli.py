"""Command-line JSON adapters for the two ledger entry probes."""

from __future__ import annotations

import argparse
import json
import sqlite3
from typing import Any, Sequence

from .entries import (
    LedgerEntryError,
    NaturalEntry,
    SurrogateEntry,
    connect_database,
    schema_snapshot,
)


def emit_json(payload: dict[str, Any], exit_code: int = 0) -> int:
    print(json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True))
    return exit_code


def _add_write_fields(parser: argparse.ArgumentParser, *, include_key: bool) -> None:
    if include_key:
        parser.add_argument("--key", required=True, help="Natural ledger_no")
    parser.add_argument("--title", help="Business title")
    parser.add_argument("--amount-cents", type=int, help="Amount in minor units")
    parser.add_argument(
        "--status", choices=("OPEN", "POSTED", "CLOSED"), help="Ledger status"
    )
    parser.add_argument("--updated-at", help="Explicit UTC timestamp")


def build_natural_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="query_natural_entry.py",
        description="Query or write the legacy natural-key ledger entry.",
    )
    parser.add_argument("--db", required=True, help="SQLite database path")
    subparsers = parser.add_subparsers(dest="command", required=True)

    read_parser = subparsers.add_parser("read", help="Read by ledger_no")
    read_parser.add_argument("--key", required=True)

    write_parser = subparsers.add_parser("write", help="Write through the old contract")
    _add_write_fields(write_parser, include_key=True)
    return parser


def build_surrogate_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="query_surrogate_entry.py",
        description="Query or write the new surrogate-key ledger entry.",
    )
    parser.add_argument("--db", required=True, help="SQLite database path")
    subparsers = parser.add_subparsers(dest="command", required=True)

    read_parser = subparsers.add_parser("read", help="Read by id or ledger_no")
    key_group = read_parser.add_mutually_exclusive_group(required=True)
    key_group.add_argument("--id", type=int, dest="surrogate_id")
    key_group.add_argument("--key", dest="ledger_no")

    create_parser = subparsers.add_parser("create", help="Create by surrogate entry")
    create_parser.add_argument("--key", required=True)
    create_parser.add_argument("--title", required=True)
    create_parser.add_argument("--amount-cents", required=True, type=int)
    create_parser.add_argument("--status", default="OPEN", choices=("OPEN", "POSTED", "CLOSED"))
    create_parser.add_argument("--updated-at")

    write_parser = subparsers.add_parser("write", help="Update by surrogate id")
    write_parser.add_argument("--id", required=True, type=int)
    _add_write_fields(write_parser, include_key=False)
    return parser


def build_records_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="migration_records.py",
        description="Show Alembic revision and compatibility/rollback records.",
    )
    parser.add_argument("--db", required=True)
    return parser


def natural_main(argv: Sequence[str] | None = None) -> int:
    args = build_natural_parser().parse_args(argv)
    try:
        with NaturalEntry(args.db) as entry:
            if args.command == "read":
                result = entry.read(args.key)
            else:
                result = entry.write(
                    args.key,
                    title=args.title,
                    amount_cents=args.amount_cents,
                    status=args.status,
                    updated_at=args.updated_at,
                )
        result["ok"] = True
        return emit_json(result)
    except LedgerEntryError as exc:
        return emit_json(
            {"ok": False, "error": {"code": exc.code, "message": str(exc)}},
            exc.exit_code,
        )


def surrogate_main(argv: Sequence[str] | None = None) -> int:
    args = build_surrogate_parser().parse_args(argv)
    try:
        with SurrogateEntry(args.db) as entry:
            if args.command == "read":
                result = entry.read(
                    surrogate_id=args.surrogate_id,
                    ledger_no=args.ledger_no,
                )
            elif args.command == "create":
                result = entry.create(
                    ledger_no=args.key,
                    title=args.title,
                    amount_cents=args.amount_cents,
                    status=args.status,
                    updated_at=args.updated_at,
                )
            else:
                result = entry.write(
                    args.id,
                    title=args.title,
                    amount_cents=args.amount_cents,
                    status=args.status,
                    updated_at=args.updated_at,
                )
        result["ok"] = True
        return emit_json(result)
    except LedgerEntryError as exc:
        return emit_json(
            {"ok": False, "error": {"code": exc.code, "message": str(exc)}},
            exc.exit_code,
        )


def records_main(argv: Sequence[str] | None = None) -> int:
    args = build_records_parser().parse_args(argv)
    try:
        connection = connect_database(args.db)
        try:
            snapshot = schema_snapshot(connection)
        finally:
            connection.close()
        return emit_json({"ok": True, "schema": snapshot})
    except sqlite3.Error as exc:  # pragma: no cover - defensive CLI boundary
        return emit_json(
            {"ok": False, "error": {"code": "database_error", "message": str(exc)}},
            1,
        )
