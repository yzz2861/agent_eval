#!/usr/bin/env python3
"""Explicitly roll back to the compatibility checkpoint."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

PACKAGE_ROOT = Path(__file__).resolve().parents[1]
REPOSITORY_ROOT = PACKAGE_ROOT.parents[0]
for path in (str(PACKAGE_ROOT), str(REPOSITORY_ROOT)):
    if path not in sys.path:
        sys.path.insert(0, path)

from alembic import command
from alembic.config import Config
from ledger_demo.entries import connect_database, schema_snapshot


COMPAT_REVISION = "0002_compatible_surrogate"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", required=True)
    parser.add_argument("--revision", default=COMPAT_REVISION)
    parser.add_argument("--confirm", action="store_true")
    args = parser.parse_args(argv)

    if not args.confirm:
        print(json.dumps({
            "ok": False,
            "error": {
                "code": "confirmation_required",
                "message": "Refusing to roll back without --confirm.",
            },
        }, ensure_ascii=False, indent=2))
        return 2

    db_path = Path(args.db).expanduser().resolve()
    config = Config(str(PACKAGE_ROOT / "alembic.ini"))
    config.set_main_option("script_location", str(PACKAGE_ROOT / "alembic"))
    config.set_main_option("sqlalchemy.url", f"sqlite:///{db_path}")
    command.downgrade(config, args.revision)

    with connect_database(db_path) as connection:
        snapshot = schema_snapshot(connection)
    print(json.dumps({"ok": True, "action": "downgrade", "schema": snapshot},
                     ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
