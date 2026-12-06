"""Run the fake-only cache backup acceptance checks.

    uv run python scripts/cache_backup_acceptance.py
    uv run python scripts/cache_backup_acceptance.py --json

The exit status is zero only when every DUMP/RESTORE, TTL, error-protocol and read-back check passes.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence

from fakeredis._cache_backup_acceptance import run_acceptance


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true", help="print a machine-readable result")
    args = parser.parse_args(argv)

    try:
        results = run_acceptance(emit=None if args.json else print)
    except Exception as exc:
        if args.json:
            print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False))
        else:
            print(f"FAIL: {exc}", file=sys.stderr)
        return 1

    if args.json:
        payload = [{"name": result.name, "detail": result.detail} for result in results]
        print(json.dumps({"ok": True, "results": payload}, ensure_ascii=False))
    else:
        print(f"{len(results)} acceptance checks passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
