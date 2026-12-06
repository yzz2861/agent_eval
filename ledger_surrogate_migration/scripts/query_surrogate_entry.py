#!/usr/bin/env python3
"""New surrogate-key query/write probe."""

from __future__ import annotations

import sys
from pathlib import Path

PACKAGE_ROOT = Path(__file__).resolve().parents[1]
if str(PACKAGE_ROOT) not in sys.path:
    sys.path.insert(0, str(PACKAGE_ROOT))

from ledger_demo.cli import surrogate_main


if __name__ == "__main__":
    raise SystemExit(surrogate_main())
