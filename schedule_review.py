#!/usr/bin/env python3
"""Repository-root convenience entry point for croniter.schedule_review.

Usage:
    python schedule_review.py path/to/config.json [--format json|text]
"""

import sys
from pathlib import Path

SRC = Path(__file__).resolve().parent / "src"
if SRC.is_dir() and str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from croniter.schedule_review import main  # noqa: E402


if __name__ == "__main__":
    raise SystemExit(main())
