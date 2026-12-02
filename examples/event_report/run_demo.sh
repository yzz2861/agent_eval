#!/usr/bin/env bash
# Regenerate the bundled fixture and print the assembled report.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
cd "$REPO_ROOT"

PYTHON_BIN=".venv/bin/python"
if [ ! -x "$PYTHON_BIN" ]; then
    PYTHON_BIN="python3"
fi

"$PYTHON_BIN" examples/event_report/build_fixtures.py
"$PYTHON_BIN" -m huey.event_report examples/event_report/events "$@"
