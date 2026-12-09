#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"
if [ -n "${PYTHONPATH:-}" ]; then
  export PYTHONPATH="$ROOT:$PYTHONPATH"
else
  export PYTHONPATH="$ROOT"
fi

PYTHON_BIN="${PYTHON:-python3}"
exec "$PYTHON_BIN" -m sqlite_source_migration.verify "$@"
