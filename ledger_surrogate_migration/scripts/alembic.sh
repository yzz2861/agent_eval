#!/usr/bin/env bash
set -euo pipefail

PACKAGE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
REPOSITORY_ROOT="$(cd "$PACKAGE_DIR/.." && pwd)"
PYTHON_BIN="${PYTHON:-$REPOSITORY_ROOT/.venv/bin/python}"

cd "$PACKAGE_DIR"

if [ -n "${LEDGER_DEMO_DB:-}" ]; then
  DATABASE_PATH="$LEDGER_DEMO_DB"
  mkdir -p "$(dirname "$DATABASE_PATH")"
else
  DATABASE_PATH="${TMPDIR:-/tmp}/ledger_surrogate_migration.sqlite"
  mkdir -p "$(dirname "$DATABASE_PATH")"
fi

export PYTHONPATH="$REPOSITORY_ROOT${PYTHONPATH:+:$PYTHONPATH}"

exec "$PYTHON_BIN" -m alembic -c alembic.ini -x "db_path=$DATABASE_PATH" "$@"
