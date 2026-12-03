#!/usr/bin/env python3
"""Customs-reconciliation streaming projection entry point.

This is the domain-facing command line for the event-layer projector in
:mod:`ijson.event_projection`.  It bootstraps the ``src/`` layout so the
repository can be used directly from a checkout without installing ijson or
setting ``PYTHONPATH``::

    python customs_reconcile.py \
        --config examples/customs_reconcile/reconcile_config.json \
        --stats

The projection configuration lists the output fields first and the selection
conditions afterwards; the input is a JSON array of customs declarations
whose large detail arrays precede the trailing ``voided`` flag.
"""

from __future__ import annotations

import sys
from pathlib import Path

_SRC_DIR = Path(__file__).resolve().parent / "src"
if _SRC_DIR.is_dir() and str(_SRC_DIR) not in sys.path:
    sys.path.insert(0, str(_SRC_DIR))

from ijson.event_projection import (  # noqa: E402
    Condition,
    ProjectionConfig,
    ProjectionItem,
    ProjectionStats,
    StreamingProjector,
    collect_records,
    config_from_dict,
    condition_passes,
    compile_path,
    load_config,
    main,
    project_events,
    project_source,
    run_file,
)

__all__ = [
    "Condition",
    "ProjectionConfig",
    "ProjectionItem",
    "ProjectionStats",
    "StreamingProjector",
    "collect_records",
    "config_from_dict",
    "condition_passes",
    "compile_path",
    "load_config",
    "main",
    "project_events",
    "project_source",
    "run_file",
]

if __name__ == "__main__":
    raise SystemExit(main())
