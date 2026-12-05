#!/usr/bin/env python3
"""Convenience entry point for the impact-scope acceptance scenario.

This thin wrapper runs acceptance/weather_impact_scope_acceptance.py so the
scenario can be started with 'python acceptance.py' from the repository
root.  The documented command is
.venv/bin/python acceptance/weather_impact_scope_acceptance.py.
"""

from __future__ import annotations

import runpy
from pathlib import Path

TARGET = (
    Path(__file__).resolve().parent
    / "acceptance"
    / "weather_impact_scope_acceptance.py"
)


if __name__ == "__main__":
    runpy.run_path(str(TARGET), run_name="__main__")
