"""Compatibility alias for the croniter.coverage module.

The primary implementation lives in croniter.coverage; this module
re-exports the same public API for callers that prefer the
coverage_check module name.
"""

from __future__ import annotations

from .coverage import __all__ as _coverage_all
from .coverage import *  # noqa: F401,F403

__all__ = list(_coverage_all)
