"""Compatibility import for :mod:`playhouse.backfill`.

The implementation lives in :mod:`playhouse.backfill`; this module exists so
callers can use the more explicit SQLite-oriented name as well.
"""
from playhouse.backfill import *  # noqa: F401,F403
from playhouse.backfill import __all__  # noqa: F401
