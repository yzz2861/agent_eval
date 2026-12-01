"""Singular-module alias for jinja2.fragments.

The recomputable-fragment implementation lives in the jinja2.fragments
module; this module re-exports its public API for callers that prefer the
singular module name.
"""

from __future__ import annotations

from .fragments import capture_fragments as capture_fragments
from .fragments import Dependency as Dependency
from .fragments import FragmentExtension as FragmentExtension
from .fragments import FragmentId as FragmentId
from .fragments import FragmentRecord as FragmentRecord
from .fragments import FragmentSession as FragmentSession
from .fragments import FragmentSnapshot as FragmentSnapshot
from .fragments import FragmentTracker as FragmentTracker
from .fragments import FragmentUpdate as FragmentUpdate
from .fragments import FragmentUpdateList as FragmentUpdateList
from .fragments import refresh_fragments as refresh_fragments

__all__ = [
    "Dependency",
    "FragmentExtension",
    "FragmentId",
    "FragmentRecord",
    "FragmentSession",
    "FragmentSnapshot",
    "FragmentTracker",
    "FragmentUpdate",
    "FragmentUpdateList",
    "capture_fragments",
    "refresh_fragments",
]
