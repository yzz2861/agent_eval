"""Recompute-oriented alias API for jinja2.fragments.

Provides the same implementation under names centered on recomputation
(RecomputeTracker, RecomputeExtension, ...).
"""

from __future__ import annotations

from .fragments import capture_fragments as capture_fragments
from .fragments import Dependency as Dependency
from .fragments import FragmentExtension as FragmentExtension
from .fragments import FragmentExtension as RecomputeExtension
from .fragments import FragmentId as FragmentId
from .fragments import FragmentRecord as FragmentRecord
from .fragments import FragmentRecord as RecomputeRecord
from .fragments import FragmentSession as RecomputeSession
from .fragments import FragmentSnapshot as FragmentSnapshot
from .fragments import FragmentTracker as FragmentTracker
from .fragments import FragmentTracker as RecomputeTracker
from .fragments import FragmentUpdate as FragmentUpdate
from .fragments import FragmentUpdate as RecomputeUpdate
from .fragments import FragmentUpdateList as FragmentUpdateList
from .fragments import refresh_fragments as refresh_fragments

__all__ = [
    "Dependency",
    "FragmentExtension",
    "RecomputeExtension",
    "FragmentId",
    "FragmentRecord",
    "RecomputeRecord",
    "RecomputeSession",
    "FragmentSnapshot",
    "FragmentTracker",
    "RecomputeTracker",
    "FragmentUpdate",
    "RecomputeUpdate",
    "FragmentUpdateList",
    "capture_fragments",
    "refresh_fragments",
]
