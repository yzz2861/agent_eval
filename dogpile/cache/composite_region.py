"""Compatibility alias module for :mod:`dogpile.cache.composite`.

The canonical implementation lives in :mod:`dogpile.cache.composite`;
this module re-exports its public API so that
``from dogpile.cache.composite_region import CompositeRegion``
keeps working.
"""

from __future__ import annotations

from .composite import CompositeCacheRegion
from .composite import CompositeRegion
from .composite import TwoLevelCacheRegion
from .composite import VERSION_METADATA_KEY
from .composite import composite_region
from .composite import make_composite_region

__all__ = [
    "CompositeRegion",
    "CompositeCacheRegion",
    "TwoLevelCacheRegion",
    "make_composite_region",
    "composite_region",
    "VERSION_METADATA_KEY",
]
