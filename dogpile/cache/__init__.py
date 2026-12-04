from .backends import register_backend
from .region import CacheRegion
from .region import make_region
from .composite import CompositeCacheRegion
from .composite import CompositeRegion
from .composite import TwoLevelCacheRegion
from .composite import composite_region
from .composite import make_composite_region
from .. import __version__

# backwards compat

__all__ = [
    "CompositeRegion",
    "CompositeCacheRegion",
    "TwoLevelCacheRegion",
    "make_composite_region",
    "composite_region",
    "CacheRegion",
    "make_region",
    "register_backend",
    "__version__",
]
