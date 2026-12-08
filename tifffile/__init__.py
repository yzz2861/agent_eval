# tifffile/__init__.py

from .tifffile import *
from .tifffile import __all__, __doc__, __version__, main
from .tilebatch import (
    TileBatchReader,
    TileBatchResult,
    TileDefectReport,
    TileQuery,
    TileQueryGroup,
    TileReadResult,
    read_batch_tiles,
    read_rectangle_tiles,
    read_selective_compressed_tile,
    read_tile_batch,
    read_tile_rectangles,
    read_tiles,
    read_tiles_batch,
)

# constants are repeated for documentation

__version__ = __version__
"""Tifffile version string."""
