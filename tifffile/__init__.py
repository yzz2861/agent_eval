# tifffile/__init__.py

from .tifffile import *
from .tifffile import __all__, __doc__, __version__, main

from .ome_partial import (
    OMEArchiveReport as OMEArchiveReport,
    OMEPlaneReport as OMEPlaneReport,
    OMEPartialArchive as OMEPartialArchive,
    export_ome_plane as export_ome_plane,
    inspect_ome_archive as inspect_ome_archive,
    locate_ome_plane as locate_ome_plane,
)

# constants are repeated for documentation

__version__ = __version__
"""Tifffile version string."""
