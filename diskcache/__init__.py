"""
DiskCache API Reference
=======================

The :doc:`tutorial` provides a helpful walkthrough of most methods.
"""

from .core import (
    Archive,
    ArchiveCache,
    ArchiveError,
    ArchiveFileWarning,
    DEFAULT_SETTINGS,
    ENOVAL,
    EVICTION_POLICY,
    UNKNOWN,
    Cache,
    CorruptFileError,
    CorruptFileWarning,
    DiskCache,
    Disk,
    EmptyDirWarning,
    JSONDisk,
    LocalArchive,
    MountedCache,
    Timeout,
    UnknownFileWarning,
    archive,
    mount,
)
from .fanout import FanoutCache
from .persistent import Deque, Index
from .recipes import (
    Averager,
    BoundedSemaphore,
    Lock,
    RLock,
    barrier,
    memoize_stampede,
    throttle,
)

__all__ = [
    'Archive',
    'ArchiveCache',
    'ArchiveError',
    'ArchiveFileWarning',
    'Averager',
    'BoundedSemaphore',
    'Cache',
    'CorruptFileError',
    'CorruptFileWarning',
    'DEFAULT_SETTINGS',
    'Deque',
    'DiskCache',
    'Disk',
    'ENOVAL',
    'EVICTION_POLICY',
    'EmptyDirWarning',
    'FanoutCache',
    'Index',
    'JSONDisk',
    'LocalArchive',
    'MountedCache',
    'Lock',
    'RLock',
    'Timeout',
    'UNKNOWN',
    'UnknownFileWarning',
    'archive',
    'barrier',
    'memoize_stampede',
    'mount',
    'throttle',
]

try:
    from .djangocache import DjangoCache  # noqa

    __all__.append('DjangoCache')
except Exception:  # pylint: disable=broad-except  # pragma: no cover
    # Django not installed or not setup so ignore.
    pass

__title__ = 'diskcache'
__version__ = '5.6.3'
__build__ = 0x050603
__author__ = 'Grant Jenks'
__license__ = 'Apache 2.0'
__copyright__ = 'Copyright 2016-2023 Grant Jenks'
