"""
DiskCache API Reference
=======================

The :doc:`tutorial` provides a helpful walkthrough of most methods.
"""

from .batch import (
    BATCH_CONFLICT,
    BATCH_DELIVERED,
    BATCH_FAILED,
    BATCH_INCOMPLETE,
    BATCH_TIMEOUT,
    STATUS_CONFLICT,
    STATUS_DECODE_ERROR,
    STATUS_ERROR,
    STATUS_EXPIRED,
    STATUS_LOCKED,
    STATUS_MISSING,
    STATUS_OK,
    BatchNotDelivered,
    BatchPiece,
    BatchReadError,
    BatchReadResult,
    ConsistentBatchReader,
    PointCheck,
    ReadPoint,
    ShardResult,
)
from .core import (
    DEFAULT_SETTINGS,
    ENOVAL,
    EVICTION_POLICY,
    UNKNOWN,
    Cache,
    Disk,
    EmptyDirWarning,
    JSONDisk,
    Timeout,
    UnknownFileWarning,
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
    'Averager',
    'BATCH_CONFLICT',
    'BATCH_DELIVERED',
    'BATCH_FAILED',
    'BATCH_INCOMPLETE',
    'BATCH_TIMEOUT',
    'BoundedSemaphore',
    'BatchNotDelivered',
    'BatchPiece',
    'BatchReadError',
    'BatchReadResult',
    'Cache',
    'DEFAULT_SETTINGS',
    'Deque',
    'Disk',
    'ENOVAL',
    'EVICTION_POLICY',
    'EmptyDirWarning',
    'ConsistentBatchReader',
    'FanoutCache',
    'Index',
    'JSONDisk',
    'Lock',
    'PointCheck',
    'RLock',
    'ReadPoint',
    'ShardResult',
    'STATUS_CONFLICT',
    'STATUS_DECODE_ERROR',
    'STATUS_ERROR',
    'STATUS_EXPIRED',
    'STATUS_LOCKED',
    'STATUS_MISSING',
    'STATUS_OK',
    'Timeout',
    'UNKNOWN',
    'UnknownFileWarning',
    'barrier',
    'memoize_stampede',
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
