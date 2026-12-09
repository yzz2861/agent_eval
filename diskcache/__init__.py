"""
DiskCache API Reference
=======================

The :doc:`tutorial` provides a helpful walkthrough of most methods.
"""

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
from .snapshot import (
    DEFAULT_SNAPSHOT_TTL,
    CursorExpired,
    CursorInvalid,
    KeySnapshot,
    KeySnapshotCursor,
    ResumableKeyCursor,
    ResumableKeyIterator,
    SnapshotCursorError,
    SnapshotCursorInvalid,
    SnapshotExpired,
    create_key_snapshot,
    decode_cursor_token,
    encode_cursor_token,
    purge_expired_key_snapshots,
    resume_key_snapshot,
)

__all__ = [
    'Averager',
    'BoundedSemaphore',
    'Cache',
    'DEFAULT_SETTINGS',
    'DEFAULT_SNAPSHOT_TTL',
    'Deque',
    'Disk',
    'ENOVAL',
    'EVICTION_POLICY',
    'EmptyDirWarning',
    'FanoutCache',
    'Index',
    'JSONDisk',
    'KeySnapshot',
    'KeySnapshotCursor',
    'Lock',
    'RLock',
    'ResumableKeyCursor',
    'ResumableKeyIterator',
    'SnapshotCursorError',
    'SnapshotCursorInvalid',
    'SnapshotExpired',
    'CursorExpired',
    'CursorInvalid',
    'Timeout',
    'UNKNOWN',
    'UnknownFileWarning',
    'barrier',
    'create_key_snapshot',
    'decode_cursor_token',
    'encode_cursor_token',
    'purge_expired_key_snapshots',
    'resume_key_snapshot',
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
