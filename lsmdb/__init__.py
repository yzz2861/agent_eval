"""lsmdb — a from-scratch LSM-tree key/value storage engine in pure Python.

Durable (WAL + fsync), crash-safe (atomic manifest commit), immutable
SSTables with bloom filters and sparse indexes, size-tiered/leveled/hybrid
compaction, and a streaming merge scan.

Quick start::

    import lsmdb
    db = lsmdb.open("/tmp/mydb")
    db.put(b"user:1", b"alice")
    assert db.get(b"user:1") == b"alice"
    db.delete(b"user:1")
    assert db.get(b"user:1") is None
    db.close()
"""

from .db import DB, Options, UnavailableRange, open
from .errors import (
    ClosedError,
    CorruptionError,
    DataUnavailableError,
    DatabaseLockedError,
    IncompleteDataError,
    LSMDBError,
    SegmentUnavailableError,
    UncertainReadError,
    UnavailableDataError,
    UnavailableError,
    UnprovenReadError,
)

__version__ = "0.1.0"
__author__ = "Vansh Singh"

__all__ = [
    "DB",
    "Options",
    "open",
    "LSMDBError",
    "CorruptionError",
    "DatabaseLockedError",
    "ClosedError",
    "UnavailableDataError",
    "UnavailableError",
    "UncertainReadError",
    "UnprovenReadError",
    "SegmentUnavailableError",
    "DataUnavailableError",
    "IncompleteDataError",
    "UnavailableRange",
    "__version__",
]
