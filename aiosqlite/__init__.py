# Copyright Amethyst Reese
# Licensed under the MIT license

"""asyncio bridge to the standard sqlite3 module"""

from sqlite3 import (  # pylint: disable=redefined-builtin
    DatabaseError,
    Error,
    IntegrityError,
    NotSupportedError,
    OperationalError,
    paramstyle,
    ProgrammingError,
    register_adapter,
    register_converter,
    Row,
    sqlite_version,
    sqlite_version_info,
    Warning,
)

__author__ = "Amethyst Reese"
from .__version__ import __version__
from .collation import (
    CollationChange,
    CollationDiff,
    CollationError,
    CollationHandle,
    CollationInstallError,
    CollationManager,
    CollationRegistry,
    CollationRule,
    CollationVersion,
    CollationVersionConflict,
    IndexIssue,
    IndexReport,
    IndexSpec,
    default_registry,
    diff_versions,
    normalize_index_specs,
    register_collation,
    VersionedCollation,
)
from .core import connect, Connection, Cursor

__all__ = [
    "__version__",
    "paramstyle",
    "register_adapter",
    "register_converter",
    "sqlite_version",
    "sqlite_version_info",
    "connect",
    "Connection",
    "Cursor",
    "Row",
    "Warning",
    "Error",
    "DatabaseError",
    "IntegrityError",
    "ProgrammingError",
    "OperationalError",
    "NotSupportedError",
    "CollationRegistry",
    "CollationVersion",
    "CollationRule",
    "CollationChange",
    "CollationDiff",
    "CollationHandle",
    "CollationManager",
    "CollationError",
    "CollationVersionConflict",
    "CollationInstallError",
    "VersionedCollation",
    "IndexSpec",
    "IndexIssue",
    "IndexReport",
    "default_registry",
    "diff_versions",
    "normalize_index_specs",
    "register_collation",
]
