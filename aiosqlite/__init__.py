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
from .core import connect, Connection, Cursor
from .publish import GeneratedPublication, PublishService
from .transactions import (
    ConnectionEvent,
    ConnectionStatus,
    ErrorInfo,
    RetryEvent,
    RetryPolicy,
    RunStatus,
    Stage,
    TransactionExecutor,
    TransactionHandle,
    TransactionOutcome,
    TransactionSnapshot,
    VirtualClock,
    aiosqlite_connection_factory,
    is_connection_failure,
    is_lock_conflict,
    savepoint,
)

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
    "GeneratedPublication",
    "PublishService",
    "ConnectionEvent",
    "ConnectionStatus",
    "ErrorInfo",
    "RetryEvent",
    "RetryPolicy",
    "RunStatus",
    "Stage",
    "TransactionExecutor",
    "TransactionHandle",
    "TransactionOutcome",
    "TransactionSnapshot",
    "VirtualClock",
    "aiosqlite_connection_factory",
    "is_connection_failure",
    "is_lock_conflict",
    "savepoint",
]
