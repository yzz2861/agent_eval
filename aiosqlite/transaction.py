# Copyright Amethyst Reese
# Licensed under the MIT license

import sqlite3
from types import TracebackType
from typing import Any, Optional, TYPE_CHECKING

from .context import contextmanager
from .cursor import Cursor

if TYPE_CHECKING:
    from .core import Connection


def _is_write_statement(sql: str) -> bool:
    if not isinstance(sql, str):
        return False
    normalized = sql.lstrip().upper()
    if normalized.startswith("WITH"):
        return any(
            keyword in normalized
            for keyword in (
                "INSERT",
                "UPDATE",
                "DELETE",
                "REPLACE",
                "CREATE",
                "DROP",
                "ALTER",
            )
        )
    return normalized.startswith(
        (
            "INSERT",
            "UPDATE",
            "DELETE",
            "REPLACE",
            "CREATE",
            "DROP",
            "ALTER",
            "BEGIN",
            "COMMIT",
            "ROLLBACK",
            "SAVEPOINT",
            "RELEASE",
            "PRAGMA",
            "ATTACH",
            "DETACH",
            "REINDEX",
            "VACUUM",
        )
    )


class Transaction:
    """An independent transaction backed by a pooled SQLite connection."""

    def __init__(self, owner: "Connection") -> None:
        self._owner = owner
        self._sqlite_connection: Optional[sqlite3.Connection] = None
        self._closed = False
        self._finished = False
        self._rolled_back = False
        self._write_lock_held = False

    async def _ensure_connection(self) -> sqlite3.Connection:
        if self._sqlite_connection is None:
            self._sqlite_connection = (
                await self._owner._create_transaction_connection()
            )
        return self._sqlite_connection

    @property
    def connection(self) -> sqlite3.Connection:
        if self._sqlite_connection is None:
            raise RuntimeError("transaction has not started")
        return self._sqlite_connection

    async def _acquire_write_lock(self) -> None:
        if not self._write_lock_held:
            await self._owner._transaction_write_lock.acquire()
            self._write_lock_held = True

    async def _release_write_lock(self) -> None:
        if self._write_lock_held:
            self._write_lock_held = False
            self._owner._transaction_write_lock.release()

    @contextmanager
    async def execute(self, *args: Any, **kwargs: Any) -> Cursor:
        sql = args[0] if args else kwargs.get("sql")
        if _is_write_statement(sql):
            await self._acquire_write_lock()
        connection = await self._ensure_connection()
        sqlite_cursor = await self._owner._execute(
            connection.execute, *args, **kwargs
        )
        return Cursor(self._owner, sqlite_cursor)

    @contextmanager
    async def execute_insert(
        self, *args: Any, **kwargs: Any
    ) -> Optional[sqlite3.Row]:
        await self._acquire_write_lock()
        connection = await self._ensure_connection()

        def insert():
            sql = args[0] if args else kwargs["sql"]
            parameters = args[1] if len(args) > 1 else kwargs.get("parameters", [])
            cursor = connection.execute(sql, parameters)
            cursor.execute("SELECT last_insert_rowid()")
            return cursor.fetchone()

        return await self._owner._execute(insert)

    @contextmanager
    async def execute_fetchall(self, *args: Any, **kwargs: Any):
        connection = await self._ensure_connection()

        def fetchall():
            sql = args[0] if args else kwargs["sql"]
            parameters = args[1] if len(args) > 1 else kwargs.get("parameters", [])
            cursor = connection.execute(sql, parameters)
            return cursor.fetchall()

        return await self._owner._execute(fetchall)

    @contextmanager
    async def executemany(self, *args: Any, **kwargs: Any) -> Cursor:
        await self._acquire_write_lock()
        connection = await self._ensure_connection()
        sqlite_cursor = await self._owner._execute(
            connection.executemany, *args, **kwargs
        )
        return Cursor(self._owner, sqlite_cursor)

    @contextmanager
    async def executescript(self, *args: Any, **kwargs: Any) -> Cursor:
        await self._acquire_write_lock()
        connection = await self._ensure_connection()
        sqlite_cursor = await self._owner._execute(
            connection.executescript, *args, **kwargs
        )
        return Cursor(self._owner, sqlite_cursor)

    @property
    def in_transaction(self) -> bool:
        return (
            self._sqlite_connection is not None
            and self._sqlite_connection.in_transaction
        )

    async def commit(self) -> None:
        if self._finished:
            return
        self._finished = True
        if self._sqlite_connection is None:
            return
        connection = self._sqlite_connection
        await self._owner._execute(connection.commit)

    async def rollback(self) -> None:
        if self._finished:
            return
        self._finished = True
        self._rolled_back = True
        if self._sqlite_connection is None:
            return
        await self._owner._execute(self._sqlite_connection.rollback)

    async def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        self._finished = True
        if self._sqlite_connection is not None:
            if self._sqlite_connection.in_transaction:
                await self._owner._execute(self._sqlite_connection.rollback)
            await self._owner._release_transaction_connection(self._sqlite_connection)
        await self._release_write_lock()

    async def __aenter__(self) -> "Transaction":
        return self

    async def __aexit__(
        self,
        exc_type: Optional[type[BaseException]],
        exc: Optional[BaseException],
        traceback: Optional[TracebackType],
    ) -> None:
        try:
            if self._rolled_back:
                pass
            elif exc_type is None:
                await self.commit()
            else:
                await self.rollback()
        finally:
            await self.close()
