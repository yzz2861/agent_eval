# Copyright Amethyst Reese
# Licensed under the MIT license

import sqlite3
from collections.abc import AsyncIterator, Iterable
from typing import Any, Callable, Optional, TYPE_CHECKING

from .type_adapters import ResolvedTypePolicy, TypePolicy, resolve_type_policy

if TYPE_CHECKING:
    from .core import Connection


class Cursor:
    def __init__(
        self,
        conn: "Connection",
        cursor: sqlite3.Cursor,
        policy: Optional[ResolvedTypePolicy] = None,
    ) -> None:
        self.iter_chunk_size = conn._iter_chunk_size
        self._conn = conn
        self._cursor = cursor
        self._type_policy = policy

    @property
    def type_policy(self) -> Optional[ResolvedTypePolicy]:
        """Effective policy used by the most recent execute call."""
        return self._type_policy

    def __aiter__(self) -> AsyncIterator[sqlite3.Row]:
        """The cursor proxy is also an async iterator."""
        return self._fetch_chunked()

    async def _fetch_chunked(self):
        while True:
            rows = await self.fetchmany(self.iter_chunk_size)
            if not rows:
                return
            for row in rows:
                yield row

    async def _execute(self, fn, *args, **kwargs):
        """Execute the given function on the shared connection's thread."""
        return await self._conn._execute(fn, *args, **kwargs)

    async def execute(
        self,
        sql: str,
        parameters: Optional[Iterable[Any]] = None,
        *,
        type_policy: Optional[TypePolicy] = None,
    ) -> "Cursor":
        """Execute the given query."""
        if parameters is None:
            parameters = []
        policy = resolve_type_policy(self._conn._type_policy, type_policy)
        self._type_policy = policy
        if policy is not None:
            parameters = policy.encode_parameters(parameters)
        await self._execute(self._cursor.execute, sql, parameters)
        return self

    async def executemany(
        self,
        sql: str,
        parameters: Iterable[Iterable[Any]],
        *,
        type_policy: Optional[TypePolicy] = None,
    ) -> "Cursor":
        """Execute the given multiquery."""
        policy = resolve_type_policy(self._conn._type_policy, type_policy)
        self._type_policy = policy
        if policy is not None:
            parameters = policy.encode_parameter_sets(parameters)
        await self._execute(self._cursor.executemany, sql, parameters)
        return self

    async def executescript(self, sql_script: str) -> "Cursor":
        """Execute a user script."""
        await self._execute(self._cursor.executescript, sql_script)
        return self

    async def fetchone(self) -> Optional[sqlite3.Row]:
        """Fetch a single row."""
        row = await self._execute(self._cursor.fetchone)
        return self._decode_row(row)

    async def fetchmany(self, size: Optional[int] = None) -> Iterable[sqlite3.Row]:
        """Fetch up to `cursor.arraysize` number of rows."""
        args: tuple[int, ...] = ()
        if size is not None:
            args = (size,)
        rows = await self._execute(self._cursor.fetchmany, *args)
        return [self._decode_row(row) for row in rows]

    async def fetchall(self) -> Iterable[sqlite3.Row]:
        """Fetch all remaining rows."""
        rows = await self._execute(self._cursor.fetchall)
        return [self._decode_row(row) for row in rows]

    def _decode_row(self, row: Any) -> Any:
        if row is None or self._type_policy is None:
            return row
        return self._type_policy.decode_row(
            row,
            self._cursor.description,
            self._cursor.row_factory,
            self._cursor,
        )

    async def close(self) -> None:
        """Close the cursor."""
        await self._execute(self._cursor.close)

    @property
    def rowcount(self) -> int:
        return self._cursor.rowcount

    @property
    def lastrowid(self) -> Optional[int]:
        return self._cursor.lastrowid

    @property
    def arraysize(self) -> int:
        return self._cursor.arraysize

    @arraysize.setter
    def arraysize(self, value: int) -> None:
        self._cursor.arraysize = value

    @property
    def description(self) -> tuple[tuple[str, None, None, None, None, None, None], ...]:
        return self._cursor.description

    @property
    def row_factory(self) -> Optional[Callable[[sqlite3.Cursor, sqlite3.Row], object]]:
        return self._cursor.row_factory

    @row_factory.setter
    def row_factory(self, factory: Optional[type]) -> None:
        self._cursor.row_factory = factory

    @property
    def connection(self) -> sqlite3.Connection:
        return self._cursor.connection

    async def __aenter__(self):
        return self

    async def __aexit__(self, exc_type, exc_val, exc_tb):
        await self.close()
