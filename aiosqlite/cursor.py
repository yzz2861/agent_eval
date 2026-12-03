# Copyright Amethyst Reese
# Licensed under the MIT license

import sqlite3
from collections.abc import AsyncIterator, Iterable
from typing import Any, Callable, Mapping, Optional, TYPE_CHECKING

from .functions import FunctionKey, resolve_key

if TYPE_CHECKING:
    from .core import Connection


class Cursor:
    def __init__(
        self,
        conn: "Connection",
        cursor: sqlite3.Cursor,
        function_generations: Optional[Mapping[FunctionKey, int]] = None,
        sql: Optional[str] = None,
    ) -> None:
        self.iter_chunk_size = conn._iter_chunk_size
        self._conn = conn
        self._cursor = cursor
        self._function_generations: dict[FunctionKey, int] = dict(
            function_generations or {}
        )
        self._last_sql = sql
        self._closed = False
        self._row_returning = cursor.description is not None
        self._exhausted = not self._row_returning
        self._id = conn._register_cursor(self)

    @property
    def id(self) -> int:
        """Per-connection identifier used in registration diagnostics."""

        return self._id

    @property
    def sql(self) -> Optional[str]:
        """The last SQL text executed by this cursor, if known."""

        return self._last_sql

    @property
    def _busy(self) -> bool:
        """Whether this cursor still holds an active, unfinished statement."""

        return not self._closed and self._row_returning and not self._exhausted

    def _reset_result_state(self, sql: Optional[str] = None) -> None:
        self._row_returning = self._cursor.description is not None
        self._exhausted = not self._row_returning
        if sql is not None:
            self._last_sql = sql

    @property
    def function_generations(self) -> dict[FunctionKey, int]:
        """Function generations that were active when this cursor executed."""

        return dict(self._function_generations)

    def function_generation(
        self, name: str, num_params: Optional[int] = None
    ) -> Optional[int]:
        """Return the generation this cursor's statement was prepared against."""

        key = resolve_key(self._function_generations, name, num_params)
        return None if key is None else self._function_generations[key]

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
        self, sql: str, parameters: Optional[Iterable[Any]] = None
    ) -> "Cursor":
        """Execute the given query."""
        if parameters is None:
            parameters = []
        _, generations = await self._execute(
            self._conn._execute_tracked, self._cursor.execute, sql, parameters
        )
        self._function_generations = generations
        self._reset_result_state(sql)
        return self

    async def executemany(
        self, sql: str, parameters: Iterable[Iterable[Any]]
    ) -> "Cursor":
        """Execute the given multiquery."""
        _, generations = await self._execute(
            self._conn._execute_tracked, self._cursor.executemany, sql, parameters
        )
        self._function_generations = generations
        self._reset_result_state(sql)
        return self

    async def executescript(self, sql_script: str) -> "Cursor":
        """Execute a user script."""
        _, generations = await self._execute(
            self._conn._execute_tracked, self._cursor.executescript, sql_script
        )
        self._function_generations = generations
        self._reset_result_state(sql_script)
        return self

    async def fetchone(self) -> Optional[sqlite3.Row]:
        """Fetch a single row."""
        row = await self._execute(self._cursor.fetchone)
        if row is None:
            self._exhausted = True
        return row

    async def fetchmany(self, size: Optional[int] = None) -> Iterable[sqlite3.Row]:
        """Fetch up to `cursor.arraysize` number of rows."""
        args: tuple[int, ...] = ()
        if size is not None:
            args = (size,)
        rows = await self._execute(self._cursor.fetchmany, *args)
        requested = self._cursor.arraysize if size is None else size
        if not rows or len(rows) < requested:
            self._exhausted = True
        return rows

    async def fetchall(self) -> Iterable[sqlite3.Row]:
        """Fetch all remaining rows."""
        rows = await self._execute(self._cursor.fetchall)
        self._exhausted = True
        return rows

    async def close(self) -> None:
        """Close the cursor."""
        if self._closed:
            return
        self._closed = True
        self._exhausted = True
        self._conn._unregister_cursor(self)
        await self._execute(self._cursor.close)

    def _mark_closed_by_connection(self) -> None:
        self._closed = True
        self._exhausted = True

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
