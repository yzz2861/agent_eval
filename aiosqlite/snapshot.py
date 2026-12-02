# Copyright Amethyst Reese
# Licensed under the MIT license

import uuid
from collections.abc import Iterable, Sequence
from pathlib import Path
from typing import Any, Optional, TYPE_CHECKING, Union

from .core import connect

PathLike = Union[str, Path]

if TYPE_CHECKING:
    from .core import Connection


def _quote_identifier(identifier: str) -> str:
    return '"' + identifier.replace('"', '""') + '"'


class ReplayableQuery:
    """A durable, pageable copy of a query result stored in a SQLite file."""

    def __init__(
        self, connection: "Connection", storage_path: Path, page_size: int
    ) -> None:
        self._connection: Optional["Connection"] = connection
        self._storage_path = storage_path
        self._page_size = page_size

    @classmethod
    async def create(
        cls,
        source: "Connection",
        sql: str,
        parameters: Iterable[Any] = (),
        *,
        storage_path: PathLike,
        page_size: int,
    ) -> "ReplayableQuery":
        if page_size <= 0:
            raise ValueError("page_size must be greater than zero")

        path = Path(storage_path)
        if path.is_dir():
            path = path / f"aiosqlite-query-{uuid.uuid4().hex}.sqlite"
        path.parent.mkdir(parents=True, exist_ok=True)

        snapshot = await connect(path)
        snapshot.row_factory = None
        try:
            query_parameters = tuple(parameters)
            cursor = await source.execute(sql, query_parameters)
            try:
                description = cursor.description
                if description is None:
                    raise ValueError("query did not return a result set")

                column_names = tuple(column[0] for column in description)
                storage_columns = tuple(
                    f"column_{index}" for index in range(len(column_names))
                )
                columns_sql = ", ".join(
                    f"{_quote_identifier(name)} BLOB" for name in storage_columns
                )
                placeholders = ", ".join("?" for _ in column_names)
                quoted_columns = ", ".join(
                    _quote_identifier(name) for name in storage_columns
                )

                await snapshot.execute("PRAGMA journal_mode=WAL")
                await snapshot.execute("BEGIN IMMEDIATE")
                await snapshot.execute(
                    "CREATE TABLE query_rows "
                    f"(row_index INTEGER PRIMARY KEY, {columns_sql})"
                )
                await snapshot.execute(
                    "CREATE TABLE query_state "
                    "(key TEXT PRIMARY KEY, value INTEGER NOT NULL)"
                )
                await snapshot.execute(
                    "CREATE TABLE query_columns "
                    "(column_index INTEGER PRIMARY KEY, name TEXT NOT NULL)"
                )
                await snapshot.executemany(
                    "INSERT INTO query_columns (column_index, name) VALUES (?, ?)",
                    tuple(enumerate(column_names)),
                )

                row_index = 0
                while True:
                    rows = await cursor.fetchmany(page_size)
                    if not rows:
                        break

                    values = [
                        tuple([row_index + offset, *row])
                        for offset, row in enumerate(rows)
                    ]
                    await snapshot.executemany(
                        f"INSERT INTO query_rows (row_index, {quoted_columns}) "
                        f"VALUES (?, {placeholders})",
                        values,
                    )
                    row_index += len(rows)

                await snapshot.execute(
                    "INSERT INTO query_state (key, value) VALUES ('page_size', ?)",
                    (page_size,),
                )
                await snapshot.execute(
                    "INSERT INTO query_state (key, value) VALUES ('row_count', ?)",
                    (row_index,),
                )
                await snapshot.execute(
                    "INSERT INTO query_state (key, value) "
                    "VALUES ('acknowledged_page', 0)"
                )
                await snapshot.commit()
            except BaseException:
                try:
                    await snapshot.rollback()
                finally:
                    raise
            finally:
                await cursor.close()
        except BaseException:
            try:
                await snapshot.close()
            finally:
                path.unlink(missing_ok=True)
                raise

        return cls(snapshot, path, page_size)

    @classmethod
    async def open(cls, storage_path: PathLike) -> "ReplayableQuery":
        path = Path(storage_path)
        snapshot = await connect(path)
        try:
            async with snapshot.execute(
                "SELECT value FROM query_state WHERE key = 'page_size'"
            ) as cursor:
                row = await cursor.fetchone()
            if row is None:
                raise ValueError("invalid replayable query storage")
            page_size = row[0]
        except BaseException:
            await snapshot.close()
            raise

        return cls(snapshot, path, page_size)

    @property
    def storage_path(self) -> Path:
        return self._storage_path

    @property
    def page_size(self) -> int:
        return self._page_size

    async def _state_value(self, key: str) -> int:
        connection = self._require_connection()
        cursor = await connection.execute(
            "SELECT value FROM query_state WHERE key = ?", (key,)
        )
        try:
            row = await cursor.fetchone()
        finally:
            await cursor.close()
        return row[0]

    async def acknowledged_page(self) -> int:
        return await self._state_value("acknowledged_page")

    async def total_pages(self) -> int:
        row_count = await self._state_value("row_count")
        return (row_count + self._page_size - 1) // self._page_size

    async def column_names(self) -> Sequence[str]:
        connection = self._require_connection()
        cursor = await connection.execute(
            "SELECT name FROM query_columns ORDER BY column_index"
        )
        try:
            rows = await cursor.fetchall()
        finally:
            await cursor.close()
        return tuple(row[0] for row in rows)

    def _require_connection(self) -> "Connection":
        if self._connection is None:
            raise ValueError("replayable query is closed")
        return self._connection

    async def fetch_page(
        self, page: Optional[int] = None
    ) -> tuple[tuple[Any, ...], ...]:
        connection = self._require_connection()
        if page is None:
            page = (await self.acknowledged_page()) + 1
        if page <= 0:
            raise ValueError("page must be greater than zero")

        offset = (page - 1) * self._page_size
        async with connection.execute(
            "SELECT * FROM query_rows ORDER BY row_index LIMIT ? OFFSET ?",
            (self._page_size, offset),
        ) as cursor:
            cursor.row_factory = None
            rows = await cursor.fetchall()

        return tuple(tuple(row[1:]) for row in rows)

    async def acknowledge_page(self, page: int) -> None:
        connection = self._require_connection()
        if page <= 0:
            raise ValueError("page must be greater than zero")
        if page != (await self.acknowledged_page()) + 1:
            raise ValueError("only the next page can be acknowledged")
        if page > await self.total_pages():
            raise ValueError("page is beyond the end of the query")

        await connection.execute(
            "UPDATE query_state SET value = ? WHERE key = 'acknowledged_page'",
            (page,),
        )
        await connection.commit()

    async def close(self) -> None:
        if self._connection is not None:
            await self._connection.close()
            self._connection = None

    async def release(self) -> None:
        path = self.storage_path
        await self.close()
        path.unlink(missing_ok=True)
        for suffix in ("-wal", "-shm"):
            path.with_name(path.name + suffix).unlink(missing_ok=True)

    async def __aenter__(self) -> "ReplayableQuery":
        return self

    async def __aexit__(self, exc_type, exc_value, traceback) -> None:
        await self.close()
