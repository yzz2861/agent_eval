# Copyright Amethyst Reese
# Licensed under the MIT license

"""Optional transactional outbox support for aiosqlite.

The outbox deliberately shares the caller's :class:`aiosqlite.Connection`.
This makes it possible to write a business row and its outgoing message in the
same savepoint, and therefore in the same SQLite transaction.  Readers should
normally use a separate connection so that they only observe committed rows.
"""

from __future__ import annotations

import asyncio
import json
import re
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping, Optional, Sequence, Union

from .core import Connection

__all__ = [
    "Outbox",
    "OutboxBatch",
    "OutboxMessage",
    "OutboxSavepoint",
    "OutboxSubscriber",
    "TransactionOutbox",
    "TransactionalOutbox",
]

_IDENTIFIER = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def _identifier(value: str, what: str) -> str:
    if not isinstance(value, str) or not _IDENTIFIER.match(value):
        raise ValueError(f"invalid {what} name: {value!r}")
    return value


def _quote(value: str) -> str:
    return '"' + value.replace('"', '""') + '"'


def _dumps(value: Any, what: str) -> str:
    try:
        return json.dumps(value, ensure_ascii=False, separators=(",", ":"))
    except (TypeError, ValueError) as exc:
        raise TypeError(f"outbox {what} must be JSON serializable") from exc


def _loads(value: str) -> Any:
    try:
        return json.loads(value)
    except (TypeError, ValueError):
        return value


@dataclass(frozen=True)
class OutboxMessage:
    """A committed, or soon to be committed, outbox message."""

    id: int
    topic: str
    payload: Any
    key: Optional[str] = None
    headers: Mapping[str, Any] = field(default_factory=dict)
    created_at: float = 0.0

    @property
    def message_id(self) -> int:
        """Alias for ``id``, useful when an id would shadow a business id."""
        return self.id


class OutboxBatch(list[OutboxMessage]):
    """A list-like batch of messages read at a subscriber's position.

    The batch remains a normal list for equality, indexing and iteration.  It
    also carries the subscriber's previous position and the next position that
    can be acknowledged.
    """

    def __init__(
        self,
        messages: Sequence[OutboxMessage],
        *,
        outbox: "Outbox",
        subscriber: str,
        start_position: int,
        next_position: int,
    ) -> None:
        super().__init__(messages)
        self.outbox = outbox
        self.subscriber = subscriber
        self.start_position = start_position
        self.next_position = next_position

    @property
    def messages(self) -> "OutboxBatch":
        return self

    @property
    def position(self) -> int:
        return self.next_position

    @property
    def last_position(self) -> int:
        return self.next_position

    async def ack(self, *, commit: bool = True) -> int:
        """Acknowledge the whole batch.  Repeating this call is harmless."""
        return await self.outbox.ack(self.subscriber, self.next_position, commit=commit)

    acknowledge = ack
    confirm = ack
    commit = ack


class OutboxSavepoint:
    """A named SQLite savepoint for writing business rows and messages."""

    def __init__(self, outbox: "Outbox", name: Optional[str] = None) -> None:
        self.outbox = outbox
        self.name = name or f"aiosqlite_outbox_{uuid.uuid4().hex}"
        _identifier(self.name, "savepoint")
        self._active = False
        self._finished = False

    @property
    def active(self) -> bool:
        return self._active

    def __await__(self):
        return self._start().__await__()

    async def _start(self) -> "OutboxSavepoint":
        if self._finished:
            raise RuntimeError("savepoint has already finished")
        if not self._active:
            await self.outbox.setup()
            await self.outbox._execute(f"SAVEPOINT {_quote(self.name)}")
            self._active = True
        return self

    async def __aenter__(self) -> "OutboxSavepoint":
        return await self._start()

    async def __aexit__(self, exc_type, exc, tb) -> bool:
        if not self._active:
            return False
        if exc_type is None:
            await self.release()
        else:
            await self.rollback()
        return False

    async def publish(
        self,
        topic: str,
        payload: Any = None,
        *,
        key: Optional[str] = None,
        headers: Optional[Mapping[str, Any]] = None,
    ) -> OutboxMessage:
        """Write a message through this savepoint's business connection."""
        if not self._active:
            raise RuntimeError("savepoint is not active")
        return await self.outbox._insert_message(
            topic, payload, key=key, headers=headers
        )

    async def add(
        self,
        topic: str,
        payload: Any = None,
        *,
        key: Optional[str] = None,
        headers: Optional[Mapping[str, Any]] = None,
    ) -> OutboxMessage:
        return await self.publish(topic, payload, key=key, headers=headers)

    async def release(self) -> None:
        if not self._active:
            return
        await self.outbox._execute(f"RELEASE SAVEPOINT {_quote(self.name)}")
        self._active = False
        self._finished = True

    commit = release

    async def rollback(self) -> None:
        """Undo the savepoint and release it without committing the outer txn."""
        if not self._active:
            return
        await self.outbox._execute(f"ROLLBACK TO SAVEPOINT {_quote(self.name)}")
        await self.outbox._execute(f"RELEASE SAVEPOINT {_quote(self.name)}")
        self._active = False
        self._finished = True


OutboxTransaction = OutboxSavepoint


class OutboxSubscriber:
    """Convenience reader bound to one durable subscriber position."""

    def __init__(
        self, outbox: "Outbox", name: str, *, limit: Optional[int] = None
    ) -> None:
        self.outbox = outbox
        self.name = name
        self.limit = limit
        self._last_batch: Optional[OutboxBatch] = None

    async def read(
        self,
        *,
        limit: Optional[int] = None,
        from_position: Optional[int] = None,
    ) -> OutboxBatch:
        batch = await self.outbox.read(
            self.name,
            limit=self.limit if limit is None else limit,
            from_position=from_position,
        )
        self._last_batch = batch
        return batch

    fetch = read
    claim = read
    next_batch = read

    async def ack(
        self,
        target: Union[int, OutboxMessage, OutboxBatch, Iterable[Any], None] = None,
        *,
        commit: bool = True,
    ) -> int:
        if target is None:
            if self._last_batch is None:
                return await self.outbox.position(self.name)
            target = self._last_batch
        return await self.outbox.ack(self.name, target, commit=commit)

    acknowledge = ack
    confirm = ack

    async def position(self) -> int:
        return await self.outbox.position(self.name)

    async def reset(self, position: int = 0, *, commit: bool = True) -> int:
        self._last_batch = None
        return await self.outbox.reset(self.name, position, commit=commit)


class Outbox:
    """Transactional outbox bound to an existing aiosqlite connection.

    A typical writer transaction looks like::

        outbox = Outbox(conn)
        await outbox.setup()

        async with outbox.savepoint() as tx:
            await conn.execute("INSERT INTO invoices ...")
            await tx.publish("invoice.created", {"invoice_id": 42})

        await conn.commit()

    A separate reader connection can then fetch batches and advance only its
    own position::

        batch = await Outbox(reader).read("billing-notifier", limit=50)
        await batch.ack()  # idempotent, also safe to submit twice

    SQLite visibility rules still apply: use a separate connection for reads if
    the writer connection may have an open transaction.  Savepoints nest inside
    any transaction already open on the writer connection; releasing an
    outermost savepoint commits it.
    """

    def __init__(
        self,
        connection: Connection,
        *,
        table: str = "outbox_messages",
        subscribers_table: str = "outbox_subscribers",
        batch_size: int = 100,
    ) -> None:
        self.connection = connection
        self.table = _identifier(table, "outbox table")
        self.subscribers_table = _identifier(subscribers_table, "subscriber table")
        if batch_size <= 0:
            raise ValueError("batch_size must be positive")
        self.batch_size = batch_size
        self._ready = False
        self._setup_lock = asyncio.Lock()

    async def __aenter__(self) -> "Outbox":
        return await self.setup()

    async def __aexit__(self, exc_type, exc, tb) -> None:
        return None

    @classmethod
    async def create(cls, connection: Connection, **kwargs: Any) -> "Outbox":
        outbox = cls(connection, **kwargs)
        await outbox.setup()
        return outbox

    open = create

    async def _execute(self, sql: str, parameters: Sequence[Any] = ()) -> Any:
        async with self.connection.execute(sql, parameters) as cursor:
            return await cursor.fetchall()

    async def _tables_exist(self) -> bool:
        rows = await self._execute(
            "SELECT name FROM sqlite_master WHERE type = 'table' " "AND name IN (?, ?)",
            (self.table, self.subscribers_table),
        )
        return len(rows) == 2

    async def setup(self) -> "Outbox":
        """Create the outbox tables if necessary and return ``self``."""
        if self._ready:
            return self
        async with self._setup_lock:
            if self._ready:
                return self
            was_in_transaction = self.connection.in_transaction
            if not await self._tables_exist():
                table = _quote(self.table)
                subscribers = _quote(self.subscribers_table)
                await self._execute(
                    f"CREATE TABLE IF NOT EXISTS {table} ("
                    "id INTEGER PRIMARY KEY AUTOINCREMENT, "
                    "topic TEXT NOT NULL, "
                    "payload TEXT NOT NULL, "
                    "key TEXT, "
                    "headers TEXT NOT NULL DEFAULT '{}', "
                    "created_at REAL NOT NULL)"
                )
                await self._execute(
                    f"CREATE TABLE IF NOT EXISTS {subscribers} ("
                    "name TEXT PRIMARY KEY, "
                    "position INTEGER NOT NULL DEFAULT 0, "
                    "updated_at REAL NOT NULL)"
                )
                if not was_in_transaction and self.connection.in_transaction:
                    await self.connection.commit()
            # A schema observed inside a caller's transaction can disappear again
            # if that caller rolls back.  Re-check it on the next operation.
            self._ready = not was_in_transaction
        return self

    initialize = setup
    ensure_schema = setup

    def savepoint(self, name: Optional[str] = None) -> OutboxSavepoint:
        return OutboxSavepoint(self, name)

    transaction = savepoint
    tx = savepoint

    def subscriber(
        self, name: str = "default", *, limit: Optional[int] = None
    ) -> OutboxSubscriber:
        return OutboxSubscriber(self, name, limit=limit)

    subscribe = subscriber

    async def _insert_message(
        self,
        topic: str,
        payload: Any,
        *,
        key: Optional[str] = None,
        headers: Optional[Mapping[str, Any]] = None,
    ) -> OutboxMessage:
        await self.setup()
        if not isinstance(topic, str) or not topic:
            raise ValueError("topic must be a non-empty string")
        header_data = {} if headers is None else dict(headers)
        payload_text = _dumps(payload, "payload")
        headers_text = _dumps(header_data, "headers")
        created_at = time.time()
        row = await self.connection.execute_insert(
            f"INSERT INTO {_quote(self.table)} "
            "(topic, payload, key, headers, created_at) VALUES (?, ?, ?, ?, ?)",
            (topic, payload_text, key, headers_text, created_at),
        )
        if row is None:
            raise RuntimeError("unable to insert outbox message")
        return OutboxMessage(
            id=int(row[0]),
            topic=topic,
            payload=payload,
            key=key,
            headers=header_data,
            created_at=created_at,
        )

    async def publish(
        self,
        topic: str,
        payload: Any = None,
        *,
        key: Optional[str] = None,
        headers: Optional[Mapping[str, Any]] = None,
    ) -> OutboxMessage:
        """Write a message on the business connection's current transaction."""
        return await self._insert_message(topic, payload, key=key, headers=headers)

    add = publish
    add_message = publish
    emit = publish
    enqueue = publish

    async def _position(self, subscriber: str) -> int:
        rows = await self._execute(
            f"SELECT position FROM {_quote(self.subscribers_table)} " "WHERE name = ?",
            (subscriber,),
        )
        return int(rows[0][0]) if rows else 0

    async def position(self, subscriber: str = "default") -> int:
        """Return a subscriber's confirmed position without changing it."""
        await self.setup()
        if not isinstance(subscriber, str) or not subscriber:
            raise ValueError("subscriber must be a non-empty string")
        return await self._position(subscriber)

    get_position = position
    offset = position

    async def read(
        self,
        subscriber: str = "default",
        limit: Optional[int] = None,
        *,
        from_position: Optional[int] = None,
        after: Optional[int] = None,
    ) -> OutboxBatch:
        """Read at most ``limit`` committed messages after the position.

        Reading does not advance the subscriber.  Call :meth:`ack` (or
        ``batch.ack()``) after the batch has been handled.  A separate process
        crash between read and ack therefore re-delivers the batch.
        """
        await self.setup()
        if not isinstance(subscriber, str) or not subscriber:
            raise ValueError("subscriber must be a non-empty string")
        size = self.batch_size if limit is None else limit
        if size <= 0:
            raise ValueError("limit must be positive")
        if from_position is None:
            from_position = after
        if from_position is None:
            position = await self._position(subscriber)
        else:
            position = int(from_position)
        if position < 0:
            raise ValueError("from_position must not be negative")

        rows = await self._execute(
            f"SELECT id, topic, payload, key, headers, created_at "
            f"FROM {_quote(self.table)} WHERE id > ? ORDER BY id LIMIT ?",
            (position, size),
        )
        messages = [
            OutboxMessage(
                id=int(row[0]),
                topic=row[1],
                payload=_loads(row[2]),
                key=row[3],
                headers=_loads(row[4]),
                created_at=float(row[5]),
            )
            for row in rows
        ]
        next_position = messages[-1].id if messages else position
        return OutboxBatch(
            messages,
            outbox=self,
            subscriber=subscriber,
            start_position=position,
            next_position=next_position,
        )

    read_batch = read
    fetch = read
    claim = read
    next_batch = read

    @staticmethod
    def _ack_position(
        target: Union[int, OutboxMessage, OutboxBatch, Iterable[Any]],
    ) -> int:
        if isinstance(target, OutboxMessage):
            return target.id
        if isinstance(target, OutboxBatch):
            return target.next_position
        if isinstance(target, int) and not isinstance(target, bool):
            return target
        if isinstance(target, str):
            raise TypeError(f"cannot acknowledge {target!r}")
        if isinstance(target, Iterable):
            values = [Outbox._ack_position(item) for item in target]
            return max(values, default=0)
        raise TypeError(f"cannot acknowledge {target!r}")

    async def ack(
        self,
        subscriber: str = "default",
        position: Union[int, OutboxMessage, OutboxBatch, Iterable[Any], None] = None,
        *,
        commit: bool = True,
    ) -> int:
        """Advance a subscriber to ``position``; repeated calls are no-ops.

        Positions are monotonic.  Re-acknowledging an old batch, or acknowledging
        the same batch twice, leaves the stored position unchanged.

        With ``commit=True``, this commits its own write unless the connection
        was already in a transaction; in that case the caller owns the commit.
        """
        await self.setup()
        if not isinstance(subscriber, str) or not subscriber:
            raise ValueError("subscriber must be a non-empty string")
        if position is None:
            raise TypeError("position is required")
        value = self._ack_position(position)
        if value < 0:
            raise ValueError("position must not be negative")
        was_in_transaction = self.connection.in_transaction
        now = time.time()
        await self._execute(
            f"INSERT INTO {_quote(self.subscribers_table)} "
            "(name, position, updated_at) VALUES (?, ?, ?) "
            "ON CONFLICT(name) DO UPDATE SET "
            "position = MAX(position, excluded.position), "
            "updated_at = excluded.updated_at",
            (subscriber, value, now),
        )
        current = await self._position(subscriber)
        if commit and not was_in_transaction:
            await self.connection.commit()
        return current

    acknowledge = ack
    confirm = ack
    ack_through = ack
    commit_offset = ack

    async def reset(
        self, subscriber: str = "default", position: int = 0, *, commit: bool = True
    ) -> int:
        """Set a subscriber's position explicitly, e.g. for a replay."""
        await self.setup()
        if not isinstance(subscriber, str) or not subscriber:
            raise ValueError("subscriber must be a non-empty string")
        if position < 0:
            raise ValueError("position must not be negative")
        was_in_transaction = self.connection.in_transaction
        await self._execute(
            f"INSERT INTO {_quote(self.subscribers_table)} "
            "(name, position, updated_at) VALUES (?, ?, ?) "
            "ON CONFLICT(name) DO UPDATE SET "
            "position = excluded.position, updated_at = excluded.updated_at",
            (subscriber, int(position), time.time()),
        )
        if commit and not was_in_transaction:
            await self.connection.commit()
        return int(position)

    seek = reset
    set_position = reset


TransactionalOutbox = Outbox
TransactionOutbox = Outbox
