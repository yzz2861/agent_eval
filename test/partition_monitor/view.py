"""Offline, partition-aware keyspace-notification test view.

The view is the offline test view for the desktop monitor scenario. It wires one
shared fakeredis.FakeServer to one write accessor client per business partition
and one pub/sub subscriber per partition, pinned to the DB-scoped keyspace
pattern __keyspace@<db>__:*.

Three pieces of evidence the acceptance needs are recorded as first-class
objects:

1. Event start point - every delivered notification gets a global monotonic
   seq. OfflinePartitionView.checkpoint / events_since mark the cursor before a
   command, and command_span records the start_seq and the sequences produced by
   one command batch.
2. Old queue after config adjustment - reconfigure versions the
   partition->DB routing, detaches the current per-partition inboxes as
   legacy_queues[generation] (their pending queues and records stay readable)
   and installs fresh inboxes/subscriptions for the new config.
3. Who receives it - route / recipients answer which business partition owns a
   (db, key) event under the active routing, and each EventRecord carries the
   chosen partition together with the publishing db parsed from the channel.

The DB side is mirrored by DbLedger / PartitionWriter, which record every
mutation with its read-back value so subscriber streams can be reconciled with
the logical DBs record by record.

Test-only infrastructure built on the public fakeredis.FakeServer /
fakeredis.FakeRedis API. Fully offline: no real Redis server or network needed.
"""

from __future__ import annotations

import queue
import re
import time
from collections import deque
from collections.abc import Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Any

import fakeredis

PARTITION_STRINGS = "strings"
"""Business partition for the string-instrument interface group."""

PARTITION_WINDS = "winds"
"""Business partition for the wind-instrument interface group."""

DEFAULT_SHARED_KEY = b"instrument:interface:state"
"""Same key name deliberately present in every partition logical DB."""

_KEYSPACE_CHANNEL_RE = re.compile(rb"^__keyspace@([0-9]+)__:(.*)$", re.DOTALL)

COMMAND_EVENT_NAMES: dict[str, bytes] = {
    "set": b"set",
    "incr": b"incr",
    "decr": b"decr",
    "delete": b"del",
    "del": b"del",
    "hset": b"hset",
    "expire": b"expire",
    "persist": b"persist",
}


def as_bytes(value: bytes | str | int) -> bytes:
    """Encode a key/value argument the way the Redis wire layer would."""
    if isinstance(value, bytes):
        return value
    if isinstance(value, str):
        return value.encode("utf-8")
    return str(value).encode("ascii")


def parse_keyspace_channel(channel: bytes | str) -> tuple[int, bytes]:
    """Split a keyspace channel __keyspace@<db>__:<key> into (db, key).

    The DB number comes from the channel name itself: the logical database that
    actually published the notification, independent of the receiving subscriber.
    """
    raw = channel if isinstance(channel, bytes) else channel.encode("utf-8")
    match = _KEYSPACE_CHANNEL_RE.match(raw)
    if match is None:
        raise ValueError(f"not a keyspace channel: {channel!r}")
    return int(match.group(1)), match.group(2)


@dataclass(frozen=True)
class PartitionRoute:
    """Routing entry: a business partition is served by one logical Redis DB."""

    partition: str
    db: int
    pattern: bytes | None = None

    @property
    def keyspace_pattern(self) -> bytes:
        """DB-scoped pattern matching only this partition own DB channels."""
        if self.pattern is not None:
            return self.pattern
        return f"__keyspace@{self.db}__:*".encode("ascii")

    @property
    def channel_prefix(self) -> bytes:
        return f"__keyspace@{self.db}__:".encode("ascii")


RouteSpec = PartitionRoute | tuple[str, int] | tuple[str, int, bytes]


def normalize_routes(routes: Sequence[RouteSpec] | Mapping[str, int]) -> list[PartitionRoute]:
    """Normalize (partition, db) tuples / mappings into PartitionRoute objects."""
    if isinstance(routes, Mapping):
        return [PartitionRoute(partition=str(name), db=int(db)) for name, db in routes.items()]
    normalized: list[PartitionRoute] = []
    for route in routes:
        if isinstance(route, PartitionRoute):
            normalized.append(route)
        elif len(route) == 2:
            partition, db = route
            normalized.append(PartitionRoute(partition=str(partition), db=int(db)))
        else:
            partition, db, pattern = route
            normalized.append(PartitionRoute(partition=str(partition), db=int(db), pattern=pattern))
    return normalized


@dataclass(frozen=True)
class EventRecord:
    """One key-change notification delivered to a business partition."""

    seq: int
    partition: str
    generation: int
    db: int
    channel: bytes
    key: bytes
    event: bytes
    pattern: bytes | None
    command_id: str | None = None


@dataclass(frozen=True)
class DbMutation:
    """One mutating command issued against a partition logical DB."""

    seq: int
    partition: str
    generation: int
    db: int
    command: str
    key: bytes
    arguments: tuple[bytes, ...]
    after_value: bytes | None
    command_id: str | None = None


class DbLedger:
    """Append-only mirror of every mutation driven through the view writers."""

    def __init__(self) -> None:
        self.mutations: list[DbMutation] = []

    def add(
        self,
        *,
        partition: str,
        generation: int,
        db: int,
        command: str,
        key: bytes,
        arguments: Sequence[bytes],
        after_value: bytes | None,
        command_id: str | None,
    ) -> DbMutation:
        mutation = DbMutation(
            seq=len(self.mutations) + 1,
            partition=partition,
            generation=generation,
            db=db,
            command=command,
            key=key,
            arguments=tuple(arguments),
            after_value=after_value,
            command_id=command_id,
        )
        self.mutations.append(mutation)
        return mutation

    def for_partition(self, partition: str) -> list[DbMutation]:
        return [mutation for mutation in self.mutations if mutation.partition == partition]

    def for_db(self, db: int) -> list[DbMutation]:
        return [mutation for mutation in self.mutations if mutation.db == db]

    def for_key(self, key: bytes) -> list[DbMutation]:
        return [mutation for mutation in self.mutations if mutation.key == key]

    def __len__(self) -> int:
        return len(self.mutations)


class PartitionInbox:
    """Per-partition event queue for one routing generation.

    records is the durable ordered ledger of delivered events; the internal deque
    is the pending queue a consumer drains. On reconfiguration the whole inbox is
    retained as the old queue for the previous generation.
    """

    def __init__(self, *, partition: str, generation: int, route: PartitionRoute) -> None:
        self.partition = partition
        self.generation = generation
        self.route = route
        self.records: list[EventRecord] = []
        self._pending: deque[EventRecord] = deque()
        self._queue: queue.Queue[EventRecord] = queue.Queue()

    def offer(self, record: EventRecord) -> None:
        self.records.append(record)
        self._pending.append(record)
        self._queue.put(record)

    def qsize(self) -> int:
        return len(self._pending)

    def pending_records(self) -> list[EventRecord]:
        """Snapshot of the undelivered queue without consuming it."""
        return list(self._pending)

    def take_all(self) -> list[EventRecord]:
        """Drain and return every pending event in arrival order."""
        taken = list(self._pending)
        self._pending.clear()
        while not self._queue.empty():
            try:
                self._queue.get_nowait()
            except queue.Empty:
                break
        return taken


@dataclass
class CommandSpan:
    """Record of the event-start cursor around one command batch."""

    command_id: str
    label: str
    start_seq: int
    end_seq: int | None = None
    event_seqs: list[int] = field(default_factory=list)
    started_at: float = field(default_factory=time.monotonic)

    @property
    def event_count(self) -> int:
        return len(self.event_seqs)


@dataclass(frozen=True)
class ReconfigureResult:
    previous_generation: int
    generation: int
    retained_queues: dict[str, PartitionInbox]


@dataclass
class _Subscription:
    partition: str
    generation: int
    route: PartitionRoute
    client: fakeredis.FakeRedis
    pubsub: Any
    pattern: bytes


class PartitionWriter:
    """Write accessor for one partition DB, recording the DB ledger."""

    def __init__(self, view: OfflinePartitionView, route: PartitionRoute) -> None:
        self._view = view
        self.route = route
        self.client = fakeredis.FakeRedis(server=view.server, db=route.db)

    @property
    def db(self) -> int:
        return self.route.db

    def get(self, key: bytes | str) -> bytes | None:
        return self.client.get(as_bytes(key))

    def set(
        self,
        key: bytes | str,
        value: bytes | str | int,
        *,
        command_id: str | None = None,
        ex: int | None = None,
        px: int | None = None,
    ) -> Any:
        key_bytes = as_bytes(key)
        value_bytes = as_bytes(value)
        kwargs: dict[str, Any] = {}
        if ex is not None:
            kwargs["ex"] = ex
        if px is not None:
            kwargs["px"] = px
        reply = self.client.set(key_bytes, value_bytes, **kwargs)
        after_value = self.client.get(key_bytes)
        self._record(
            command="set",
            key=key_bytes,
            arguments=(value_bytes,),
            after_value=after_value,
            command_id=command_id,
        )
        return reply

    def incr(self, key: bytes | str, amount: int = 1, *, command_id: str | None = None) -> int:
        key_bytes = as_bytes(key)
        if amount == 1:
            reply = self.client.incr(key_bytes)
            arguments: tuple[bytes, ...] = ()
        else:
            reply = self.client.incrby(key_bytes, amount)
            arguments = (str(amount).encode("ascii"),)
        after_value = str(reply).encode("ascii")
        self._record(
            command="incr",
            key=key_bytes,
            arguments=arguments,
            after_value=after_value,
            command_id=command_id,
        )
        return reply

    def delete(self, key: bytes | str, *, command_id: str | None = None) -> int:
        key_bytes = as_bytes(key)
        reply = self.client.delete(key_bytes)
        self._record(command="delete", key=key_bytes, arguments=(), after_value=None, command_id=command_id)
        return reply

    def close(self) -> None:
        self.client.close()

    def _record(
        self,
        *,
        command: str,
        key: bytes,
        arguments: Sequence[bytes],
        after_value: bytes | None,
        command_id: str | None,
    ) -> None:
        cid = command_id if command_id is not None else self._view.current_command_id
        event_name = COMMAND_EVENT_NAMES.get(command, command.encode()).decode()
        self._view.ledger.add(
            partition=self.route.partition,
            generation=self._view.generation,
            db=self.route.db,
            command=event_name,
            key=key,
            arguments=arguments,
            after_value=after_value,
            command_id=cid,
        )


class OfflinePartitionView:
    """Shared FakeServer-backed view of business-partition keyspace subscriptions."""

    def __init__(
        self,
        routes: Sequence[RouteSpec] | Mapping[str, int],
        *,
        server: fakeredis.FakeServer | None = None,
        notify_flags: str = "KEA",
        message_timeout: float = 0.02,
    ) -> None:
        self.server = server if server is not None else fakeredis.FakeServer()
        self.notify_flags = notify_flags
        self.message_timeout = message_timeout
        self.generation = 1
        self.ledger = DbLedger()
        self.events: list[EventRecord] = []
        self.command_log: list[CommandSpan] = []
        self.legacy_queues: dict[int, dict[str, PartitionInbox]] = {}

        self._routes: dict[str, PartitionRoute] = {}
        self._inboxes: dict[str, PartitionInbox] = {}
        self._subscriptions: dict[str, _Subscription] = {}
        self._writers: dict[str, PartitionWriter] = {}
        self._seq = 0
        self._current_command_id: str | None = None

        self._config_client = fakeredis.FakeRedis(server=self.server, db=0)
        self._config_client.config_set("notify-keyspace-events", notify_flags)
        for route in normalize_routes(routes):
            self._install_route(route, generation=self.generation)
        # Consume the psubscribe confirmations so the first drain sees data only.
        self.drain()

    @property
    def current_command_id(self) -> str | None:
        return self._current_command_id

    def route_for(self, partition: str) -> PartitionRoute:
        return self._routes[partition]

    def routes_snapshot(self) -> dict[str, int]:
        """Current active {partition: logical_db} routing."""
        return {partition: route.db for partition, route in self._routes.items()}

    def route(self, db: int, key: bytes | str | None = None) -> list[PartitionRoute]:
        """Partitions owning events published on db (optionally for key)."""
        return [route for route in self._routes.values() if route.db == db]

    def recipients(self, db: int, key: bytes | str | None = None) -> list[str]:
        """Business partitions that should receive an event from db/key."""
        return [route.partition for route in self.route(db, key)]

    def _install_route(self, route: PartitionRoute, *, generation: int) -> None:
        inbox = PartitionInbox(partition=route.partition, generation=generation, route=route)
        client = fakeredis.FakeRedis(server=self.server, db=route.db)
        pubsub = client.pubsub()
        pattern = route.keyspace_pattern
        pubsub.psubscribe(pattern.decode("ascii"))
        self._routes[route.partition] = route
        self._inboxes[route.partition] = inbox
        self._subscriptions[route.partition] = _Subscription(
            partition=route.partition,
            generation=generation,
            route=route,
            client=client,
            pubsub=pubsub,
            pattern=pattern,
        )

    def drain(self) -> list[EventRecord]:
        """Read queued pub/sub messages and record them into the inboxes.

        A sweep with no records stops; a productive sweep repeats to catch
        notifications queued while earlier subscribers were drained.
        """
        produced: list[EventRecord] = []
        for _ in range(128):
            swept = 0
            for subscription in tuple(self._subscriptions.values()):
                while True:
                    message = subscription.pubsub.get_message(
                        ignore_subscribe_messages=True, timeout=self.message_timeout
                    )
                    if message is None:
                        break
                    record = self._ingest(subscription, message)
                    if record is not None:
                        produced.append(record)
                        swept += 1
            if swept == 0:
                break
        return produced

    def _ingest(self, subscription: _Subscription, message: Mapping[str, Any]) -> EventRecord | None:
        message_type = message.get("type")
        if message_type not in ("message", "pmessage"):
            return None
        channel = message["channel"]
        data = message["data"]
        published_db, key = parse_keyspace_channel(channel)
        event = data if isinstance(data, bytes) else str(data).encode("utf-8")
        pattern = message.get("pattern")
        self._seq += 1
        record = EventRecord(
            seq=self._seq,
            partition=subscription.partition,
            generation=subscription.generation,
            db=published_db,
            channel=channel if isinstance(channel, bytes) else channel.encode("utf-8"),
            key=key,
            event=event,
            pattern=pattern if isinstance(pattern, bytes) else None,
            command_id=self._current_command_id,
        )
        self.events.append(record)
        self._inboxes[subscription.partition].offer(record)
        return record

    def checkpoint(self) -> int:
        """Global event sequence cursor, the event-start marker."""
        return self._seq

    def events_since(self, seq: int) -> list[EventRecord]:
        return [record for record in self.events if record.seq > seq]

    @contextmanager
    def command_span(self, label: str, command_id: str | None = None) -> Iterator[CommandSpan]:
        """Mark the event start before a command batch and tag its notifications.

        On exit the view drains subscribers; start_seq is the cursor before the
        batch and event_seqs are exactly the sequences the batch produced.
        """
        slug = re.sub(r"[^a-z0-9]+", "-", label.lower()).strip("-")
        cid = command_id or f"cmd-{len(self.command_log) + 1:03d}-{slug}"
        span = CommandSpan(command_id=cid, label=label, start_seq=self._seq)
        previous = self._current_command_id
        self._current_command_id = cid
        try:
            yield span
        finally:
            self.drain()
            span.end_seq = self._seq
            span.event_seqs = [record.seq for record in self.events if record.command_id == cid]
            self._current_command_id = previous
            self.command_log.append(span)

    def writer(self, partition: str) -> PartitionWriter:
        """Cached write accessor for a partition active DB."""
        if partition not in self._writers:
            self._writers[partition] = PartitionWriter(self, self.route_for(partition))
        return self._writers[partition]

    def inbox(self, partition: str) -> PartitionInbox:
        return self._inboxes[partition]

    def records_for(self, partition: str) -> list[EventRecord]:
        return list(self._inboxes[partition].records)

    def take_inbox(self, partition: str) -> list[EventRecord]:
        return self._inboxes[partition].take_all()

    def reconfigure(
        self,
        routes: Sequence[RouteSpec] | Mapping[str, int],
        *,
        notify_flags: str | None = None,
    ) -> ReconfigureResult:
        """Apply a new partition-to-DB routing generation.

        The previous inboxes are retained under legacy_queues and returned so
        tests can prove the old queue survived and kept its attribution.
        Subscriptions and writers are rebuilt for the new routing; later events
        go to the new queues and recipients.
        """
        previous_generation = self.generation
        retained = dict(self._inboxes)
        self.legacy_queues[previous_generation] = retained

        for subscription in self._subscriptions.values():
            try:
                subscription.pubsub.close()
                subscription.client.close()
            except Exception:  # noqa: BLE001 - teardown must never mask reconfig
                pass
        for writer in self._writers.values():
            try:
                writer.close()
            except Exception:  # noqa: BLE001 - teardown must never mask reconfig
                pass
        self._subscriptions.clear()
        self._writers.clear()
        self._inboxes.clear()
        self._routes.clear()

        self.generation += 1
        if notify_flags is not None:
            self.notify_flags = notify_flags
            self._config_client.config_set("notify-keyspace-events", notify_flags)
        for route in normalize_routes(routes):
            self._install_route(route, generation=self.generation)
        self.drain()

        return ReconfigureResult(
            previous_generation=previous_generation,
            generation=self.generation,
            retained_queues=retained,
        )

    def close(self) -> None:
        for subscription in self._subscriptions.values():
            try:
                subscription.pubsub.close()
                subscription.client.close()
            except Exception:  # noqa: BLE001 - best-effort teardown
                pass
        for writer in self._writers.values():
            try:
                writer.close()
            except Exception:  # noqa: BLE001 - best-effort teardown
                pass
        try:
            self._config_client.close()
        except Exception:  # noqa: BLE001 - best-effort teardown
            pass
        self._subscriptions.clear()
        self._writers.clear()

    def __enter__(self) -> OfflinePartitionView:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()
