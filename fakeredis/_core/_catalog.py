"""Versioned database-mapping catalogs for integration-test cache configurations.

A DatabaseCatalog keeps one or more mapping versions: each version maps Redis
logical database indices (SELECT numbers) to the Database objects that back them.
The active version's mapping is installed on the FakeServer, so ordinary SELECT
and every command keep working unchanged.

Switching versions is atomic: the new version's empty databases are built first,
and only then is the server mapping replaced. If building the new databases fails,
the previous mapping stays active and the failure is reported through the
observation points.

Connections hold a direct reference to their resolved Database; a connection that
has an open MULTI transaction additionally pins the catalog version it adopted at
MULTI time, so EXEC always finishes against the old logical database even when the
catalog was switched in between.
"""

from __future__ import annotations

import threading
import time
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any, Callable, Hashable, Mapping

from fakeredis._core._database import Database

__all__ = [
    "CATALOG_SELECT",
    "CATALOG_SWITCH_FAILED",
    "CATALOG_SWITCHED",
    "CATALOG_TRANSACTION_BOUND",
    "CatalogEvent",
    "CatalogEventRecorder",
    "CatalogObserver",
    "CatalogVersion",
    "DatabaseCatalog",
    "Catalog",
]

# A mapping version was activated on the server.
CATALOG_SWITCHED = "catalog.switched"
# Activating a version failed while creating its empty databases; the old mapping was kept.
CATALOG_SWITCH_FAILED = "catalog.switch_failed"
# An open MULTI transaction pinned the catalog version active when MULTI was processed.
CATALOG_TRANSACTION_BOUND = "catalog.transaction_bound"
# A connection ran an ordinary SELECT against the active mapping.
CATALOG_SELECT = "catalog.select"

# Builds an empty database for a catalog version. Receives the server lock (or a local
# lock when the catalog has no server) and may raise to simulate empty-database creation failure.
# The lock argument is threading.Lock-compatible (threading.Lock() / threading.RLock()).
DatabaseFactory = Callable[..., Database]


def _normalize_indices(
    indices: tuple[int, ...] | list[int] | range | int | None,
    default: tuple[int, ...],
) -> tuple[int, ...]:
    """Accept a single index like 0 or an iterable of indices."""
    if indices is None:
        return default
    if isinstance(indices, int):
        return (indices,)
    return tuple(int(index) for index in indices)


@dataclass(frozen=True)
class CatalogVersion:
    """One database mapping: a version label and its index -> Database map."""

    version: Hashable
    databases: dict[int, Database]
    created_at: float
    metadata: dict[str, Any] = field(default_factory=dict)

    def get(self, index: int) -> Database:
        return self.databases[int(index)]


@dataclass(frozen=True)
class CatalogEvent:
    """An observation point emitted by a DatabaseCatalog.

    error is set for CATALOG_SWITCH_FAILED events; version is the target version of a
    switch or the pinned/selected version for transaction/SELECT events.
    """

    kind: str
    catalog: DatabaseCatalog | None
    timestamp: float
    old_version: Hashable | None = None
    version: Hashable | None = None
    index: int | None = None
    client_id: int | None = None
    socket_id: int | None = None
    error: BaseException | None = None
    message: str = ""


class CatalogObserver:
    """Base class for catalog observers; override the hooks you care about.

    Observers may also be plain callables taking a CatalogEvent, or any object with
    an on_catalog_event(event) method.
    """

    def on_catalog_event(self, event: CatalogEvent) -> None:
        handler = {
            CATALOG_SWITCHED: self.on_switch,
            CATALOG_SWITCH_FAILED: self.on_switch_failed,
            CATALOG_TRANSACTION_BOUND: self.on_transaction_bound,
            CATALOG_SELECT: self.on_select,
        }.get(event.kind)
        if handler is not None:
            handler(event)

    def on_switch(self, event: CatalogEvent) -> None:
        """Called after a mapping version was successfully activated."""

    def on_switch_failed(self, event: CatalogEvent) -> None:
        """Called when activating a version failed; the old mapping remains active."""

    def on_transaction_bound(self, event: CatalogEvent) -> None:
        """Called when an open MULTI transaction pins a catalog version."""

    def on_select(self, event: CatalogEvent) -> None:
        """Called when a connection issues SELECT against the active mapping."""


class CatalogEventRecorder(CatalogObserver):
    """Observer that keeps every event in its events list for test assertions."""

    def __init__(self) -> None:
        self.events: list[CatalogEvent] = []

    def on_catalog_event(self, event: CatalogEvent) -> None:
        self.events.append(event)
        super().on_catalog_event(event)

    def of_kind(self, kind: str) -> list[CatalogEvent]:
        return [event for event in self.events if event.kind == kind]

    @property
    def switches(self) -> list[CatalogEvent]:
        return self.of_kind(CATALOG_SWITCHED)

    @property
    def failures(self) -> list[CatalogEvent]:
        return self.of_kind(CATALOG_SWITCH_FAILED)

    @property
    def transaction_binds(self) -> list[CatalogEvent]:
        return self.of_kind(CATALOG_TRANSACTION_BOUND)


class DatabaseCatalog:
    """Selectable, versioned database mappings with observation points.

    Typical integration-test flow:

        server = FakeServer()
        catalog = DatabaseCatalog(server)
        catalog.register("v1", indices=(0,))
        catalog.register("v2", indices=(0,))
        catalog.switch("v1")
        old_client = FakeRedis(server=server)
        old_client.set("cache-key", "old-value")
        # open a MULTI transaction on old_client and keep it open
        catalog.switch("v2")
        new_client = FakeRedis(server=server)
        new_client.set("cache-key", "new-value")
        assert new_client.get("cache-key") == b"new-value"
        # EXEC the old transaction -> its GET still reads the v1 database

    :param server: The FakeServer whose dbs mapping the active version installs into.
        When omitted the catalog keeps standalone mappings.
    :param database_factory: Builds each empty Database; defaults to Database(lock).
        A factory that raises simulates a failed new-database creation.
    :param indices: Logical SELECT indices pre-created for auto-built versions
        (Redis allows 0..15).
    :param observers: Callables, CatalogObserver instances or objects with
        on_catalog_event to attach immediately.
    :param default_version: Label of the initial version created and activated.
    """

    def __init__(
        self,
        server: Any | None = None,
        *,
        database_factory: DatabaseFactory | None = None,
        indices: tuple[int, ...] | list[int] | range = range(16),
        observers: tuple[Any, ...] | list[Any] = (),
        default_version: Hashable = "default",
    ) -> None:
        self._server: Any | None = server
        self._database_factory: DatabaseFactory = database_factory or self._default_database_factory
        self._indices: tuple[int, ...] = _normalize_indices(indices, tuple(range(16)))
        self._versions: dict[Hashable, CatalogVersion] = {}
        self._active: Hashable | None = None
        self._observers: list[Any] = []
        self.events: list[CatalogEvent] = []
        self._fallback_lock = threading.Lock()
        for observer in observers:
            self.add_observer(observer)
        self.register(default_version)
        self.activate(default_version, emit=False)
        if server is not None and hasattr(server, "attach_catalog"):
            server.attach_catalog(self)
        elif server is not None:
            self._install_mapping()

    @staticmethod
    def _default_database_factory(lock: threading.Lock | None) -> Database:
        return Database(lock)

    @property
    def server(self) -> Any | None:
        return self._server

    @property
    def active_version(self) -> Hashable | None:
        """Label of the mapping version currently installed on the server."""
        return self._active

    @property
    def active(self) -> CatalogVersion | None:
        """The active CatalogVersion."""
        return self._versions.get(self._active) if self._active is not None else None

    @property
    def databases(self) -> dict[int, Database]:
        """The active version's index -> Database mapping."""
        active = self.active
        if active is None:
            raise RuntimeError("DatabaseCatalog has no active version")
        return active.databases

    def attach(self, server: Any) -> DatabaseCatalog:
        """Bind the catalog to a FakeServer and install the active mapping."""
        self._server = server
        # Databases built before the catalog knew its server used a private lock. Rebind
        # their blocking condition to the server lock so condition waits release the same
        # lock command dispatch holds (the classic FakeServer.dbs defaultdict does this).
        for version in self._versions.values():
            for database in version.databases.values():
                database.condition = threading.Condition(server.lock)
        self._install_mapping()
        return self

    def add_observer(self, observer: Any) -> Callable[[], None]:
        """Attach an event listener and return a removable handle."""
        self._observers.append(observer)

        def remove() -> None:
            try:
                self._observers.remove(observer)
            except ValueError:
                pass

        return remove

    def remove_observer(self, observer: Any) -> None:
        try:
            self._observers.remove(observer)
        except ValueError:
            pass

    def subscribe(self, callback: Callable[[CatalogEvent], None]) -> Callable[[], None]:
        """Subscribe a plain callback to catalog events; returns an unsubscribe handle."""
        return self.add_observer(callback)

    def get_version(self, version: Hashable) -> CatalogVersion:
        try:
            return self._versions[version]
        except KeyError:
            raise KeyError(f"Unknown catalog version: {version!r}") from None

    def versions(self) -> tuple[Hashable, ...]:
        return tuple(self._versions)

    def get_database(self, index: int, version: Hashable | None = None) -> Database:
        """Resolve index in version (default: the active version)."""
        label = self._active if version is None else version
        return self.get_version(label).get(index)

    def register(
        self,
        version: Hashable,
        databases: Mapping[int, Database] | None = None,
        *,
        indices: tuple[int, ...] | list[int] | range | None = None,
        database_factory: DatabaseFactory | None = None,
        metadata: Mapping[str, Any] | None = None,
        replace: bool = False,
    ) -> CatalogVersion:
        """Register a mapping version.

        Pass databases for an explicit index -> Database map, or let the catalog build
        empty databases for indices. Building is fully local: a factory failure leaves
        existing versions and the active mapping untouched.
        """
        if version in self._versions and not replace:
            raise ValueError(f"Catalog version {version!r} is already registered")
        if databases is not None:
            mapping = {int(index): db for index, db in databases.items()}
            factory = self._database_factory
        else:
            chosen_indices = self._indices if indices is None else _normalize_indices(indices, self._indices)
            factory = self._database_factory if database_factory is None else database_factory
            mapping = self._build_databases(chosen_indices, factory)
        # Behave like FakeServer's classic defaultdict: a SELECT/MOVE/COPY/SWAPDB to an
        # index not pre-created for this version lazily materializes an empty Database.
        mapping = defaultdict(lambda: factory(self._current_lock()), mapping)
        record = CatalogVersion(
            version=version,
            databases=mapping,
            created_at=time.time(),
            metadata=dict(metadata or {}),
        )
        self._versions[version] = record
        return record

    def switch(self, version: Hashable, *, create_if_missing: bool = True) -> CatalogVersion:
        """Activate version.

        A missing version is built as empty databases first. If that creation fails, a
        CATALOG_SWITCH_FAILED event is emitted and the error is re-raised with the
        previous mapping still active.
        """
        if version not in self._versions:
            if not create_if_missing:
                raise KeyError(f"Unknown catalog version: {version!r}")
            try:
                self.register(version)
            except Exception as exc:
                self._emit(
                    CatalogEvent(
                        kind=CATALOG_SWITCH_FAILED,
                        catalog=self,
                        timestamp=time.time(),
                        old_version=self._active,
                        version=version,
                        error=exc,
                        message=f"Failed to create empty databases for catalog version {version!r}: {exc}",
                    )
                )
                raise
        return self.activate(version)

    def activate(self, version: Hashable, *, emit: bool = True) -> CatalogVersion:
        """Install an already-registered version as the server's active mapping."""
        record = self.get_version(version)
        old_version = self._active
        lock = getattr(self._server, "lock", None) if self._server is not None else None
        if lock is not None:
            with lock:
                self._active = version
                self._install_mapping()
        else:
            self._active = version
            self._install_mapping()
        if emit:
            self._emit(
                CatalogEvent(
                    kind=CATALOG_SWITCHED,
                    catalog=self,
                    timestamp=time.time(),
                    old_version=old_version,
                    version=version,
                    message=f"Catalog mapping switched from {old_version!r} to {version!r}",
                )
            )
        return record

    def note_select(self, socket: Any, index: int) -> None:
        """Observation point for an ordinary SELECT on a catalog-backed connection."""
        self._emit(self._connection_event(CATALOG_SELECT, socket, index=index, version=self._active))

    def note_transaction_bound(self, socket: Any, version: Hashable | None) -> None:
        """Observation point for a MULTI transaction pinning a catalog version."""
        self._emit(self._connection_event(CATALOG_TRANSACTION_BOUND, socket, version=version))

    def _build_databases(self, indices: tuple[int, ...], factory: DatabaseFactory) -> dict[int, Database]:
        lock = self._current_lock()
        return {index: factory(lock) for index in indices}

    def _current_lock(self) -> threading.Lock | None:
        if self._server is None:
            return self._fallback_lock
        return getattr(self._server, "lock", self._fallback_lock)

    def _install_mapping(self) -> None:
        if self._server is None or self._active is None:
            return
        record = self._versions[self._active]
        self._server.dbs = record.databases

    def _connection_event(
        self,
        kind: str,
        socket: Any,
        *,
        index: int | None = None,
        version: Hashable | None,
    ) -> CatalogEvent:
        client_info = getattr(socket, "_client_info", None)
        if client_info is None:
            client_id = None
        elif hasattr(client_info, "get"):
            client_id = client_info.get("id")
        else:
            client_id = getattr(client_info, "id", None)
        return CatalogEvent(
            kind=kind,
            catalog=self,
            timestamp=time.time(),
            version=version,
            index=index,
            client_id=client_id,
            socket_id=id(socket),
        )

    def _emit(self, event: CatalogEvent) -> None:
        self.events.append(event)
        for observer in list(self._observers):
            if callable(observer):
                observer(event)
            else:
                handler = getattr(observer, "on_catalog_event", None)
                if callable(handler):
                    handler(event)


# Short alias for the versioned database-mapping catalog.
Catalog = DatabaseCatalog
