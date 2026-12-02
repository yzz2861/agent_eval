# Copyright Amethyst Reese
# Licensed under the MIT license

"""
Capability-aware leasing for preconfigured aiosqlite connections.

Some deployments hand out connections that already have application-specific
SQL functions installed.  ``ConnectionSelector`` keeps those connections in
one small local pool, verifies the functions that each connection really
registered, and only lends a connection when it satisfies the capabilities
required by the caller.
"""

import asyncio
import inspect
import logging
from dataclasses import dataclass, field
from typing import (
    Any,
    Awaitable,
    Callable,
    Dict,
    FrozenSet,
    List,
    Mapping,
    Optional,
    Sequence,
    Tuple,
    Union,
)

from .core import Connection

__all__ = [
    "Capability",
    "CapabilityError",
    "CapabilityNotAvailable",
    "CapabilityPool",
    "CapabilitySelector",
    "ConnectionLease",
    "ConnectionPool",
    "ConnectionSelector",
    "FunctionSpec",
    "Lease",
    "LeaseCleanupError",
    "LeaseTimeout",
    "SelectorClosed",
]

LOG = logging.getLogger("aiosqlite")

_MISSING = object()


class CapabilityError(RuntimeError):
    """Base class for selector errors."""


class CapabilityNotAvailable(CapabilityError):
    """No registered connection can currently satisfy the request."""


class SelectorClosed(CapabilityError):
    """The selector has been closed and can no longer hand out connections."""


class LeaseTimeout(CapabilityError, asyncio.TimeoutError):
    """Timed out while waiting for a matching connection."""


class LeaseCleanupError(CapabilityError):
    """One or more cleanup statements failed when a lease ended."""

    def __init__(self, label: str, errors: Sequence[Tuple[str, BaseException]]):
        self.label = label
        self.errors = tuple(errors)
        detail = "; ".join(f"{sql!r}: {exc}" for sql, exc in self.errors)
        super().__init__(f"cleanup failed for {label!r}: {detail}")


@dataclass(frozen=True)
class FunctionSpec:
    """A SQL function that must be registered on a candidate connection."""

    name: str
    arity: Optional[int] = None


CleanupItem = Tuple[str, Any]
Verifier = Callable[[Connection], Union[bool, Awaitable[bool]]]


def _as_functions(value: Any) -> Tuple[Any, ...]:
    if value is None:
        return ()
    if isinstance(value, (FunctionSpec, Mapping)):
        return (value,)
    if isinstance(value, str):
        return (value,)
    if isinstance(value, (tuple, list)):
        if len(value) == 2 and isinstance(value[0], str) and isinstance(value[1], int):
            return (value,)
        return tuple(value)
    return (value,)


def _as_function(value: Any) -> FunctionSpec:
    if isinstance(value, FunctionSpec):
        return value
    if isinstance(value, str):
        return FunctionSpec(value)
    if isinstance(value, Mapping):
        try:
            name = value["name"]
        except KeyError:  # pragma: no cover - defensive
            raise ValueError("function mapping requires a 'name' entry") from None
        return FunctionSpec(str(name), value.get("arity", value.get("narg")))
    if isinstance(value, (tuple, list)) and value:
        return FunctionSpec(str(value[0]), value[1] if len(value) > 1 else None)
    raise TypeError(f"unsupported function specification: {value!r}")


def _as_parameters(value: Any) -> Any:
    if value is None:
        return ()
    if isinstance(value, Mapping):
        return value
    if isinstance(value, tuple):
        return value
    if isinstance(value, list):
        return tuple(value)
    return (value,)


def _as_cleanup(value: Any) -> Tuple[Any, ...]:
    if value is None:
        return ()
    if isinstance(value, str):
        return (value,)
    if (
        isinstance(value, tuple)
        and len(value) == 2
        and isinstance(value[0], str)
        and (value[1] is None or isinstance(value[1], (tuple, list, dict)))
    ):
        return (value,)
    return tuple(value)


@dataclass(frozen=True)
class Capability:
    """A named capability and the checks used to verify it.

    ``functions`` names the SQL functions that must appear in SQLite's
    ``function_list`` pragma.  ``probe`` is an optional query that exercises the
    capability (and may check an ``expected`` result).  ``verifier`` offers a
    custom final check for deployments that need more than a SQL probe.
    """

    name: str
    functions: Tuple[FunctionSpec, ...] = ()
    probe: Optional[str] = None
    parameters: Any = ()
    expected: Any = _MISSING
    cleanup: Tuple[Any, ...] = ()
    verifier: Optional[Verifier] = None

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "functions",
            tuple(_as_function(fn) for fn in _as_functions(self.functions)),
        )
        object.__setattr__(self, "parameters", _as_parameters(self.parameters))
        object.__setattr__(self, "cleanup", _as_cleanup(self.cleanup))


def _capability_from_spec(name: str, spec: Any) -> Capability:
    if isinstance(spec, Capability):
        if spec.name == name:
            return spec
        return Capability(
            name=name,
            functions=spec.functions,
            probe=spec.probe,
            parameters=spec.parameters,
            expected=spec.expected,
            cleanup=spec.cleanup,
            verifier=spec.verifier,
        )
    if isinstance(spec, str):
        return Capability(name=name, probe=spec)
    if isinstance(spec, FunctionSpec):
        return Capability(name=name, functions=(spec,))
    if isinstance(spec, (list, tuple)):
        return Capability(name=name, functions=tuple(spec))
    if callable(spec) and not isinstance(spec, Mapping):
        return Capability(name=name, verifier=spec)
    if isinstance(spec, Mapping):
        functions = spec.get("functions", spec.get("function", ()))
        probe = spec.get("probe", spec.get("sql"))
        parameters = spec.get("parameters", spec.get("params", ()))
        expected = spec.get("expected", _MISSING)
        cleanup = spec.get("cleanup", ())
        verifier = spec.get("verify", spec.get("verifier", spec.get("check")))
        return Capability(
            name=name,
            functions=functions,
            probe=probe,
            parameters=parameters,
            expected=expected,
            cleanup=cleanup,
            verifier=verifier,
        )
    raise TypeError(f"unsupported capability specification for {name!r}: {spec!r}")


@dataclass
class _Registration:
    connection: Connection
    label: str
    claimed: Dict[str, Capability]
    verified: Dict[str, Capability] = field(default_factory=dict)
    errors: Dict[str, str] = field(default_factory=dict)
    leased: bool = False
    retired: bool = False
    needs_verify: bool = True
    last_used: int = 0
    closed: bool = False


async def _fetchall(connection: Connection, sql: str, parameters: Any) -> Any:
    cursor = await connection.execute(sql, parameters)
    try:
        return await cursor.fetchall()
    finally:
        await cursor.close()


def _matches(rows: Sequence[Any], expected: Any) -> bool:
    if expected is _MISSING:
        return True
    if callable(expected):
        return bool(expected(rows))
    if not rows:
        return False
    row = rows[0]
    actual = row[0] if len(row) == 1 else tuple(row)
    if isinstance(expected, (tuple, list)):
        expected_value = tuple(expected)
        if len(row) == 1 and expected_value == tuple(row):
            return True
        return actual == expected_value
    return actual == expected


class ConnectionSelector:
    """A small async pool that lends connections by verified capability.

    Verification is lazy: the first lease checks every idle connection.  Use
    ``await ConnectionSelector.create(...)`` or ``await refresh()`` to verify
    eagerly.  A selector is intended for use from a single event loop.
    """

    def __init__(
        self,
        connections: Any = None,
        *,
        capabilities: Optional[Mapping[str, Any]] = None,
        close_connections: bool = True,
    ) -> None:
        self._registrations: List[_Registration] = []
        self._by_connection: Dict[Connection, _Registration] = {}
        self._definitions: Dict[str, Capability] = {}
        self._loop: Optional[asyncio.AbstractEventLoop] = None
        self._condition: Optional[asyncio.Condition] = None
        self._verify_lock: Optional[asyncio.Lock] = None
        self._close_lock: Optional[asyncio.Lock] = None
        self._close_connections = close_connections
        self._closed = False
        self._counter = 0

        if connections is not None:
            self._load_connections(connections)
        for capability_name, spec in (capabilities or {}).items():
            self.define(str(capability_name), spec)

    def _primitives(
        self,
    ) -> Tuple[asyncio.Condition, asyncio.Lock, asyncio.Lock]:
        loop = asyncio.get_running_loop()
        if self._loop is None:
            self._loop = loop
            self._condition = asyncio.Condition()
            self._verify_lock = asyncio.Lock()
            self._close_lock = asyncio.Lock()
        elif self._loop is not loop:
            raise RuntimeError(
                "ConnectionSelector cannot be shared between event loops"
            )

        assert self._condition is not None
        assert self._verify_lock is not None
        assert self._close_lock is not None
        return self._condition, self._verify_lock, self._close_lock

    @classmethod
    async def create(
        cls,
        connections: Any = None,
        *,
        capabilities: Optional[Mapping[str, Any]] = None,
        close_connections: bool = True,
    ) -> "ConnectionSelector":
        """Build a selector and verify every registered connection up front."""

        selector = cls(
            connections,
            capabilities=capabilities,
            close_connections=close_connections,
        )
        await selector.refresh()
        return selector

    def _load_connections(self, connections: Any) -> None:
        if hasattr(connections, "execute"):
            self.add(connections)
            return
        if isinstance(connections, Mapping):
            for connection, capabilities in connections.items():
                self.add(connection, capabilities)
            return
        for item in connections:
            if isinstance(item, Mapping) and "connection" in item:
                self.add(
                    item["connection"],
                    item.get("capabilities", item.get("capability", {})),
                    name=item.get("name"),
                )
            elif (
                isinstance(item, (tuple, list))
                and len(item) == 2
                and hasattr(item[0], "execute")
            ):
                self.add(item[0], item[1])
            else:
                self.add(item)

    def add(
        self,
        connection: Connection,
        capabilities: Optional[Mapping[str, Any]] = None,
        *,
        name: Optional[str] = None,
    ) -> None:
        """Register a connection and the capabilities it claims to provide."""

        if self._closed:
            raise SelectorClosed("selector is closed")
        if not hasattr(connection, "execute"):
            raise TypeError("connection must be an aiosqlite Connection")
        if connection in self._by_connection:
            raise ValueError("connection is already registered")

        label = name or f"conn-{len(self._registrations) + 1}"
        if any(registration.label == label for registration in self._registrations):
            raise ValueError(f"duplicate connection label: {label!r}")

        claimed: Dict[str, Capability] = {}
        for capability_name, spec in (capabilities or {}).items():
            claimed[str(capability_name)] = _capability_from_spec(
                str(capability_name), spec
            )

        registration = _Registration(
            connection=connection,
            label=label,
            claimed=claimed,
        )
        self._registrations.append(registration)
        self._by_connection[connection] = registration

    register = add
    add_connection = add

    def define(self, name: str, spec: Any) -> None:
        """Declare a capability to probe on every registered connection."""

        if self._closed:
            raise SelectorClosed("selector is closed")
        self._definitions[str(name)] = _capability_from_spec(str(name), spec)
        for registration in self._registrations:
            registration.needs_verify = True

    define_capability = define
    register_capability = define

    async def refresh(self) -> None:
        """Re-run all capability checks against idle connections."""

        if self._closed:
            raise SelectorClosed("selector is closed")
        condition, verify_lock, _ = self._primitives()
        async with verify_lock:
            for registration in list(self._registrations):
                if registration.retired:
                    continue
                registration.needs_verify = True
                if not registration.leased:
                    await self._verify(registration)
        async with condition:
            condition.notify_all()

    async def _ensure_verified(self) -> None:
        pending = [
            registration
            for registration in self._registrations
            if registration.needs_verify
            and not registration.leased
            and not registration.retired
        ]
        if not pending:
            return

        _, verify_lock, _ = self._primitives()
        async with verify_lock:
            for registration in list(self._registrations):
                if (
                    registration.needs_verify
                    and not registration.leased
                    and not registration.retired
                ):
                    await self._verify(registration)

    async def _verify(self, registration: _Registration) -> None:
        verified: Dict[str, Capability] = {}
        errors: Dict[str, str] = {}

        checks = dict(self._definitions)
        checks.update(registration.claimed)
        for name, capability in list(checks.items()):
            try:
                matched = await self._check_capability(
                    registration.connection, capability
                )
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                errors[name] = f"{type(exc).__name__}: {exc}"
                continue

            if matched:
                verified[name] = capability
            else:
                errors[name] = "capability check did not pass"

        registration.verified = verified
        registration.errors = errors
        registration.needs_verify = False

        for name, reason in errors.items():
            log = LOG.warning if name in registration.claimed else LOG.debug
            log(
                "connection %s does not provide capability %s: %s",
                registration.label,
                name,
                reason,
            )

    async def _check_capability(
        self, connection: Connection, capability: Capability
    ) -> bool:
        checked = False
        if capability.functions:
            registered = await self._function_list(connection)
            for function in capability.functions:
                arity = registered.get(function.name.casefold())
                if arity is None:
                    return False
                if function.arity is not None and arity not in (function.arity, -1):
                    return False
            checked = True

        if capability.verifier is not None:
            result = capability.verifier(connection)
            if inspect.isawaitable(result):
                result = await result
            if not result:
                return False
            checked = True

        if capability.probe is not None:
            rows = await _fetchall(connection, capability.probe, capability.parameters)
            return _matches(rows, capability.expected)

        return checked

    async def _function_list(self, connection: Connection) -> Dict[str, int]:
        rows = await _fetchall(connection, "PRAGMA function_list", ())
        functions: Dict[str, int] = {}
        for row in rows:
            name = str(row[0]).casefold()
            arity = row[4] if len(row) > 4 else -1
            functions[name] = int(arity) if arity is not None else -1
        return functions

    @staticmethod
    def _required(value: Any) -> FrozenSet[str]:
        if value is None:
            return frozenset()
        if isinstance(value, str):
            return frozenset((value,))
        return frozenset(str(item) for item in value)

    def lease(
        self,
        capability: Any = (),
        *,
        timeout: Optional[float] = None,
        cleanup: Any = (),
    ) -> "LeaseRequest":
        """Request a lease for one or more required capabilities."""

        return LeaseRequest(self, capability, timeout=timeout, cleanup=cleanup)

    acquire = lease
    borrow = lease

    async def _acquire(
        self,
        capability: Any,
        *,
        timeout: Optional[float],
        cleanup: Any,
    ) -> "ConnectionLease":
        required = self._required(capability)
        if self._closed:
            raise SelectorClosed("selector is closed")

        condition, _, _ = self._primitives()
        await self._ensure_verified()

        loop = asyncio.get_running_loop()
        deadline = None if timeout is None else loop.time() + max(timeout, 0.0)

        async with condition:
            while True:
                if self._closed:
                    raise SelectorClosed("selector is closed")

                registration = self._pick(required)
                if registration is not None:
                    items: List[Any] = []
                    for name in required:
                        items.extend(registration.verified[name].cleanup)
                    items.extend(_as_cleanup(cleanup))
                    return ConnectionLease(self, registration, required, items)

                self._raise_if_unavailable(required)

                if deadline is None:
                    await condition.wait()
                    continue

                remaining = deadline - loop.time()
                if remaining <= 0:
                    raise LeaseTimeout(
                        "timed out waiting for capabilities: "
                        + ", ".join(sorted(required))
                    )
                try:
                    await asyncio.wait_for(condition.wait(), remaining)
                except asyncio.TimeoutError:
                    raise LeaseTimeout(
                        "timed out waiting for capabilities: "
                        + ", ".join(sorted(required))
                    ) from None

    def _pick(self, required: FrozenSet[str]) -> Optional[_Registration]:
        eligible = [
            registration
            for registration in self._registrations
            if not registration.leased
            and not registration.retired
            and required.issubset(registration.verified)
        ]
        if not eligible:
            return None

        registration = min(eligible, key=lambda item: (item.last_used, item.label))
        registration.leased = True
        self._counter += 1
        registration.last_used = self._counter
        return registration

    def _raise_if_unavailable(self, required: FrozenSet[str]) -> None:
        active = [
            registration
            for registration in self._registrations
            if not registration.retired
        ]
        if not active:
            raise CapabilityNotAvailable("no connections are registered")

        claimed: Dict[str, str] = {}
        verified: Dict[str, str] = {}
        for registration in active:
            for name, reason in registration.errors.items():
                claimed[name] = reason
            for name in self._definitions:
                claimed.setdefault(name, "not verified")
            for name in registration.claimed:
                claimed.setdefault(name, "not verified")
            for name in registration.verified:
                verified[name] = registration.label

        missing = sorted(required - set(claimed))
        if missing:
            raise CapabilityNotAvailable(
                "no connection registers capabilities: " + ", ".join(missing)
            )

        if any(registration.needs_verify for registration in active):
            return

        failed = sorted(required - set(verified))
        if failed:
            detail = "; ".join(
                f"{name}: {claimed.get(name, 'unknown')}" for name in failed
            )
            raise CapabilityNotAvailable(
                "no connection passed capability verification: " + detail
            )

    async def _release(self, lease: "ConnectionLease") -> None:
        registration = lease._registration
        close_connection = False
        condition, _, _ = self._primitives()

        async with condition:
            registration.leased = False
            if self._closed:
                registration.retired = True
                close_connection = self._close_connections and not registration.closed
                registration.closed = close_connection
            condition.notify_all()

        if close_connection:
            await self._safe_close(registration)

    async def _safe_close(self, registration: _Registration) -> None:
        try:
            await registration.connection.close()
        except Exception:  # pragma: no cover - close races are environment specific
            LOG.exception("exception while closing connection %s", registration.label)

    async def query(
        self,
        required: Any,
        sql: Optional[str] = None,
        parameters: Any = (),
        *,
        capability: Any = None,
        cleanup: Any = (),
    ) -> Any:
        """Run a query on a connection that provides ``required`` capability.

        Both ``query("capability", sql)`` and ``query(sql, capability="capability")``
        forms are accepted.
        """

        if sql is None:
            if capability is None:
                raise TypeError("query() requires both SQL and a capability")
            sql = required
            required = capability
        elif capability is not None:
            raise TypeError("capability specified both positionally and by keyword")

        async with self.lease(required, cleanup=cleanup) as lease:
            return await lease.fetchall(sql, parameters)

    execute = query
    fetchall = query

    async def query_one(
        self,
        required: Any,
        sql: str,
        parameters: Any = (),
    ) -> Any:
        async with self.lease(required) as lease:
            return await lease.fetchone(sql, parameters)

    fetchone = query_one

    def available(self, capability: Any = ()) -> int:
        required = self._required(capability)
        return sum(
            1
            for registration in self._registrations
            if not registration.leased
            and not registration.retired
            and required.issubset(registration.verified)
        )

    @property
    def capabilities(self) -> Dict[str, FrozenSet[str]]:
        return {
            registration.label: frozenset(registration.verified)
            for registration in self._registrations
            if not registration.retired
        }

    def describe(self) -> List[Dict[str, Any]]:
        return [
            {
                "label": registration.label,
                "defined": tuple(sorted(self._definitions)),
                "claimed": tuple(sorted(registration.claimed)),
                "capabilities": tuple(sorted(registration.verified)),
                "errors": dict(registration.errors),
                "leased": registration.leased,
                "retired": registration.retired,
            }
            for registration in self._registrations
        ]

    @property
    def closed(self) -> bool:
        return self._closed

    def __len__(self) -> int:
        return sum(
            1 for registration in self._registrations if not registration.retired
        )

    async def close(self) -> None:
        """Close idle connections; leased ones are closed when returned."""

        condition, _, close_lock = self._primitives()
        async with close_lock:
            self._closed = True
            to_close: List[_Registration] = []
            async with condition:
                for registration in self._registrations:
                    if registration.retired or registration.leased:
                        if registration.leased:
                            registration.retired = True
                        continue
                    registration.retired = True
                    if self._close_connections and not registration.closed:
                        registration.closed = True
                        to_close.append(registration)
                condition.notify_all()

            for registration in to_close:
                await self._safe_close(registration)

    aclose = close

    async def __aenter__(self) -> "ConnectionSelector":
        return self

    async def __aexit__(self, exc_type, exc, tb) -> None:
        await self.close()


class ConnectionLease:
    """A borrowed connection with immutable ownership and per-lease cleanup."""

    def __init__(
        self,
        selector: ConnectionSelector,
        registration: _Registration,
        required: FrozenSet[str],
        cleanup: Sequence[Any],
    ) -> None:
        self._selector = selector
        self._registration = registration
        self.connection = registration.connection
        self.label = registration.label
        self.required = frozenset(required)
        self.capabilities = frozenset(registration.verified)
        self._cleanup: List[CleanupItem] = []
        for item in cleanup:
            if isinstance(item, str):
                self._cleanup.append((item, ()))
            else:
                sql, *rest = item
                self._cleanup.append((sql, _as_parameters(rest[0] if rest else ())))
        self._released = False
        self.cleanup_errors: Tuple[Tuple[str, BaseException], ...] = ()

    @property
    def active(self) -> bool:
        return not self._released

    def _ensure_active(self) -> None:
        if self._released:
            raise RuntimeError("connection lease has already been released")

    def add_cleanup(self, sql: str, parameters: Any = ()) -> "ConnectionLease":
        """Register cleanup SQL to run on this exact connection at lease end."""

        self._ensure_active()
        self._cleanup.append((sql, _as_parameters(parameters)))
        return self

    def execute(self, sql: str, parameters: Any = ()) -> Any:
        self._ensure_active()
        return self.connection.execute(sql, parameters)

    async def fetchall(self, sql: str, parameters: Any = ()) -> Any:
        self._ensure_active()
        cursor = await self.connection.execute(sql, parameters)
        try:
            return await cursor.fetchall()
        finally:
            await cursor.close()

    async def fetchone(self, sql: str, parameters: Any = ()) -> Any:
        self._ensure_active()
        cursor = await self.connection.execute(sql, parameters)
        try:
            return await cursor.fetchone()
        finally:
            await cursor.close()

    async def release(self) -> None:
        """Run cleanup on this lease's connection, then return it to the pool."""

        if self._released:
            return
        self._released = True

        errors: List[Tuple[str, BaseException]] = []
        try:
            for sql, parameters in reversed(self._cleanup):
                try:
                    cursor = await self.connection.execute(sql, parameters)
                    try:
                        await cursor.fetchall()
                    finally:
                        await cursor.close()
                except asyncio.CancelledError:
                    raise
                except Exception as exc:
                    errors.append((sql, exc))
                    LOG.warning(
                        "cleanup statement failed for connection %s: %s",
                        self.label,
                        exc,
                    )
        finally:
            self.cleanup_errors = tuple(errors)
            await self._selector._release(self)

        if errors:
            raise LeaseCleanupError(self.label, errors)

    aclose = release
    close = release

    async def __aenter__(self) -> "ConnectionLease":
        return self

    async def __aexit__(self, exc_type, exc, tb) -> None:
        try:
            await self.release()
        except LeaseCleanupError as cleanup_error:
            if exc_type is None:
                raise
            LOG.error(
                "lease cleanup failed while handling another exception: %s",
                cleanup_error,
            )

    def __repr__(self) -> str:
        return (
            f"{type(self).__name__}(label={self.label!r}, "
            f"capabilities={sorted(self.capabilities)!r})"
        )


class LeaseRequest:
    """Awaitable and async-context-manager wrapper returned by ``lease()``."""

    def __init__(
        self,
        selector: ConnectionSelector,
        capability: Any,
        *,
        timeout: Optional[float],
        cleanup: Any,
    ) -> None:
        self._selector = selector
        self._capability = capability
        self._timeout = timeout
        self._cleanup = cleanup
        self._lease: Optional[ConnectionLease] = None

    async def _acquire(self) -> ConnectionLease:
        if self._lease is not None and self._lease.active:
            return self._lease
        self._lease = None
        self._lease = await self._selector._acquire(
            self._capability,
            timeout=self._timeout,
            cleanup=self._cleanup,
        )
        return self._lease

    def __await__(self):
        return self._acquire().__await__()

    async def __aenter__(self) -> ConnectionLease:
        try:
            return await self._acquire()
        except BaseException:
            self._lease = None
            raise

    async def __aexit__(self, exc_type, exc, tb) -> None:
        if self._lease is not None:
            lease = self._lease
            self._lease = None
            try:
                await lease.release()
            except LeaseCleanupError as cleanup_error:
                if exc_type is None:
                    raise
                LOG.error(
                    "lease cleanup failed while handling another exception: %s",
                    cleanup_error,
                )


CapabilitySelector = ConnectionSelector
CapabilityPool = ConnectionSelector
ConnectionPool = ConnectionSelector
Lease = ConnectionLease
