"""Explicit, dependency-aware registration of short-lived request resources.

A ResourceRegistry is owned by each AppContext and exposed as the
flask.resources proxy while a request is active. Views and helpers across
any number of blueprint layers register the resources they borrow (file
handles, index connections, cursors, locks, ...) together with the other
resources they depend on.

When the request context is popped, ResourceRegistry.close_all releases the
resources in a dependency-safe order computed from the dynamic registration
graph. An edge from a resource to one of its dependencies means that the
resource must be closed first (for example a borrowed file is returned before
the index connection it used is closed). The runtime registration sequence is
kept as the stable tie-break, and cyclic or missing dependencies are reported
instead of producing an unsafe order.

The traditional Flask.teardown_request hooks are unaffected and continue to
run with their existing scope and reverse-registration order.
"""

from __future__ import annotations

import heapq
import typing as t
from dataclasses import dataclass

from .globals import _cv_app

if t.TYPE_CHECKING:
    from .ctx import AppContext  # noqa: F401

__all__ = [
    "ResourceCycleError",
    "ResourceDependencyError",
    "ResourceEntry",
    "ResourceRegistrationError",
    "ResourceRegistry",
    "ResourceRegistryError",
    "register_resource",
]

#: A zero-argument callable that releases a resource.
ResourceCloseCallable = t.Callable[[], t.Any]

#: Anything that identifies a registered dependency: its key string, a
#: ResourceEntry, or the original registered resource object.
ResourceDependency = t.Any


class ResourceRegistryError(RuntimeError):
    """Base class for errors raised by ResourceRegistry."""


class ResourceRegistrationError(ResourceRegistryError):
    """A resource could not be registered, for example due to a duplicate
    name or a missing close method.
    """


class ResourceDependencyError(ResourceRegistryError):
    """A resource declares a dependency on a resource that was never
    registered in the same registry.
    """


class ResourceCycleError(ResourceRegistryError):
    """The dependency graph contains a cycle, so no valid close order exists."""

    #: The keys forming the cycle, with the first key repeated at the end.
    cycle: tuple[str, ...]

    def __init__(self, cycle: t.Sequence[str]) -> None:
        self.cycle = tuple(cycle)
        cycle_text = " -> ".join(self.cycle)
        super().__init__(
            "Cyclic resource dependency detected while ordering cleanup: "
            f"{cycle_text}. Every resource in the cycle depends on another "
            "resource that would still need to be open, so they cannot be "
            "released in a valid order."
        )


@dataclass
class ResourceEntry:
    """A single resource registered with a ResourceRegistry."""

    #: Unique key used by dependency declarations.
    key: str

    #: Zero-based position in the dynamic registration sequence.
    seq: int

    #: The callable that releases the resource.
    close: ResourceCloseCallable

    #: Keys of resources that must remain open until this entry is closed.
    depends_on: tuple[str, ...]

    #: The original resource object, if registration used one.
    resource: t.Any = None

    #: Whether the close call completed successfully.
    closed: bool = False


class ResourceRegistry:
    """A per-request collection of short-lived resources with explicit
    dependencies and an ordered shutdown strategy.

    A new registry is created for every AppContext; the flask.resources proxy
    resolves to the registry of the active context. Registrations are recorded
    in the order they happen at runtime, which may span the app and nested
    blueprint layers.

    The close order is a stable topological order of the graph with edges
    'entry -> dependency' (the entry closes before its dependency). When
    several entries are ready at the same time, the one registered earlier is
    closed first, preserving the dynamic registration sequence wherever
    dependencies do not impose an order.

    All close callables are attempted even if one raises. Errors are grouped
    into an ExceptionGroup after the remaining resources have been closed,
    matching Flask's robust teardown behavior.
    """

    def __init__(self) -> None:
        self._entries: dict[str, ResourceEntry] = {}
        self._seq = 0
        self._objects: dict[int, str] = {}
        self._history: list[str] = []

    def __len__(self) -> int:
        return len(self._entries)

    def __contains__(self, key: object) -> bool:
        return key in self._entries

    @property
    def keys(self) -> list[str]:
        """Registered resource keys in dynamic registration order."""
        return [entry.key for entry in self._entries.values()]

    @property
    def history(self) -> list[str]:
        """Keys of resources whose close call succeeded, in actual close
        order. This records who was actually closed by this registry.
        """
        return list(self._history)

    def get(self, key: str) -> ResourceEntry:
        """Return the ResourceEntry for the given key.

        Raises KeyError if no resource with that key is registered.
        """
        return self._entries[key]

    def register(
        self,
        resource: t.Any = None,
        close: ResourceCloseCallable | None = None,
        *,
        name: str | None = None,
        depends_on: ResourceDependency | t.Iterable[ResourceDependency] | None = None,
    ) -> str:
        """Register a resource to be released when the request exits.

        The resource can be given as a callable close function::

            registry.register(conn.close, name="index")

        or as an object with a close() method (or release() / context manager
        __exit__)::

            registry.register(file_handle, name="file", depends_on=["index"])

        Dependencies may be given as key strings, as the registered resource
        objects, or as ResourceEntry objects. Forward references to resources
        registered later are allowed; the graph is resolved when the close
        order is computed.

        :param resource: A resource object with a close method, or a zero
            argument callable that releases it.
        :param close: Explicit close callable. Takes precedence over any
            close method found on the resource object.
        :param name: Unique key for the resource. Defaults to the resource's
            name attribute, or an auto-generated resource-N key.
        :param depends_on: Resource keys (or objects) that must stay open
            until this resource is closed.
        :return: The key assigned to the registered resource.
        :raises ResourceRegistrationError: if the name is duplicate or no
            close callable can be found.
        """
        close_fn, target = self._resolve_close(resource, close)
        key = self._resolve_name(name, target)

        if key in self._entries:
            raise ResourceRegistrationError(
                f"A resource named {key!r} is already registered. Resource "
                "names must be unique within a request registry; use distinct "
                "names for resources borrowed from different layers."
            )

        dependencies = self._resolve_dependencies(depends_on)
        entry = ResourceEntry(
            key=key,
            seq=self._seq,
            close=close_fn,
            depends_on=dependencies,
            resource=target,
        )
        self._seq += 1
        self._entries[key] = entry

        if target is not None:
            self._objects[id(target)] = key

        return key

    def shutdown_order(self) -> list[str]:
        """Compute the keys in the order resources should be closed.

        This is a stable topological sort: dependency edges force dependents
        first, and the dynamic registration sequence breaks ties.

        :raises ResourceDependencyError: if a dependency key is not registered.
        :raises ResourceCycleError: if the dependency graph contains a cycle.
        """
        entries = self._entries
        indegree = {key: 0 for key in entries}
        adjacency: dict[str, list[str]] = {key: [] for key in entries}

        for key, entry in entries.items():
            for dependency in entry.depends_on:
                if dependency not in entries:
                    raise ResourceDependencyError(
                        f"Resource {key!r} depends on resource "
                        f"{dependency!r}, which was not registered in this "
                        "request registry. Registered resources: "
                        f"{', '.join(entries) or '(none)'}."
                    )
                adjacency[key].append(dependency)
                indegree[dependency] += 1

        ready: list[tuple[int, str]] = [
            (entry.seq, key) for key, entry in entries.items() if indegree[key] == 0
        ]
        heapq.heapify(ready)

        order: list[str] = []

        while ready:
            _, key = heapq.heappop(ready)
            order.append(key)

            for dependency in adjacency[key]:
                indegree[dependency] -= 1

                if indegree[dependency] == 0:
                    heapq.heappush(ready, (entries[dependency].seq, dependency))

        if len(order) != len(entries):
            remaining = [key for key in entries if indegree[key] > 0]
            raise ResourceCycleError(self._find_cycle(adjacency, remaining))

        return order

    def close_all(self) -> list[str]:
        """Close all registered resources in shutdown_order.

        Each resource is closed at most once per successful call; entries
        whose close raised may be retried by a later call. Every close is
        attempted even if an earlier one fails. If any close raises, an
        ExceptionGroup with message 'Errors during resource cleanup'
        containing the exceptions is raised after all resources have been
        processed. The keys closed successfully in this call are returned and
        recorded in history.
        """
        order = self.shutdown_order()
        closed: list[str] = []
        errors: list[Exception] = []

        for key in order:
            entry = self._entries[key]

            if entry.closed:
                continue

            try:
                entry.close()
            except Exception as error:
                errors.append(error)
            else:
                entry.closed = True
                self._history.append(key)
                closed.append(key)

        if errors:
            raise ExceptionGroup("Errors during resource cleanup", errors)

        return closed

    def _resolve_close(
        self,
        resource: t.Any,
        close: ResourceCloseCallable | None,
    ) -> tuple[ResourceCloseCallable, t.Any]:
        if close is not None:
            if not callable(close):
                raise ResourceRegistrationError(
                    "The 'close' argument must be callable."
                )

            return close, resource if resource is not None else None

        if callable(resource):
            return resource, None

        if resource is None:
            raise ResourceRegistrationError(
                "A resource object or a callable close function is required. "
                "Pass an object with a close()/release() method or a zero "
                "argument callable."
            )

        close_fn = getattr(resource, "close", None)

        if not callable(close_fn):
            close_fn = getattr(resource, "release", None)

        if not callable(close_fn):
            exit_method = getattr(resource, "__exit__", None)

            if callable(exit_method):

                def _close_context_manager() -> None:
                    exit_method(None, None, None)

                close_fn = _close_context_manager
            else:
                raise ResourceRegistrationError(
                    f"Resource {resource!r} does not provide a callable "
                    "close(), release(), or __exit__() method."
                )

        return close_fn, resource

    def _resolve_name(self, name: str | None, target: t.Any) -> str:
        if name is not None:
            if not isinstance(name, str) or not name:
                raise ResourceRegistrationError(
                    "Resource name must be a non-empty string."
                )

            return name

        attribute_name = getattr(target, "name", None) if target is not None else None

        if isinstance(attribute_name, str) and attribute_name:
            return attribute_name

        return f"resource-{self._seq + 1}"

    def _resolve_dependencies(
        self,
        depends_on: ResourceDependency | t.Iterable[ResourceDependency] | None,
    ) -> tuple[str, ...]:
        if depends_on is None:
            return ()

        if isinstance(depends_on, str) or not isinstance(depends_on, t.Iterable):
            items: tuple[ResourceDependency, ...] = (depends_on,)
        else:
            items = tuple(depends_on)

        resolved: list[str] = []

        for dependency in items:
            if isinstance(dependency, ResourceEntry):
                key = dependency.key
            elif isinstance(dependency, str):
                key = dependency
            else:
                key = self._objects.get(id(dependency))

                if key is None:
                    dependency_name = getattr(dependency, "name", None)

                    if (
                        isinstance(dependency_name, str)
                        and dependency_name in self._entries
                    ):
                        key = dependency_name
                    else:
                        raise ResourceRegistrationError(
                            f"Dependency {dependency!r} is not a resource key "
                            "string, a ResourceEntry, or a registered resource "
                            "object."
                        )

            if key not in resolved:
                resolved.append(key)

        return tuple(resolved)

    def _find_cycle(
        self,
        adjacency: dict[str, list[str]],
        remaining: list[str],
    ) -> list[str]:
        """Walk the remaining graph to extract a representative cycle."""
        remaining_set = set(remaining)
        start = min(remaining, key=lambda key: self._entries[key].seq)
        path: list[str] = []
        positions: dict[str, int] = {}
        current = start

        while current not in positions:
            positions[current] = len(path)
            path.append(current)
            next_nodes = [
                dependency
                for dependency in adjacency[current]
                if dependency in remaining_set
            ]

            if not next_nodes:
                break

            current = min(next_nodes, key=lambda key: self._entries[key].seq)

        if current in positions:
            return [*path[positions[current] :], current]

        return [*path, current]


def register_resource(
    resource: t.Any = None,
    close: ResourceCloseCallable | None = None,
    *,
    name: str | None = None,
    depends_on: ResourceDependency | t.Iterable[ResourceDependency] | None = None,
) -> str:
    """Register a resource on the active request context's registry.

    This is a convenience wrapper around flask.resources.register(...). It
    must be called while an application context is active (typically inside a
    view or a helper called by one).

    See ResourceRegistry.register for the full argument description.
    """
    ctx: AppContext | None = _cv_app.get(None)

    if ctx is None:
        raise RuntimeError(
            "'register_resource' can only be used when an application context "
            "is active, such as inside a view function during a request."
        )

    return ctx.resources.register(
        resource,
        close,
        name=name,
        depends_on=depends_on,
    )
