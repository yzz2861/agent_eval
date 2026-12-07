from __future__ import annotations

import collections.abc as cabc
import contextvars
import inspect
import threading
import typing as t
from functools import update_wrapper
from types import TracebackType

from werkzeug.exceptions import HTTPException
from werkzeug.routing import MapAdapter

from . import typing as ft
from .globals import _cv_app
from .helpers import _CollectErrors
from .signals import appcontext_popped
from .signals import appcontext_pushed

if t.TYPE_CHECKING:
    import typing_extensions as te
    from _typeshed.wsgi import WSGIEnvironment

    from .app import Flask
    from .sessions import SessionMixin
    from .wrappers import Request


# a singleton sentinel value for parameter defaults
_sentinel = object()


class _AppCtxGlobals:
    """A plain object. Used as a namespace for storing data during an
    application context.

    Creating an app context automatically creates this object, which is
    made available as the :data:`.g` proxy.

    .. describe:: 'key' in g

        Check whether an attribute is present.

        .. versionadded:: 0.10

    .. describe:: iter(g)

        Return an iterator over the attribute names.

        .. versionadded:: 0.10
    """

    # Define attr methods to let mypy know this is a namespace object
    # that has arbitrary attributes.

    def __getattr__(self, name: str) -> t.Any:
        try:
            return self.__dict__[name]
        except KeyError:
            raise AttributeError(name) from None

    def __setattr__(self, name: str, value: t.Any) -> None:
        self.__dict__[name] = value

    def __delattr__(self, name: str) -> None:
        try:
            del self.__dict__[name]
        except KeyError:
            raise AttributeError(name) from None

    def get(self, name: str, default: t.Any | None = None) -> t.Any:
        """Get an attribute by name, or a default value. Like
        :meth:`dict.get`.

        :param name: Name of attribute to get.
        :param default: Value to return if the attribute is not present.

        .. versionadded:: 0.10
        """
        return self.__dict__.get(name, default)

    def pop(self, name: str, default: t.Any = _sentinel) -> t.Any:
        """Get and remove an attribute by name. Like :meth:`dict.pop`.

        :param name: Name of attribute to pop.
        :param default: Value to return if the attribute is not present,
            instead of raising a ``KeyError``.

        .. versionadded:: 0.11
        """
        if default is _sentinel:
            return self.__dict__.pop(name)
        else:
            return self.__dict__.pop(name, default)

    def setdefault(self, name: str, default: t.Any = None) -> t.Any:
        """Get the value of an attribute if it is present, otherwise
        set and return a default value. Like :meth:`dict.setdefault`.

        :param name: Name of attribute to get.
        :param default: Value to set and return if the attribute is not
            present.

        .. versionadded:: 0.11
        """
        return self.__dict__.setdefault(name, default)

    def __contains__(self, item: str) -> bool:
        return item in self.__dict__

    def __iter__(self) -> t.Iterator[str]:
        return iter(self.__dict__)

    def __repr__(self) -> str:
        ctx = _cv_app.get(None)
        if ctx is not None:
            return f"<flask.g of '{ctx.app.name}'>"
        return object.__repr__(self)


def after_this_request(
    f: ft.AfterRequestCallable[t.Any],
) -> ft.AfterRequestCallable[t.Any]:
    """Decorate a function to run after the current request. The behavior is the
    same as :meth:`.Flask.after_request`, except it only applies to the current
    request, rather than every request. Therefore, it must be used within a
    request context, rather than during setup.

    .. code-block:: python

        @app.route("/")
        def index():
            @after_this_request
            def add_header(response):
                response.headers["X-Foo"] = "Parachute"
                return response

            return "Hello, World!"

    .. versionadded:: 0.9
    """
    ctx = _cv_app.get(None)

    if ctx is None or not ctx.has_request:
        raise RuntimeError(
            "'after_this_request' can only be used when a request"
            " context is active, such as in a view function."
        )

    ctx._after_request_functions.append(f)
    return f


F = t.TypeVar("F", bound=t.Callable[..., t.Any])


def copy_current_request_context(f: F) -> F:
    """Decorate a function to run inside the current request context. This can
    be used when starting a background task, otherwise it will not see the app
    and request objects that were active in the parent.

    .. warning::

        Due to the following caveats, it is often safer (and simpler) to pass
        the data you need when starting the task, rather than using this and
        relying on the context objects.

    In order to avoid execution switching partially though reading data, either
    read the request body (access ``form``, ``json``, ``data``, etc) before
    starting the task, or use a lock. This can be an issue when using threading,
    but shouldn't be an issue when using greenlet/gevent or asyncio.

    If the task will access ``session``, be sure to do so in the parent as well
    so that the ``Vary: cookie`` header will be set. Modifying ``session`` in
    the task should be avoided, as it may execute after the response cookie has
    already been written.

    .. code-block:: python

        import gevent
        from flask import copy_current_request_context

        @app.route('/')
        def index():
            @copy_current_request_context
            def do_some_work():
                # do some work here, it can access flask.request or
                # flask.session like you would otherwise in the view function.
                ...
            gevent.spawn(do_some_work)
            return 'Regular response'

    .. versionadded:: 0.10
    """
    # Store the context that was active when the decorator was applied.
    original = _cv_app.get(None)

    if original is None:
        raise RuntimeError(
            "'copy_current_request_context' can only be used when a"
            " request context is active, such as in a view function."
        )

    def wrapper(*args: t.Any, **kwargs: t.Any) -> t.Any:
        # Copy the context before pushing, so each worker acts independently.
        with original.copy() as ctx:
            return ctx.app.ensure_sync(f)(*args, **kwargs)

    return update_wrapper(wrapper, f)  # type: ignore[return-value]


def has_request_context() -> bool:
    """Test if an app context is active and if it has request information.

    .. code-block:: python

        from flask import has_request_context, request

        if has_request_context():
            remote_addr = request.remote_addr

    If a request context is active, the :data:`.request` and :data:`.session`
    context proxies will available and ``True``, otherwise ``False``. You can
    use that to test the data you use, rather than using this function.

    .. code-block:: python

        from flask import request

        if request:
            remote_addr = request.remote_addr

    .. versionadded:: 0.7
    """
    return (ctx := _cv_app.get(None)) is not None and ctx.has_request


def has_app_context() -> bool:
    """Test if an app context is active. Unlike :func:`has_request_context`
    this can be true outside a request, such as in a CLI command.

    .. code-block:: python

        from flask import has_app_context, g

        if has_app_context():
            g.cached_data = ...

    If an app context is active, the :data:`.g` and :data:`.current_app` context
    proxies will available and ``True``, otherwise ``False``. You can use that
    to test the data you use, rather than using this function.

        from flask import g

        if g:
            g.cached_data = ...

    .. versionadded:: 0.9
    """
    return _cv_app.get(None) is not None


def _call_release(release: t.Callable[..., t.Any], resource: t.Any) -> t.Any:
    """Call a release callback with the resource only if it accepts an
    argument. This lets callers pass either ``resource.close`` or
    ``lambda resource: resource.close()``.
    """
    try:
        parameters = inspect.signature(release).parameters.values()
    except (TypeError, ValueError):
        return release(resource)

    positional = [
        p
        for p in parameters
        if p.kind
        in {
            inspect.Parameter.POSITIONAL_ONLY,
            inspect.Parameter.POSITIONAL_OR_KEYWORD,
        }
    ]

    if not positional and not any(
        p.kind is inspect.Parameter.VAR_POSITIONAL for p in parameters
    ):
        return release()

    return release(resource)


class _ResourceEntry:
    """A resource owned by an app context or transferred to a lease."""

    __slots__ = ("key", "resource", "release")

    def __init__(
        self,
        key: str,
        resource: t.Any,
        release: t.Callable[..., t.Any] | None,
    ) -> None:
        self.key = key
        self.resource = resource
        self.release = release


def _default_release(resource: t.Any) -> t.Callable[..., t.Any] | None:
    """Use an object's own close or release method if it has one."""
    close = getattr(resource, "close", None)

    if callable(close):
        return close

    release = getattr(resource, "release", None)

    if callable(release):
        return release

    return None


class ContextLease:
    """An explicit lease for selected resources owned by an :class:`AppContext`.

    Extensions use :meth:`AppContext.lease` to hand a resource, or a group of
    resources, to a stream or background task without transferring ownership
    of the whole app context. While a lease is active, the matching resources
    are not released when the owning context is popped. Releasing the lease
    runs its release callbacks exactly once, in reverse acquisition order.

    A lease can outlive its app context. This is useful when the response body
    is still being iterated after the request handler has returned. The lease
    keeps only the selected resources alive; other resources still follow the
    normal request and app context teardown order.

    Leases are created with :meth:`AppContext.lease`. A lease is also a context
    manager::

        with current_app_ctx.lease("database") as lease:
            connection = lease["database"]
            ...

    :param context: The app context the resources were taken from.
    :param entries: The selected resource entries.
    :param name: An optional name used in diagnostics.

    .. versionadded:: 3.2
    """

    def __init__(
        self,
        context: AppContext,
        entries: list[_ResourceEntry],
        *,
        name: str | None = None,
    ) -> None:
        self.context = context
        """The app context that owned the resources before the lease."""

        self.name = name
        """An optional name used in diagnostics and ``repr``."""

        self._entries = entries
        self._callbacks: list[t.Callable[..., t.Any]] = []
        self._lock = threading.Lock()
        self._releasing = False
        self._released = False
        context._active_leases.append(self)

    @property
    def resources(self) -> dict[str, t.Any]:
        """The selected resources, keyed by the name used when leasing."""
        return {entry.key: entry.resource for entry in self._entries}

    @property
    def keys(self) -> tuple[str, ...]:
        """The names of the selected resources."""
        return tuple(entry.key for entry in self._entries)

    @property
    def released(self) -> bool:
        """Whether :meth:`release` has been called."""
        return self._released

    @property
    def closed(self) -> bool:
        """Alias for :attr:`released`."""
        return self._released

    @property
    def active(self) -> bool:
        """Whether the lease still owns its selected resources."""
        return not self._released

    def __bool__(self) -> bool:
        return self.active

    def __len__(self) -> int:
        return len(self._entries)

    def __contains__(self, item: object) -> bool:
        return any(
            entry.key == item or entry.resource is item for entry in self._entries
        )

    def __getitem__(self, key: str) -> t.Any:
        for entry in self._entries:
            if entry.key == key:
                return entry.resource

        raise KeyError(key)

    def get_resource(self, key: str) -> t.Any:
        """Get a selected resource by name."""
        return self[key]

    def contains(self, item: object) -> bool:
        """Test whether a key or resource object is owned by this lease."""
        return item in self

    def add_resource(
        self,
        resource: t.Any,
        *,
        key: str | None = None,
        release: t.Callable[..., t.Any] | None = None,
    ) -> t.Any:
        """Add another selected resource to this active lease.

        This is useful when a stream opens a resource after creating the
        lease. The resource is released by this lease, not by the context.
        """
        if self._released or self._releasing:
            raise RuntimeError(f"Cannot add resources to released lease {self!r}.")

        if release is None:
            release = _default_release(resource)

        if key is None:
            key = self.context._next_resource_key(resource)

        self._entries.append(_ResourceEntry(key, resource, release))
        return resource

    def defer(self, callback: t.Callable[..., t.Any]) -> t.Callable[..., t.Any]:
        """Register a callback to run after the resource release callbacks.

        Deferred callbacks run in reverse registration order. They are useful
        for cleanup that needs to read resources from the still-active context
        after the selected resource has been closed.
        """
        if self._released or self._releasing:
            raise RuntimeError(f"Cannot defer work on released lease {self!r}.")

        self._callbacks.append(callback)
        return callback

    def release(self) -> None:
        """Release all resources owned by this lease exactly once.

        Release callbacks run in reverse acquisition order, followed by any
        callbacks registered with :meth:`defer`, also in reverse order. All
        callbacks run even if an earlier callback raises. Errors are combined
        into an :class:`ExceptionGroup` after cleanup finishes.
        """
        with self._lock:
            if self._released or self._releasing:
                return

            self._releasing = True
            entries = list(reversed(self._entries))
            callbacks = list(reversed(self._callbacks))

        errors = _CollectErrors()

        try:
            for entry in entries:
                if entry.release is not None:
                    with errors:
                        _call_release(entry.release, entry.resource)

            for callback in callbacks:
                with errors:
                    _call_release(callback, self.context)
        finally:
            with self._lock:
                self._entries.clear()
                self._callbacks.clear()
                self._releasing = False
                self._released = True

                if self in self.context._active_leases:
                    self.context._active_leases.remove(self)

        errors.raise_any("Errors during resource lease release")

    def close(self) -> None:
        """Alias for :meth:`release`."""
        self.release()

    def bind(self, generator: t.Iterator[t.Any]) -> t.Iterator[t.Any]:
        """Wrap an iterator so this lease is released when it finishes.

        The lease is released after the wrapped iterator's own ``close`` has
        run, so cleanup inside the iterator can still read the leased
        resources from the active context.
        """
        return _LeaseBoundIterator(iter(generator), self)

    wrap = bind
    attach = bind

    def __enter__(self) -> ContextLease:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_value: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.release()

    def __repr__(self) -> str:
        return (
            f"<{type(self).__name__} {self.name!r} keys={self.keys!r}"
            f" released={self._released}>"
        )


class _LeaseBoundIterator:
    """Release a lease when an iterator is exhausted, closed, or raises."""

    def __init__(self, iterator: t.Iterator[t.Any], lease: ContextLease) -> None:
        self._iterator = iterator
        self._lease = lease

    def __iter__(self) -> _LeaseBoundIterator:
        return self

    def __next__(self) -> t.Any:
        try:
            return next(self._iterator)
        except BaseException:
            self.close()
            raise

    def close(self) -> None:
        errors = _CollectErrors()
        close = getattr(self._iterator, "close", None)

        if callable(close):
            with errors:
                close()

        with errors:
            self._lease.release()

        errors.raise_any("Errors during leased iterator cleanup")


class AppContext:
    """An app context contains information about an app, and about the request
    when handling a request. A context is pushed at the beginning of each
    request and CLI command, and popped at the end. The context is referred to
    as a "request context" if it has request information, and an "app context"
    if not.

    Do not use this class directly. Use :meth:`.Flask.app_context` to create an
    app context if needed during setup, and :meth:`.Flask.test_request_context`
    to create a request context if needed during tests.

    When the context is popped, it will evaluate all the teardown functions
    registered with :meth:`~flask.Flask.teardown_request` (if handling a
    request) then :meth:`.Flask.teardown_appcontext`.

    When using the interactive debugger, the context will be restored so
    ``request`` is still accessible. Similarly, the test client can preserve the
    context after the request ends. However, teardown functions may already have
    closed some resources such as database connections, and will run again when
    the restored context is popped.

    :param app: The application this context represents.
    :param request: The request data this context represents.
    :param session: The session data this context represents. If not given,
        loaded from the request on first access.

    .. versionchanged:: 3.2
        Merged with ``RequestContext``. The ``RequestContext`` alias will be
        removed in Flask 4.0.

    .. versionchanged:: 3.2
        A combined app and request context is pushed for every request and CLI
        command, rather than trying to detect if an app context is already
        pushed.

    .. versionchanged:: 3.2
        The session is loaded the first time it is accessed, rather than when
        the context is pushed.
    """

    def __init__(
        self,
        app: Flask,
        *,
        request: Request | None = None,
        session: SessionMixin | None = None,
    ) -> None:
        self.app = app
        """The application represented by this context. Accessed through
        :data:`.current_app`.
        """

        self.g: _AppCtxGlobals = app.app_ctx_globals_class()
        """The global data for this context. Accessed through :data:`.g`."""

        self.url_adapter: MapAdapter | None = None
        """The URL adapter bound to the request, or the app if not in a request.
        May be ``None`` if binding failed.
        """

        self._request: Request | None = request
        self._session: SessionMixin | None = session
        self._flashes: list[tuple[str, str]] | None = None
        self._after_request_functions: list[ft.AfterRequestCallable[t.Any]] = []
        self._resources: dict[str, _ResourceEntry] = {}
        """Resources registered for cleanup when the context is popped."""

        self._active_leases: list[ContextLease] = []
        """Leases that moved selected resources out of this context."""

        self._next_resource_id = 0

        try:
            self.url_adapter = app.create_url_adapter(self._request)
        except HTTPException as e:
            if self._request is not None:
                self._request.routing_exception = e

        self._cv_token: contextvars.Token[AppContext] | None = None
        """The previous state to restore when popping."""

        self._push_count: int = 0
        """Track nested pushes of this context. Cleanup will only run once the
        original push has been popped.
        """

    @classmethod
    def from_environ(cls, app: Flask, environ: WSGIEnvironment, /) -> te.Self:
        """Create an app context with request data from the given WSGI environ.

        :param app: The application this context represents.
        :param environ: The request data this context represents.
        """
        request = app.request_class(environ)
        request.json_module = app.json
        return cls(app, request=request)

    @property
    def has_request(self) -> bool:
        """True if this context was created with request data."""
        return self._request is not None

    def copy(self) -> te.Self:
        """Create a new context with the same data objects as this context. See
        :func:`.copy_current_request_context`.

        .. versionchanged:: 1.1
            The current session data is used instead of reloading the original data.

        .. versionadded:: 0.10
        """
        return self.__class__(
            self.app,
            request=self._request,
            session=self._session,
        )

    def _next_resource_key(self, resource: t.Any) -> str:
        """Get a unique key for a resource that wasn't given a name."""
        name = getattr(resource, "name", None)

        if isinstance(name, str) and name:
            base = name
        else:
            base = f"resource-{self._next_resource_id}"
            self._next_resource_id += 1

        key = base
        suffix = 1

        while key in self._resources or any(
            key in lease.keys for lease in self._active_leases
        ):
            key = f"{base}-{suffix}"
            suffix += 1

        return key

    def add_resource(
        self,
        resource: t.Any,
        *,
        key: str | None = None,
        release: t.Callable[..., t.Any] | None = None,
    ) -> t.Any:
        """Register a resource that belongs to this app context.

        The resource is released when the context is popped, unless it is
        transferred to a :class:`ContextLease` with :meth:`lease`. Release
        callbacks are called in reverse registration order. If ``release`` is
        not given, the resource's ``close`` or ``release`` method is used.

        This gives extensions an explicit, loosely coupled way to declare a
        context-owned resource without adding another teardown callback that
        has to guess whether another task still owns the resource::

            connection = app_ctx.add_resource(open_connection())
            lease = app_ctx.lease(connection)

        :param resource: The object to own until the context or a lease ends.
        :param key: The name used to select the resource later. Defaults to
            ``resource.name`` or a generated name.
        :param release: A callable that releases the resource. It may accept
            the resource as an argument, or no arguments.

        .. versionadded:: 3.2
        """
        if release is None:
            release = _default_release(resource)

        if key is None:
            key = self._next_resource_key(resource)
        elif key in self._resources:
            raise ValueError(f"A resource named {key!r} is already registered.")

        self._resources[key] = _ResourceEntry(key, resource, release)
        return resource

    register = add_resource
    track = add_resource

    def register_resource(
        self,
        resource: t.Any,
        *,
        key: str | None = None,
        release: t.Callable[..., t.Any] | None = None,
    ) -> t.Any:
        """Alias for :meth:`add_resource`."""
        return self.add_resource(resource, key=key, release=release)

    def get_resource(self, key: str) -> t.Any:
        """Get a resource registered on this context by name."""
        return self._resources[key].resource

    def is_leased(self, resource_or_key: object) -> bool:
        """Check whether a resource has been handed to an active lease.

        Extensions that keep a resource in ``g`` can use this from a teardown
        callback to avoid closing a resource that is still owned by a stream::

            @app.teardown_appcontext
            def close_db(exc):
                connection = g.pop("db", None)

                if connection is not None and not app_ctx.is_leased(connection):
                    connection.close()

        .. versionadded:: 3.2
        """
        return any(lease.contains(resource_or_key) for lease in self._active_leases)

    def lease(
        self,
        *keys: str | t.Any,
        resources: cabc.Mapping[str, t.Any]
        | cabc.Iterable[t.Any]
        | t.Any
        | None = None,
        release: t.Callable[..., t.Any] | None = None,
        name: str | None = None,
    ) -> ContextLease:
        """Transfer selected resources from this context to a new lease.

        Only the selected resources leave this context's teardown ownership;
        the context itself, ``g``, request, and session are not transferred.
        This is the explicit lifecycle entry point for extensions that need to
        keep a connection or other resource alive while a response streams.

        Resources can be selected in several ways:

        - By name from resources registered with :meth:`add_resource` or from
          attributes on ``g``.
        - By passing resource objects directly.
        - With a mapping of names to resources.
        - With ``resources=None`` and no keys to lease all registered
          resources.

        If ``release`` is given it is used for resources that do not already
        have a release callback. A resource's own ``close`` method is used by
        default. The lease can outlive the context.

        .. code-block:: python

            connection = app_ctx.add_resource(open_connection())
            lease = app_ctx.lease(connection)
            response = Response(stream_with_context(generate(), lease=lease))

        :param keys: Resource names or resource objects to transfer.
        :param resources: A mapping, iterable, or single resource to transfer.
        :param release: Default release callback for selected resources.
        :param name: Optional name for diagnostics.

        .. versionadded:: 3.2
        """
        entries: list[_ResourceEntry] = []
        selected_keys: list[str] = []

        if (
            resources is None
            and release is None
            and len(keys) == 2
            and callable(keys[1])
        ):
            release = keys[1]
            keys = (keys[0],)

        if (
            resources is None
            and len(keys) == 1
            and isinstance(keys[0], (cabc.Mapping, list, tuple, set, frozenset))
        ):
            resources = keys[0]
            keys = ()

        def add(
            key: str, resource: t.Any, closer: t.Callable[..., t.Any] | None
        ) -> None:
            entries.append(_ResourceEntry(key, resource, closer))
            selected_keys.append(key)

        def select_name(key: str) -> None:
            entry = self._resources.pop(key, None)

            if entry is not None:
                if release is not None:
                    entry.release = release

                add(entry.key, entry.resource, entry.release)
                return

            if hasattr(self.g, key):
                resource = getattr(self.g, key)
                # Move the attribute out of ``g`` so the context's own
                # teardown callback cannot close it early. The lease is now
                # the only owner of this selected resource.
                delattr(self.g, key)
                add(
                    key,
                    resource,
                    release if release is not None else _default_release(resource),
                )
                return

            raise KeyError(f"No app context resource named {key!r}.")

        def detach_registered(resource: t.Any) -> _ResourceEntry | None:
            existing = next(
                (
                    entry
                    for entry in self._resources.values()
                    if entry.resource is resource
                ),
                None,
            )

            if existing is not None:
                del self._resources[existing.key]

            return existing

        def select_object(
            resource: t.Any, closer: t.Callable[..., t.Any] | None
        ) -> None:
            if isinstance(resource, _ResourceEntry):
                add(resource.key, resource.resource, closer or resource.release)
                return

            existing = detach_registered(resource)

            if existing is not None:
                add(existing.key, resource, closer or existing.release)
                return

            add(
                self._next_resource_key(resource),
                resource,
                closer or _default_release(resource),
            )

        if resources is None:
            if keys:
                for key in keys:
                    if isinstance(key, str):
                        select_name(key)
                    else:
                        select_object(key, release)
            else:
                for entry in list(self._resources.values()):
                    del self._resources[entry.key]
                    add(entry.key, entry.resource, release or entry.release)
        elif isinstance(resources, cabc.Mapping):
            for key, value in resources.items():
                if not isinstance(key, str):
                    raise TypeError("Resource mapping keys must be strings.")

                if isinstance(value, _ResourceEntry):
                    add(key, value.resource, release or value.release)
                elif (
                    isinstance(value, (tuple, list))
                    and len(value) == 2
                    and callable(value[1])
                ):
                    detach_registered(value[0])
                    add(key, value[0], value[1])
                else:
                    detach_registered(value)
                    add(key, value, release or _default_release(value))
        elif isinstance(resources, (list, tuple, set, frozenset)):
            for resource in resources:
                if (
                    isinstance(resource, tuple)
                    and len(resource) == 2
                    and isinstance(resource[0], str)
                ):
                    detach_registered(resource[1])
                    add(
                        resource[0],
                        resource[1],
                        release or _default_release(resource[1]),
                    )
                elif (
                    isinstance(resource, tuple)
                    and len(resource) == 2
                    and callable(resource[1])
                ):
                    select_object(resource[0], resource[1])
                else:
                    select_object(resource, release)
        else:
            select_object(resources, release)

        for key in selected_keys:
            self._resources.pop(key, None)

        return ContextLease(self, entries, name=name)

    def borrow(
        self,
        *keys: str | t.Any,
        resources: cabc.Mapping[str, t.Any]
        | cabc.Iterable[t.Any]
        | t.Any
        | None = None,
        release: t.Callable[..., t.Any] | None = None,
        name: str | None = None,
    ) -> ContextLease:
        """Alias for :meth:`lease`."""
        return self.lease(*keys, resources=resources, release=release, name=name)

    lease_resources = lease
    lifecycle_lease = lease
    resource_lease = lease
    lend = lease
    lend_resources = lease
    borrow_resources = borrow

    def _release_resources(self) -> None:
        """Release resources that were not transferred to a lease."""
        entries = list(reversed(list(self._resources.values())))
        self._resources.clear()
        errors = _CollectErrors()

        for entry in entries:
            if entry.release is not None:
                with errors:
                    _call_release(entry.release, entry.resource)

        errors.raise_any("Errors during app context resource release")

    @property
    def request(self) -> Request:
        """The request object associated with this context. Accessed through
        :data:`.request`. Only available in request contexts, otherwise raises
        :exc:`RuntimeError`.
        """
        if self._request is None:
            raise RuntimeError("There is no request in this context.")

        return self._request

    def _get_session(self) -> SessionMixin:
        """Open the session if it is not already open for this request context."""
        if self._request is None:
            raise RuntimeError("There is no request in this context.")

        if self._session is None:
            si = self.app.session_interface
            self._session = si.open_session(self.app, self.request)

            if self._session is None:
                self._session = si.make_null_session(self.app)

        return self._session

    @property
    def session(self) -> SessionMixin:
        """The session object associated with this context. Accessed through
        :data:`.session`. Only available in request contexts, otherwise raises
        :exc:`RuntimeError`. Accessing this sets :attr:`.SessionMixin.accessed`.
        """
        session = self._get_session()
        session.accessed = True
        return session

    def match_request(self) -> None:
        """Apply routing to the current request, storing either the matched
        endpoint and args, or a routing exception.
        """
        try:
            result = self.url_adapter.match(return_rule=True)  # type: ignore[union-attr]
        except HTTPException as e:
            self._request.routing_exception = e  # type: ignore[union-attr]
        else:
            self._request.url_rule, self._request.view_args = result  # type: ignore[union-attr]

    def push(self) -> None:
        """Push this context so that it is the active context. If this is a
        request context, calls :meth:`match_request` to perform routing with
        the context active.

        Typically, this is not used directly. Instead, use a ``with`` block
        to manage the context.

        In some situations, such as streaming or testing, the context may be
        pushed multiple times. It will only trigger matching and signals if it
        is not currently pushed.
        """
        self._push_count += 1

        if self._cv_token is not None:
            return

        self._cv_token = _cv_app.set(self)
        appcontext_pushed.send(self.app, _async_wrapper=self.app.ensure_sync)

        if self._request is not None:
            # Open the session at the moment that the request context is available.
            # This allows a custom open_session method to use the request context.
            self._get_session()

            # Match the request URL after loading the session, so that the
            # session is available in custom URL converters.
            if self.url_adapter is not None:
                self.match_request()

    def pop(self, exc: BaseException | None = None) -> None:
        """Pop this context so that it is no longer the active context. Then
        call teardown functions and signals.

        Typically, this is not used directly. Instead, use a ``with`` block
        to manage the context.

        This context must currently be the active context, otherwise a
        :exc:`RuntimeError` is raised. In some situations, such as streaming or
        testing, the context may have been pushed multiple times. It will only
        trigger cleanup once it has been popped as many times as it was pushed.
        Until then, it will remain the active context.

        :param exc: An unhandled exception that was raised while the context was
            active. Passed to teardown functions.

        .. versionchanged:: 3.2
            Resources registered with :meth:`add_resource` that were not
            transferred to a :class:`ContextLease` are released after the
            request and app context teardown callbacks. Leased resources are
            left for the lease to release.

        .. versionchanged:: 0.9
            Added the ``exc`` argument.
        """
        if self._cv_token is None:
            raise RuntimeError(f"Cannot pop this context ({self!r}), it is not pushed.")

        ctx = _cv_app.get(None)

        if ctx is None or self._cv_token is None:
            raise RuntimeError(
                f"Cannot pop this context ({self!r}), there is no active context."
            )

        if ctx is not self:
            raise RuntimeError(
                f"Cannot pop this context ({self!r}), it is not the active"
                f" context ({ctx!r})."
            )

        self._push_count -= 1

        if self._push_count > 0:
            return

        collect_errors = _CollectErrors()

        if self._request is not None:
            with collect_errors:
                self.app.do_teardown_request(self, exc)

            with collect_errors:
                self._request.close()

        with collect_errors:
            self.app.do_teardown_appcontext(self, exc)

        with collect_errors:
            self._release_resources()

        _cv_app.reset(self._cv_token)
        self._cv_token = None

        with collect_errors:
            appcontext_popped.send(self.app, _async_wrapper=self.app.ensure_sync)

        collect_errors.raise_any("Errors during context teardown")

    def __enter__(self) -> te.Self:
        self.push()
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_value: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.pop(exc_value)

    def __repr__(self) -> str:
        if self._request is not None:
            return (
                f"<{type(self).__name__} {id(self)} of {self.app.name},"
                f" {self.request.method} {self.request.url!r}>"
            )

        return f"<{type(self).__name__} {id(self)} of {self.app.name}>"


def lease_context_resources(
    *keys: str | t.Any,
    resources: cabc.Mapping[str, t.Any] | cabc.Iterable[t.Any] | t.Any | None = None,
    release: t.Callable[..., t.Any] | None = None,
    name: str | None = None,
    ctx: AppContext | None = None,
) -> ContextLease:
    """Lease selected resources from the active app context.

    This is the module-level form of :meth:`AppContext.lease`, for extensions
    that do not already have a reference to the context object.

    .. code-block:: python

        leave = 0

        @app.teardown_appcontext
        def close_db(exc):
            if not has_request_context() or not app_ctx.is_leased("db"):
                ...

        lease = lease_context_resources("db")

    .. versionadded:: 3.2
    """
    if ctx is None and keys and isinstance(keys[0], AppContext):
        ctx = keys[0]
        keys = keys[1:]

    if ctx is None:
        ctx = _cv_app.get(None)

    if ctx is None:
        raise RuntimeError(
            "'lease_context_resources' can only be used when an app context is active."
        )

    return ctx.lease(*keys, resources=resources, release=release, name=name)


lease_context = lease_context_resources
lease_app_context_resources = lease_context_resources
borrow_context_resources = lease_context_resources
lease = lease_context_resources
borrow = borrow_context_resources
context_lease = lease_context_resources


def is_context_resource_leased(
    resource_or_key: object, ctx: AppContext | None = None
) -> bool:
    """Check whether a resource is owned by an active :class:`ContextLease`.

    If ``ctx`` is not given, the active app context is used. Returns ``False``
    outside an app context.

    .. versionadded:: 3.2
    """
    if ctx is None:
        ctx = _cv_app.get(None)

    if ctx is None:
        return False

    return ctx.is_leased(resource_or_key)


LifecycleLease = ContextLease
ResourceLease = ContextLease
AppContextLease = ContextLease


def __getattr__(name: str) -> t.Any:
    import warnings

    if name == "RequestContext":
        warnings.warn(
            "'RequestContext' has merged with 'AppContext', and will be removed"
            " in Flask 4.0. Use 'AppContext' instead.",
            DeprecationWarning,
            stacklevel=2,
        )
        return AppContext

    raise AttributeError(name)
