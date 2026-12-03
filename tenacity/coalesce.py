import asyncio
import dataclasses
import functools
import inspect
import threading
import typing as t

from tenacity.asyncio import AsyncRetrying

__all__ = [
    "CoalescedRetry",
    "KeyedAsyncRetrying",
    "KeyedRetry",
    "KeyedRetryCoalescer",
    "KeyedRetrying",
    "RetryCoalescer",
    "RetrySubscription",
    "coalesced_retry",
    "keyed_async_retry",
    "keyed_coalescer",
    "keyed_retry",
    "retry_coalescer",
    "retry_keyed",
]

T = t.TypeVar("T")
P = t.ParamSpec("P")

_UNSET = object()

#: A cancellation source may be an ``asyncio.Event``, an awaitable, or any
#: object exposing an awaitable ``wait()`` method.
CancellationSource = t.Any


@dataclasses.dataclass
class _Flight(t.Generic[T]):
    key: t.Hashable
    task: "asyncio.Task[T]"
    subscribers: "set[RetrySubscription[T]]" = dataclasses.field(default_factory=set)
    cancel_requested: bool = False


class RetrySubscription(t.Generic[T]):
    """A single caller's view of a shared, keyed retry chain.

    Subscriptions are independent of one another: cancelling or timing out one
    subscription only removes that caller. The shared chain is cancelled when,
    and only when, the last subscription for a key leaves while the chain is
    still running.
    """

    def __init__(
        self,
        coalescer: "KeyedRetryCoalescer[t.Any]",
        flight: _Flight[T],
        future: "asyncio.Future[T]",
        *,
        timeout: float | None,
        cancel: CancellationSource | None,
        loop: asyncio.AbstractEventLoop,
    ) -> None:
        self._coalescer = coalescer
        self._flight = flight
        self._future = future
        self._timeout = timeout
        self._cancel = cancel
        self._loop = loop

    @property
    def key(self) -> t.Hashable:
        """The key identifying the shared retry chain."""
        return self._flight.key

    @property
    def timeout(self) -> float | None:
        """The default wait limit configured for this subscription."""
        return self._timeout

    @property
    def loop(self) -> asyncio.AbstractEventLoop:
        return self._loop

    def done(self) -> bool:
        """Return whether this subscription's caller has a final outcome."""
        return self._future.done()

    def cancelled(self) -> bool:
        """Return whether this subscription itself was cancelled."""
        return self._future.cancelled()

    def result(self, timeout: float | None = None) -> T:
        """Return the already-delivered result without awaiting."""
        return self._future.result(timeout=timeout)

    def exception(self, timeout: float | None = None) -> BaseException | None:
        """Return the exception delivered to this caller, if any."""
        return self._future.exception(timeout=timeout)

    def cancel(self) -> None:
        """Leave the shared chain without disturbing other subscribers.

        If this is the last subscriber, the shared chain task is cancelled.
        """
        if not self._future.done():
            self._future.cancel()
        self._coalescer._leave(self)  # noqa: SLF001

    def __await__(self) -> t.Generator[t.Any, None, T]:
        return self.wait().__await__()

    async def __aenter__(self) -> T:
        return await self.wait()

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc_value: BaseException | None,
        traceback: t.Any,
    ) -> None:
        if not self._future.done():
            self.cancel()

    async def wait(
        self,
        timeout: float | None | object = _UNSET,
        cancel: CancellationSource | None | object = _UNSET,
    ) -> T:
        """Wait for the shared chain, subject to this caller's own limits.

        ``asyncio.TimeoutError`` means this caller's wait limit expired; the
        caller is detached and the chain continues for any other subscribers.
        Cancellation (either by cancelling the caller's task or by signalling
        ``cancel``) raises ``asyncio.CancelledError`` and also only detaches
        this caller.
        """
        wait_timeout = (
            self._timeout if timeout is _UNSET else t.cast("float | None", timeout)
        )
        cancel_source = self._cancel if cancel is _UNSET else t.cast("t.Any", cancel)

        cancel_task: asyncio.Task[t.Any] | None = None
        try:
            if cancel_source is None:
                return await asyncio.wait_for(self._future, wait_timeout)

            cancel_task = self._make_cancel_task(cancel_source)
            done, _ = await asyncio.wait(
                {self._future, cancel_task},
                timeout=wait_timeout,
                return_when=asyncio.FIRST_COMPLETED,
            )
            if self._future in done:
                return self._future.result()
            if cancel_task in done:
                # Retrieve the exception, if any, to keep asyncio quiet when
                # the cancellation source itself failed.
                exc = None if cancel_task.cancelled() else cancel_task.exception()
                raise asyncio.CancelledError from exc
            raise asyncio.TimeoutError
        finally:
            if cancel_task is not None and not cancel_task.done():
                cancel_task.cancel()
            if not self._future.done():
                self._future.cancel()
            cancelled_shared = self._coalescer._leave(self)  # noqa: SLF001
            if cancelled_shared:
                # Give the chunk of cancellable backend work a chance to
                # observe its cancellation before the caller returns.
                await asyncio.sleep(0)

    def _make_cancel_task(self, source: CancellationSource) -> "asyncio.Future[t.Any]":
        if isinstance(source, asyncio.Future):
            return asyncio.ensure_future(source, loop=self._loop)

        wait = getattr(source, "wait", None)
        if wait is not None:
            if inspect.iscoroutinefunction(wait):
                return asyncio.ensure_future(wait(), loop=self._loop)

            # Support threading.Event-like cancellation sources without
            # blocking the event loop.
            is_set = getattr(source, "is_set", None)
            if is_set is not None:
                return self._loop.create_task(self._wait_until_set(is_set))

        if inspect.isawaitable(source):
            return asyncio.ensure_future(source, loop=self._loop)

        raise TypeError(
            "cancel must be an asyncio Event, a Future/Task, or expose an "
            "awaitable wait() method"
        )

    @staticmethod
    async def _wait_until_set(is_set: t.Callable[[], bool]) -> None:
        while not is_set():  # noqa: ASYNC110
            await asyncio.sleep(0.05)

    def __repr__(self) -> str:
        return (
            f"{self.__class__.__name__}(key={self.key!r}, "
            f"timeout={self._timeout!r}, done={self.done()})"
        )


class KeyedRetryCoalescer(t.Generic[T]):
    """Coalesce concurrent retry chains by key.

    Every key gets at most one in-flight :class:`~tenacity.asyncio.AsyncRetrying`
    call, regardless of how many callers are waiting on it. Each caller gets
    its own subscription future, timeout, and cancellation signal, so one
    caller leaving never duplicates or restarts attempts while other callers
    remain. The shared chain is cancelled only after its last subscriber
    leaves.

    The first caller for a key supplies the callable and arguments used by the
    shared chain. Later callers with the same key join that chain; their
    call arguments are intentionally ignored.

    Example::

        coalescer = KeyedRetryCoalescer(
            AsyncRetrying(stop=stop_after_attempt(3), wait=wait_fixed(0.1))
        )
        rate = await coalescer.run("usd-rate", reload_rate, timeout=1.0)
    """

    def __init__(
        self,
        retrying: AsyncRetrying | None = None,
        *,
        key: t.Callable[..., t.Hashable] | None = None,
        **retry_kwargs: t.Any,
    ) -> None:
        if retrying is not None and retry_kwargs:
            raise TypeError(
                "pass either an AsyncRetrying instance or retry keyword "
                "arguments, not both"
            )
        self._retrying = (
            retrying if retrying is not None else AsyncRetrying(**retry_kwargs)
        )
        self._configured = retrying is not None or bool(retry_kwargs)
        self._flights: dict[t.Hashable, _Flight[t.Any]] = {}
        self._lock = threading.Lock()
        self._loop: asyncio.AbstractEventLoop | None = None
        self._decorator_key = key

    @property
    def retrying(self) -> AsyncRetrying:
        """The template retry controller cloned for each shared chain."""
        return self._retrying

    @property
    def active_keys(self) -> frozenset[t.Hashable]:
        """Keys whose shared chain is still in flight."""
        with self._lock:
            return frozenset(self._flights)

    def subscriber_count(self, key: t.Hashable | None = None) -> int:
        """Return the number of subscribed callers for ``key`` (or all keys)."""
        with self._lock:
            if key is None:
                return sum(len(flight.subscribers) for flight in self._flights.values())
            flight = self._flights.get(key)
            return 0 if flight is None else len(flight.subscribers)

    def subscribe(
        self,
        key: t.Hashable,
        fn: t.Callable[P, t.Awaitable[T]],
        *args: P.args,
        timeout: float | None = None,
        cancel: CancellationSource | None = None,
        cancel_event: CancellationSource | None = None,
        **kwargs: P.kwargs,
    ) -> RetrySubscription[T]:
        """Join (or start) the shared retry chain for ``key``.

        This method must be called from a running asyncio event loop. The
        returned subscription can be awaited directly, or its :meth:`wait`
        method can be used to supply a different timeout/cancellation source.
        """
        if cancel is not None and cancel_event is not None:
            raise TypeError("pass either cancel or cancel_event, not both")
        if cancel_event is not None:
            cancel = cancel_event

        loop = asyncio.get_running_loop()
        self._bind_loop(loop)

        with self._lock:
            flight = self._flights.get(key)
            if flight is not None and flight.task.done():
                # The completion callback may not have run yet. Never join a
                # finished chain: a fresh caller should observe a fresh value.
                del self._flights[key]
                flight = None

            if flight is None:
                flight = _Flight(key=key, task=t.cast("asyncio.Task[T]", None))
                if not self._configured and getattr(fn, "retry", None) is not None:
                    # The callable already owns a Tenacity retry chain. Wrapping
                    # it again would multiply attempts and, with the default
                    # stop policy, could retry forever.
                    coroutine = self._run_direct(flight, fn, args, kwargs)
                else:
                    # A placeholder task lets the cancellation-aware ``after``
                    # callback close over the flight before the task exists.
                    retrying = self._retrying.copy(
                        after=t.cast("t.Any", self._after_with_cancel(flight))
                    )
                    coroutine = self._run_chain(retrying, flight, fn, args, kwargs)
                task = loop.create_task(
                    coroutine,
                    name=f"tenacity-keyed-retry:{key!r}",
                )
                flight.task = task
                self._flights[key] = flight
                task.add_done_callback(functools.partial(self._complete_flight, flight))

            future: asyncio.Future[T] = loop.create_future()
            subscription = RetrySubscription(
                self,
                flight,
                future,
                timeout=timeout,
                cancel=cancel,
                loop=loop,
            )
            flight.subscribers.add(subscription)
            return subscription

    async def run(
        self,
        key: t.Hashable,
        fn: t.Callable[P, t.Awaitable[T]],
        *args: P.args,
        timeout: float | None = None,
        wait_timeout: float | None = None,
        cancel: CancellationSource | None = None,
        cancel_event: CancellationSource | None = None,
        **kwargs: P.kwargs,
    ) -> T:
        """Run ``fn`` under the shared chain for ``key`` as this caller.

        ``wait_timeout`` is accepted as a more descriptive alias for
        ``timeout``. It caps only this caller's wait, not the shared chain's
        overall retry budget.
        """
        if timeout is not None and wait_timeout is not None:
            raise TypeError("pass either timeout or wait_timeout, not both")
        if timeout is None:
            timeout = wait_timeout
        if self._cancel_source_ready(cancel if cancel is not None else cancel_event):
            raise asyncio.CancelledError

        subscription = self.subscribe(
            key,
            fn,
            *args,
            timeout=timeout,
            cancel=cancel,
            cancel_event=cancel_event,
            **kwargs,
        )
        return await subscription.wait()

    async def call(
        self,
        key: t.Hashable,
        fn: t.Callable[P, t.Awaitable[T]],
        *args: P.args,
        timeout: float | None = None,
        wait_timeout: float | None = None,
        cancel: CancellationSource | None = None,
        cancel_event: CancellationSource | None = None,
        **kwargs: P.kwargs,
    ) -> T:
        """Alias for :meth:`run`."""
        return await self.run(
            key,
            fn,
            *args,
            timeout=timeout,
            wait_timeout=wait_timeout,
            cancel=cancel,
            cancel_event=cancel_event,
            **kwargs,
        )

    async def coalesce(
        self,
        key: t.Hashable,
        fn: t.Callable[P, t.Awaitable[T]],
        *args: P.args,
        timeout: float | None = None,
        wait_timeout: float | None = None,
        cancel: CancellationSource | None = None,
        cancel_event: CancellationSource | None = None,
        **kwargs: P.kwargs,
    ) -> T:
        """Alias for :meth:`run`."""
        return await self.run(
            key,
            fn,
            *args,
            timeout=timeout,
            wait_timeout=wait_timeout,
            cancel=cancel,
            cancel_event=cancel_event,
            **kwargs,
        )

    def __call__(
        self,
        key: t.Hashable | t.Callable[P, t.Awaitable[T]],
        fn: t.Callable[P, t.Awaitable[T]] | None = None,
        *args: P.args,
        timeout: float | None = None,
        wait_timeout: float | None = None,
        cancel: CancellationSource | None = None,
        cancel_event: CancellationSource | None = None,
        **kwargs: P.kwargs,
    ) -> t.Any:
        if fn is None:
            if not callable(key):
                raise TypeError(
                    "KeyedRetryCoalescer used as a decorator needs a callable"
                )
            return self.wraps(t.cast("t.Callable[P, t.Awaitable[T]]", key))
        return self.run(
            t.cast("t.Hashable", key),
            fn,
            *args,
            timeout=timeout,
            wait_timeout=wait_timeout,
            cancel=cancel,
            cancel_event=cancel_event,
            **kwargs,
        )

    def wraps(
        self,
        fn: t.Callable[P, t.Awaitable[T]],
        *,
        key: t.Callable[..., t.Hashable] | None = None,
    ) -> t.Callable[P, t.Awaitable[T]]:
        """Wrap an async callable in this keyed coalescing layer.

        Without a ``key`` extractor, all calls to the wrapped function share
        one key. The wrapper accepts the same arguments as ``fn``.
        """

        @functools.wraps(fn)
        async def wrapped(*args: P.args, **kwargs: P.kwargs) -> T:
            key_fn = key if key is not None else self._decorator_key
            chain_key = key_fn(*args, **kwargs) if key_fn is not None else fn
            return await self.run(chain_key, fn, *args, **kwargs)

        wrapped.coalescer = self  # type: ignore[attr-defined]
        return wrapped

    def keyed(
        self, key: t.Callable[..., t.Hashable] | None = None
    ) -> t.Callable[[t.Callable[P, t.Awaitable[T]]], t.Callable[P, t.Awaitable[T]]]:
        """Return a decorator that routes calls through :meth:`wraps`."""

        def decorator(
            fn: t.Callable[P, t.Awaitable[T]],
        ) -> t.Callable[P, t.Awaitable[T]]:
            return self.wraps(fn, key=key)

        return decorator

    async def aclose(self) -> None:
        """Cancel all work and yield once so cancellation can propagate."""
        self.close()
        await asyncio.sleep(0)

    def close(self) -> None:
        """Cancel every in-flight chain and release all subscribers."""
        with self._lock:
            flights = tuple(self._flights.values())
            self._flights.clear()
            for flight in flights:
                for subscription in tuple(flight.subscribers):
                    if not subscription._future.done():  # noqa: SLF001
                        subscription._future.cancel()  # noqa: SLF001
                flight.subscribers.clear()

        for flight in flights:
            if not flight.task.done():
                flight.cancel_requested = True
                flight.task.cancel()

    def __len__(self) -> int:
        with self._lock:
            return len(self._flights)

    def _bind_loop(self, loop: asyncio.AbstractEventLoop) -> None:
        if self._loop is None:
            self._loop = loop
            return
        if self._loop is loop:
            return
        with self._lock:
            if self._flights:
                raise RuntimeError(
                    "KeyedRetryCoalescer cannot be shared between event loops "
                    "while chains are in flight"
                )
        self._loop = loop

    @staticmethod
    def _cancel_source_ready(source: CancellationSource | None) -> bool:
        if source is None:
            return False
        if isinstance(source, asyncio.Future):
            return source.done()
        is_set = getattr(source, "is_set", None)
        if callable(is_set):
            return bool(is_set())
        return False

    async def _run_chain(
        self,
        retrying: AsyncRetrying,
        flight: _Flight[t.Any],
        fn: t.Callable[..., t.Awaitable[t.Any]],
        args: tuple[t.Any, ...],
        kwargs: dict[str, t.Any],
    ) -> t.Any:
        result = await retrying(fn, *args, **kwargs)
        if flight.cancel_requested:
            raise asyncio.CancelledError
        return result

    async def _run_direct(
        self,
        flight: _Flight[t.Any],
        fn: t.Callable[..., t.Awaitable[t.Any]],
        args: tuple[t.Any, ...],
        kwargs: dict[str, t.Any],
    ) -> t.Any:
        result = await fn(*args, **kwargs)
        if flight.cancel_requested:
            raise asyncio.CancelledError
        return result

    def _after_with_cancel(
        self, flight: _Flight[t.Any]
    ) -> t.Callable[[t.Any], t.Awaitable[None]]:
        user_after = self._retrying.after

        async def after(retry_state: t.Any) -> None:
            maybe_awaitable = user_after(retry_state)
            if inspect.isawaitable(maybe_awaitable):
                await maybe_awaitable
            if flight.cancel_requested:
                raise asyncio.CancelledError

        return after

    def _complete_flight(
        self, flight: _Flight[t.Any], _task: "asyncio.Future[t.Any]"
    ) -> None:
        with self._lock:
            if self._flights.get(flight.key) is flight:
                del self._flights[flight.key]
            subscribers = tuple(flight.subscribers)
            flight.subscribers.clear()

        task = flight.task
        if task.cancelled():
            for subscription in subscribers:
                future = subscription._future  # noqa: SLF001
                if not future.done():
                    future.cancel()
            return

        try:
            result = task.result()
        except asyncio.CancelledError:
            for subscription in subscribers:
                future = subscription._future  # noqa: SLF001
                if not future.done():
                    future.cancel()
            return
        except BaseException as exc:
            for subscription in subscribers:
                future = subscription._future  # noqa: SLF001
                if not future.done():
                    future.set_exception(exc)
            return

        for subscription in subscribers:
            future = subscription._future  # noqa: SLF001
            if not future.done():
                future.set_result(result)

    def _leave(self, subscription: RetrySubscription[t.Any]) -> bool:
        flight = subscription._flight  # noqa: SLF001
        cancel_chain = False
        with self._lock:
            if subscription not in flight.subscribers:
                return False
            flight.subscribers.remove(subscription)
            if not flight.subscribers and self._flights.get(flight.key) is flight:
                del self._flights[flight.key]
                cancel_chain = not flight.task.done()
                if cancel_chain:
                    flight.cancel_requested = True

        if cancel_chain:
            flight.task.cancel()
        return cancel_chain


# Names kept as explicit, discoverable aliases for the same layer.
RetryCoalescer = KeyedRetryCoalescer
CoalescedRetry = KeyedRetryCoalescer
KeyedRetrying = KeyedRetryCoalescer
KeyedAsyncRetrying = KeyedRetryCoalescer
KeyedRetry = KeyedRetryCoalescer


def keyed_retry(
    fn: t.Callable[..., t.Awaitable[t.Any]] | AsyncRetrying | None = None,
    *,
    key: t.Callable[..., t.Hashable] | None = None,
    retrying: AsyncRetrying | None = None,
    **retry_kwargs: t.Any,
) -> t.Any:
    """Create a :class:`KeyedRetryCoalescer` with a shared retry policy."""
    if isinstance(fn, AsyncRetrying):
        if retrying is not None:
            raise TypeError("retrying was passed twice")
        retrying = fn
        fn = None

    coalescer = KeyedRetryCoalescer(retrying, key=key, **retry_kwargs)
    if fn is not None:
        if not callable(fn):
            raise TypeError("keyed_retry() takes an async callable or retry policy")
        callable_fn = t.cast("t.Callable[..., t.Awaitable[t.Any]]", fn)
        return coalescer.wraps(callable_fn, key=key)
    return coalescer


retry_keyed = keyed_retry
keyed_coalescer = keyed_retry
retry_coalescer = keyed_retry
keyed_async_retry = keyed_retry
coalesced_retry = keyed_retry
