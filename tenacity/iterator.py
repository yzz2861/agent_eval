import inspect
import sys
import typing as t
from collections.abc import AsyncIterator, Callable, Iterator

if t.TYPE_CHECKING:
    from tenacity import BaseRetrying

T = t.TypeVar("T")

_END = object()


class RetryingIterator(t.Generic[T]):
    """An iterator that retries fetching each item from a rebuilt source.

    ``source_factory`` must return a fresh source positioned after every item
    the adapter has already yielded. The adapter never replays a successfully
    yielded item or inspects its business identity.
    """

    def __init__(
        self,
        retrying: "BaseRetrying",
        source_factory: Callable[[], Iterator[T]],
    ) -> None:
        self._retrying = retrying
        self._source_factory = source_factory
        self._source: Iterator[T] | None = None
        self._closed = False
        self._failed = False

    @property
    def retrying(self) -> "BaseRetrying":
        return self._retrying

    def __iter__(self) -> "RetryingIterator[T]":
        return self

    def __next__(self) -> T:
        if self._closed:
            raise StopIteration
        self._failed = False

        from tenacity import DoAttempt, DoSleep, RetryCallState

        if not self._retrying.enabled:
            result = self._advance()
            if result is _END:
                raise StopIteration
            return t.cast("T", result)

        retry_state = RetryCallState(
            retry_object=self._retrying,
            fn=self._source_factory,
            args=(),
            kwargs={},
        )
        if self._retrying.enabled:
            self._retrying.begin()

        while True:
            action = self._retrying.iter(retry_state=retry_state)
            if isinstance(action, DoAttempt):
                try:
                    result = self._advance()
                except Exception:
                    retry_state.set_exception(sys.exc_info())  # type: ignore[arg-type]
                else:
                    retry_state.set_result(result)
            elif isinstance(action, DoSleep):
                retry_state.prepare_for_next_attempt()
                self._retrying.sleep(action)
            elif action is _END:
                raise StopIteration
            else:
                return t.cast("T", action)

    def _advance(self) -> T | object:
        try:
            if self._source is None:
                self._source = iter(self._source_factory())
            return next(self._source)
        except (StopIteration, GeneratorExit):
            self._closed = True
            if sys.exc_info()[0] is GeneratorExit:
                raise
            return _END
        except Exception:
            self._source = None
            self._failed = True
            raise
        except BaseException:
            self._source = None
            raise

    def close(self) -> None:
        if self._source is not None and not self._failed:
            close = getattr(self._source, "close", None)
            if callable(close):
                close()
        self._closed = True


class AsyncRetryingIterator(t.Generic[T]):
    """An async iterator that retries fetching each item from a rebuilt source.

    Cancellation is not retried and does not start another source.
    ``source_factory`` is responsible for reconstructing the source at the
    caller's business position after every successfully yielded item.
    """

    def __init__(
        self,
        retrying: "BaseRetrying",
        source_factory: Callable[[], AsyncIterator[T] | t.Awaitable[AsyncIterator[T]]],
    ) -> None:
        self._retrying = retrying
        self._source_factory = source_factory
        self._source: AsyncIterator[T] | None = None
        self._closed = False
        self._failed = False

    @property
    def retrying(self) -> "BaseRetrying":
        return self._retrying

    def __aiter__(self) -> "AsyncRetryingIterator[T]":
        return self

    async def __anext__(self) -> T:
        if self._closed:
            raise StopAsyncIteration
        self._failed = False

        from tenacity import DoAttempt, DoSleep, RetryCallState

        if not self._retrying.enabled:
            result = await self._advance()
            if result is _END:
                raise StopAsyncIteration
            return t.cast("T", result)

        retry_state = RetryCallState(
            retry_object=self._retrying,
            fn=self._source_factory,
            args=(),
            kwargs={},
        )
        if self._retrying.enabled:
            self._retrying.begin()

        while True:
            action = await self._retrying.iter(retry_state=retry_state)
            if isinstance(action, DoAttempt):
                try:
                    result = await self._advance()
                except Exception:
                    retry_state.set_exception(sys.exc_info())  # type: ignore[arg-type]
                else:
                    retry_state.set_result(result)
            elif isinstance(action, DoSleep):
                retry_state.prepare_for_next_attempt()
                await self._retrying.sleep(action)  # type: ignore[misc]
            elif action is _END:
                raise StopAsyncIteration
            else:
                return t.cast("T", action)

    async def _advance(self) -> T | object:
        try:
            if self._source is None:
                source = self._source_factory()
                if inspect.isawaitable(source):
                    source = await source
                self._source = t.cast("AsyncIterator[T]", source).__aiter__()
            return await self._source.__anext__()
        except (StopAsyncIteration, GeneratorExit):
            self._closed = True
            if sys.exc_info()[0] is GeneratorExit:
                raise
            return _END
        except Exception:
            self._source = None
            self._failed = True
            raise
        except BaseException:
            self._source = None
            raise

    async def aclose(self) -> None:
        if self._source is not None and not self._failed:
            close = getattr(self._source, "aclose", None)
            if callable(close):
                await close()
        self._closed = True


__all__ = ["AsyncRetryingIterator", "RetryingIterator"]
