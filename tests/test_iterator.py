import asyncio
from collections.abc import AsyncIterator, Iterator

import pytest

from tenacity import (
    AsyncRetrying,
    AsyncRetryingIterator,
    RetryError,
    Retrying,
    RetryingIterator,
    retry_if_exception_type,
    stop_after_attempt,
)


class TestRetryingIterator:
    def test_resumes_with_next_item_after_iteration_failure(self) -> None:
        delivered: list[int] = []
        factory_calls = 0

        def source_factory() -> Iterator[int]:
            nonlocal factory_calls
            factory_calls += 1
            start = len(delivered)

            def source() -> Iterator[int]:
                for batch_id in range(start, 5):
                    if factory_calls == 1 and batch_id == 2:
                        raise RuntimeError("third batch read failed")
                    yield batch_id

            return source()

        iterator = RetryingIterator(
            Retrying(
                stop=stop_after_attempt(2),
                retry=retry_if_exception_type(RuntimeError),
            ),
            source_factory,
        )

        for batch in iterator:
            delivered += [batch]

        assert delivered == [0, 1, 2, 3, 4]
        assert factory_calls == 2

    def test_factory_failure_is_retried_without_an_item(self) -> None:
        factory_calls = 0

        def source_factory() -> Iterator[str]:
            nonlocal factory_calls
            factory_calls += 1
            if factory_calls == 1:
                raise RuntimeError("source construction failed")
            return iter(["first"])

        iterator = RetryingIterator(
            Retrying(stop=stop_after_attempt(2)),
            source_factory,
        )

        assert list(iterator) == ["first"]
        assert factory_calls == 2

    def test_stop_iteration_is_final_without_retry(self) -> None:
        factory_calls = 0

        def source_factory() -> Iterator[int]:
            nonlocal factory_calls
            factory_calls += 1
            return iter([1])

        iterator = RetryingIterator(Retrying(), source_factory)

        assert list(iterator) == [1]
        assert list(iterator) == []
        assert factory_calls == 1

    def test_failure_is_raised_after_retry_budget_is_exhausted(self) -> None:
        factory_calls = 0
        read_calls = 0

        def source_factory() -> Iterator[int]:
            nonlocal factory_calls
            factory_calls += 1

            def source() -> Iterator[int]:
                nonlocal read_calls
                while True:
                    read_calls += 1
                    if read_calls > 1:
                        raise RuntimeError("read failed")
                    yield 1

            return source()

        iterator = RetryingIterator(
            Retrying(stop=stop_after_attempt(2)),
            source_factory,
        )

        assert next(iterator) == 1
        with pytest.raises(RetryError):
            next(iterator)
        assert factory_calls == 2

    def test_source_is_created_lazily(self) -> None:
        factory_calls = 0

        def source_factory() -> Iterator[int]:
            nonlocal factory_calls
            factory_calls += 1
            return iter([1])

        iterator = RetryingIterator(Retrying(), source_factory)
        assert factory_calls == 0
        assert next(iterator) == 1
        assert factory_calls == 1

    def test_disabled_retrying_does_not_rebuild_source(self) -> None:
        factory_calls = 0

        def source_factory() -> Iterator[int]:
            nonlocal factory_calls
            factory_calls += 1

            def source() -> Iterator[int]:
                yield 1
                raise RuntimeError("read failed")

            return source()

        iterator = RetryingIterator(
            Retrying(enabled=False, stop=stop_after_attempt(3)),
            source_factory,
        )

        assert next(iterator) == 1
        with pytest.raises(RuntimeError, match="read failed"):
            next(iterator)
        assert factory_calls == 1

    def test_generator_exit_is_not_retried_and_closes_source(self) -> None:
        closed = False
        factory_calls = 0

        def source_factory() -> Iterator[int]:
            nonlocal factory_calls
            factory_calls += 1

            def source() -> Iterator[int]:
                nonlocal closed
                try:
                    yield 1
                finally:
                    closed = True

            return source()

        iterator = RetryingIterator(Retrying(), source_factory)
        first = next(iterator)
        iterator.close()

        assert first == 1
        assert closed is True
        assert factory_calls == 1
        with pytest.raises(StopIteration):
            next(iterator)


class TestAsyncRetryingIterator:
    def test_awaitable_source_factory(self) -> None:
        asyncio.run(self._test_awaitable_source_factory())

    async def _test_awaitable_source_factory(self) -> None:
        async def source_factory() -> AsyncIterator[int]:
            async def source() -> AsyncIterator[int]:
                yield 1
                yield 2

            return source()

        iterator = AsyncRetryingIterator(AsyncRetrying(), source_factory)

        assert [batch async for batch in iterator] == [1, 2]

    def test_resumes_with_next_item_after_iteration_failure(self) -> None:
        asyncio.run(self._test_resumes_with_next_item_after_iteration_failure())

    async def _test_resumes_with_next_item_after_iteration_failure(self) -> None:
        delivered: list[int] = []
        factory_calls = 0

        def source_factory() -> AsyncIterator[int]:
            nonlocal factory_calls
            factory_calls += 1
            start = len(delivered)

            async def source() -> AsyncIterator[int]:
                for batch_id in range(start, 5):
                    if factory_calls == 1 and batch_id == 2:
                        raise RuntimeError("third batch read failed")
                    yield batch_id

            return source()

        iterator = AsyncRetryingIterator(
            AsyncRetrying(
                stop=stop_after_attempt(2),
                retry=retry_if_exception_type(RuntimeError),
            ),
            source_factory,
        )

        async for batch in iterator:
            delivered += [batch]

        assert delivered == [0, 1, 2, 3, 4]
        assert factory_calls == 2

    def test_cancellation_does_not_build_another_source(self) -> None:
        asyncio.run(self._test_cancellation_does_not_build_another_source())

    async def _test_cancellation_does_not_build_another_source(self) -> None:
        factory_calls = 0
        started = asyncio.Event()
        delivered: list[str] = []

        def source_factory() -> AsyncIterator[str]:
            nonlocal factory_calls
            factory_calls += 1
            start = len(delivered)

            async def source() -> AsyncIterator[str]:
                for batch in ("first", "second")[start:]:
                    if factory_calls == 1 and batch == "second":
                        started.set()
                        await asyncio.Event().wait()
                    yield batch

            return source()

        iterator = AsyncRetryingIterator(AsyncRetrying(), source_factory)
        first = await anext(iterator)
        delivered.append(first)
        assert first == "first"

        task = asyncio.create_task(anext(iterator))
        await started.wait()
        task.cancel()

        with pytest.raises(asyncio.CancelledError):
            await task

        assert started.is_set()
        assert factory_calls == 1

        assert await anext(iterator) == "second"
        assert factory_calls == 2

    def test_aclose_is_not_retried(self) -> None:
        asyncio.run(self._test_aclose_is_not_retried())

    async def _test_aclose_is_not_retried(self) -> None:
        closed = False
        factory_calls = 0

        def source_factory() -> AsyncIterator[int]:
            nonlocal factory_calls
            factory_calls += 1

            async def source() -> AsyncIterator[int]:
                nonlocal closed
                try:
                    yield 1
                finally:
                    closed = True

            return source()

        iterator = AsyncRetryingIterator(AsyncRetrying(), source_factory)
        assert await anext(iterator) == 1
        await iterator.aclose()

        assert closed is True
        assert factory_calls == 1
        with pytest.raises(StopAsyncIteration):
            await anext(iterator)

    def test_disabled_async_retrying_does_not_rebuild_source(self) -> None:
        asyncio.run(self._test_disabled_async_retrying_does_not_rebuild_source())

    async def _test_disabled_async_retrying_does_not_rebuild_source(self) -> None:
        factory_calls = 0

        def source_factory() -> AsyncIterator[int]:
            nonlocal factory_calls
            factory_calls += 1

            async def source() -> AsyncIterator[int]:
                yield 1
                raise RuntimeError("read failed")

            return source()

        iterator = AsyncRetryingIterator(
            AsyncRetrying(enabled=False, stop=stop_after_attempt(3)),
            source_factory,
        )

        assert await anext(iterator) == 1
        with pytest.raises(RuntimeError, match="read failed"):
            await anext(iterator)
        assert factory_calls == 1
