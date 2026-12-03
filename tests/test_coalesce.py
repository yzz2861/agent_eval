import asyncio
from collections.abc import Callable

import pytest

from tenacity import (
    AsyncRetrying,
    KeyedRetryCoalescer,
    retry,
    retry_if_exception_type,
    stop_after_attempt,
)
from tenacity.wait import wait_fixed


async def wait_until(predicate: Callable[[], bool]) -> None:
    while not predicate():  # noqa: ASYNC110
        await asyncio.sleep(0)


def test_two_waiters_share_one_retry_chain() -> None:
    async def scenario() -> None:
        attempts = 0
        entered = asyncio.Event()
        release = asyncio.Event()

        async def backend() -> str:
            nonlocal attempts
            attempts += 1
            entered.set()
            await release.wait()
            return "rate"

        coalescer: KeyedRetryCoalescer[str] = KeyedRetryCoalescer(
            AsyncRetrying(reraise=True)
        )

        async def caller() -> str:
            return await coalescer.run("rate", backend, timeout=5)

        first = asyncio.create_task(caller())
        second = asyncio.create_task(caller())

        await entered.wait()
        await wait_until(lambda: coalescer.subscriber_count("rate") >= 2)
        release.set()

        assert await asyncio.gather(first, second) == ["rate", "rate"]
        assert attempts == 1
        assert coalescer.active_keys == frozenset()

    asyncio.run(scenario())


def test_cancel_one_of_two_waiters_keeps_one_retry_chain() -> None:
    async def scenario() -> None:
        attempts = 0
        first_failure = asyncio.Event()

        async def backend() -> str:
            nonlocal attempts
            attempts += 1
            if attempts < 3:
                first_failure.set()
                raise ValueError("rate not ready")
            return "rate"

        coalescer: KeyedRetryCoalescer[str] = KeyedRetryCoalescer(
            AsyncRetrying(
                stop=stop_after_attempt(3),
                wait=wait_fixed(0.05),
                reraise=True,
            )
        )

        first = asyncio.create_task(coalescer.run("rate", backend, timeout=10))
        second = asyncio.create_task(coalescer.run("rate", backend, timeout=10))

        await first_failure.wait()
        await wait_until(lambda: coalescer.subscriber_count("rate") >= 2)

        first.cancel()
        first_result, second_result = await asyncio.gather(
            first, second, return_exceptions=True
        )

        assert isinstance(first_result, asyncio.CancelledError)
        assert second_result == "rate"
        # Two subscribers must still produce exactly the attempts of one
        # retry chain (1, 2, 3), not a duplicate chain for the other caller.
        assert attempts == 3

    asyncio.run(scenario())


def test_first_caller_timeout_continues_original_chain() -> None:
    async def scenario() -> None:
        attempts = 0
        first_failure = asyncio.Event()

        async def backend() -> str:
            nonlocal attempts
            attempts += 1
            if attempts < 3:
                first_failure.set()
                raise ValueError("rate not ready")
            return "rate"

        coalescer: KeyedRetryCoalescer[str] = KeyedRetryCoalescer(
            AsyncRetrying(
                stop=stop_after_attempt(3),
                wait=wait_fixed(0.2),
                reraise=True,
            )
        )

        first = asyncio.create_task(coalescer.run("rate", backend, timeout=0.05))
        second = asyncio.create_task(coalescer.run("rate", backend, timeout=10))

        await first_failure.wait()
        await wait_until(lambda: coalescer.subscriber_count("rate") >= 2)

        with pytest.raises(asyncio.TimeoutError):
            await first

        assert await second == "rate"
        # The surviving caller continued the same chain: attempts 2 and 3
        # happened once each, not again from the beginning.
        assert attempts == 3

    asyncio.run(scenario())


def test_last_subscriber_timeout_cancels_shared_work() -> None:
    async def scenario() -> None:
        attempts = 0
        second_attempt = asyncio.Event()
        cancelled = asyncio.Event()

        async def backend() -> str:
            nonlocal attempts
            attempts += 1
            if attempts == 1:
                raise ValueError("rate not ready")
            second_attempt.set()
            try:
                await asyncio.sleep(30)
            finally:
                cancelled.set()
            return "rate"

        coalescer: KeyedRetryCoalescer[str] = KeyedRetryCoalescer(
            AsyncRetrying(
                stop=stop_after_attempt(3),
                wait=wait_fixed(0),
                reraise=True,
            )
        )

        waiter = asyncio.create_task(coalescer.run("rate", backend, timeout=0.2))
        await second_attempt.wait()

        with pytest.raises(asyncio.TimeoutError):
            await waiter

        assert cancelled.is_set()
        assert coalescer.active_keys == frozenset()
        assert attempts == 2

    asyncio.run(scenario())


def test_explicit_cancel_source_only_detaches_its_caller() -> None:
    async def scenario() -> None:
        attempts = 0
        entered = asyncio.Event()
        release = asyncio.Event()

        async def backend() -> str:
            nonlocal attempts
            attempts += 1
            entered.set()
            await release.wait()
            return "rate"

        coalescer: KeyedRetryCoalescer[str] = KeyedRetryCoalescer(
            AsyncRetrying(reraise=True)
        )
        cancel = asyncio.Event()

        first = asyncio.create_task(
            coalescer.run("rate", backend, timeout=10, cancel=cancel)
        )
        second = asyncio.create_task(coalescer.run("rate", backend, timeout=10))

        await entered.wait()
        await wait_until(lambda: coalescer.subscriber_count("rate") >= 2)

        cancel.set()
        with pytest.raises(asyncio.CancelledError):
            await first

        release.set()
        assert await second == "rate"
        assert attempts == 1

    asyncio.run(scenario())


def test_different_keys_do_not_coalesce() -> None:
    async def scenario() -> None:
        calls: list[str] = []
        entered = asyncio.Event()
        release = asyncio.Event()

        async def backend(key: str) -> str:
            calls.append(key)
            entered.set()
            await release.wait()
            return key

        coalescer: KeyedRetryCoalescer[str] = KeyedRetryCoalescer(
            AsyncRetrying(reraise=True)
        )

        first = asyncio.create_task(coalescer.run("usd", backend, "usd", timeout=5))
        second = asyncio.create_task(coalescer.run("eur", backend, "eur", timeout=5))

        await entered.wait()
        await wait_until(lambda: len(calls) >= 2)
        release.set()

        assert await asyncio.gather(first, second) == ["usd", "eur"]
        assert calls == ["usd", "eur"]

    asyncio.run(scenario())


def test_shared_failure_reaches_every_subscriber_once() -> None:
    async def scenario() -> None:
        attempts = 0
        allow = asyncio.Event()

        async def backend() -> str:
            nonlocal attempts
            attempts += 1
            await allow.wait()
            raise ValueError("rate unavailable")

        coalescer: KeyedRetryCoalescer[str] = KeyedRetryCoalescer(
            AsyncRetrying(
                stop=stop_after_attempt(2),
                wait=wait_fixed(0),
                reraise=True,
            )
        )

        first = asyncio.create_task(coalescer.run("rate", backend, timeout=5))
        second = asyncio.create_task(coalescer.run("rate", backend, timeout=5))

        await wait_until(lambda: coalescer.subscriber_count("rate") >= 2)
        allow.set()

        first_result, second_result = await asyncio.gather(
            first, second, return_exceptions=True
        )
        assert isinstance(first_result, ValueError)
        assert isinstance(second_result, ValueError)
        assert attempts == 2

    asyncio.run(scenario())


def test_last_cancel_wins_over_baseexception_retry_policy() -> None:
    async def scenario() -> None:
        attempts = 0
        entered = asyncio.Event()
        cancelled = asyncio.Event()

        async def backend() -> str:
            nonlocal attempts
            attempts += 1
            entered.set()
            try:
                await asyncio.sleep(30)
            finally:
                cancelled.set()
            return "rate"

        coalescer: KeyedRetryCoalescer[str] = KeyedRetryCoalescer(
            AsyncRetrying(
                stop=stop_after_attempt(3),
                wait=wait_fixed(0),
                retry=retry_if_exception_type(BaseException),
                reraise=True,
            )
        )

        waiter = asyncio.create_task(coalescer.run("rate", backend, timeout=10))
        await entered.wait()
        waiter.cancel()

        with pytest.raises(asyncio.CancelledError):
            await waiter

        assert cancelled.is_set()
        assert attempts == 1
        assert coalescer.active_keys == frozenset()

    asyncio.run(scenario())


def test_decorated_retry_callable_is_not_wrapped_again() -> None:
    async def scenario() -> None:
        attempts = 0

        @retry(stop=stop_after_attempt(2), wait=wait_fixed(0), reraise=True)
        async def backend() -> str:
            nonlocal attempts
            attempts += 1
            if attempts == 1:
                raise ValueError("rate not ready")
            return "rate"

        coalescer: KeyedRetryCoalescer[str] = KeyedRetryCoalescer()
        first = asyncio.create_task(coalescer.run("rate", backend, timeout=5))
        second = asyncio.create_task(coalescer.run("rate", backend, timeout=5))

        assert await asyncio.gather(first, second) == ["rate", "rate"]
        assert attempts == 2

    asyncio.run(scenario())
