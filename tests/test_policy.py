import asyncio
import typing

import pytest

from tenacity import (
    PolicySwitch,
    RetryError,
    RetryPolicy,
    policy_switch,
    retry,
    retry_if_exception_type,
    stop_after_attempt,
    wait_fixed,
)


class RateLimitError(Exception):
    pass


class BusinessError(Exception):
    pass


def _switch() -> PolicySwitch:
    return policy_switch(
        normal=RetryPolicy(
            "normal",
            retry=retry_if_exception_type(BusinessError),
            stop=stop_after_attempt(3),
            wait=wait_fixed(1),
        ),
        slow=RetryPolicy(
            "slow",
            retry=retry_if_exception_type(RateLimitError),
            stop=stop_after_attempt(2),
            wait=wait_fixed(5),
        ),
    )


def test_rate_limit_switches_to_slow_policy_and_its_stop_wins() -> None:
    responses = [RateLimitError("r1"), RateLimitError("r2")]
    calls: list[str] = []
    waits: list[float] = []
    reported: list[tuple[str | None, str | None, str | None]] = []

    def sleep(seconds: float) -> None:
        waits.append(seconds)

    def capture(retry_state: typing.Any) -> typing.Any:
        reported.append(
            (
                retry_state.current_policy_name,
                retry_state.next_policy_name,
                retry_state.stop_reason,
            )
        )
        raise retry_state.outcome.exception()

    @retry(policy_switch=_switch(), sleep=sleep, retry_error_callback=capture)
    def call() -> None:
        exception = responses.pop(0)
        calls.append(str(exception))
        raise exception

    with pytest.raises(RateLimitError):
        call()

    assert calls == ["r1", "r2"]
    assert waits == [5]
    assert reported == [("slow", "slow", "stop_condition")]


def test_normal_business_attempt_count_survives_a_rate_limit_detour() -> None:
    responses = [
        BusinessError("b1"),
        RateLimitError("r1"),
        BusinessError("b2"),
        BusinessError("b3"),
    ]
    calls: list[str] = []
    waits: list[float] = []
    policies: list[str | None] = []

    def sleep(seconds: float) -> None:
        waits.append(seconds)

    def capture(retry_state: typing.Any) -> typing.Any:
        policies.append(retry_state.current_policy_name)
        raise retry_state.outcome.exception()

    @retry(policy_switch=_switch(), sleep=sleep, retry_error_callback=capture)
    def call() -> None:
        exception = responses.pop(0)
        calls.append(str(exception))
        raise exception

    with pytest.raises(BusinessError):
        call()

    assert calls == ["b1", "r1", "b2", "b3"]
    assert waits == [1, 5, 1]
    assert policies == ["normal"]


def test_most_specific_policy_wins_when_a_catch_all_also_matches() -> None:
    calls = 0

    def sleep(_: float) -> None:
        pass

    switch = policy_switch(
        {
            "normal": RetryPolicy(
                retry=retry_if_exception_type(Exception),
                stop=stop_after_attempt(1),
            ),
            "slow": RetryPolicy(
                retry=retry_if_exception_type(RateLimitError),
                stop=stop_after_attempt(1),
            ),
        }
    )

    @retry(policy_switch=switch, sleep=sleep)
    def call() -> None:
        nonlocal calls
        calls += 1
        raise RateLimitError

    with pytest.raises(RetryError):
        call()
    assert calls == 1
    assert call.retry.statistics["policy"] == "slow"


def test_async_policy_switching() -> None:
    async def run() -> None:
        responses = [
            BusinessError("b1"),
            RateLimitError("r1"),
            BusinessError("b2"),
            BusinessError("b3"),
        ]
        calls: list[str] = []
        waits: list[float] = []

        async def sleep(seconds: float) -> None:
            waits.append(seconds)

        @retry(policy_switch=_switch(), sleep=sleep, reraise=True)
        async def call() -> None:
            exception = responses.pop(0)
            calls.append(str(exception))
            raise exception

        with pytest.raises(BusinessError):
            await call()

        assert calls == ["b1", "r1", "b2", "b3"]
        assert waits == [1, 5, 1]
        assert call.retry.statistics["policy"] == "normal"
        assert call.retry.statistics["stop_reason"] == "stop_condition"

    asyncio.run(run())
