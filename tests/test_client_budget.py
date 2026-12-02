import asyncio
from unittest import mock

import pytest

import aiohttp
from aiohttp.budget import BudgetPhase, EndToEndBudget
from aiohttp.client import ClientSession
from aiohttp.client_exceptions import EndToEndBudgetExceeded
from aiohttp.client_middlewares import ClientHandlerType
from aiohttp.client_reqrep import ClientRequest, ClientResponse, ClientTimeout
from aiohttp.connector import Connection
from aiohttp.tracing import Trace


def test_top_level_exports() -> None:
    assert aiohttp.EndToEndBudget is EndToEndBudget
    assert aiohttp.EndToEndBudgetExceeded is EndToEndBudgetExceeded
    assert aiohttp.BudgetPhase is BudgetPhase


class FakeClock:
    """Deterministic monotonic clock for controlled wait points."""

    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


def _make_response(clock: FakeClock, first_read: float) -> mock.MagicMock:
    resp = mock.create_autospec(ClientResponse, spec_set=True, instance=True)
    resp.status = 200
    resp._raw_cookie_headers = None

    async def start(conn: Connection) -> mock.MagicMock:
        # Controlled wait point: reading the response head takes first_read.
        clock.advance(first_read)
        return resp

    resp.start = mock.AsyncMock(side_effect=start)
    return resp


def test_budget_tracks_remaining_time() -> None:
    clock = FakeClock()
    budget = EndToEndBudget(2.0, clock=clock)
    assert budget.total == 2.0
    assert budget.remaining == 2.0
    assert not budget.expired
    clock.advance(0.5)
    assert budget.remaining == 1.5
    clock.advance(1.5)
    assert budget.expired
    assert budget.remaining == 0.0
    with pytest.raises(EndToEndBudgetExceeded):
        budget.raise_if_expired()


def test_budget_requires_positive_total() -> None:
    with pytest.raises(ValueError, match="positive"):
        EndToEndBudget(0)
    with pytest.raises(ValueError, match="positive"):
        EndToEndBudget(-1)


def test_budget_phases_recorded_only_when_enabled() -> None:
    clock = FakeClock()
    budget = EndToEndBudget(5.0, clock=clock)
    with budget.track("connect"):
        clock.advance(0.5)
    assert budget.phases == ()

    timed = EndToEndBudget(5.0, record_phases=True, clock=clock)
    with timed.track("connect"):
        clock.advance(0.5)
    (phase,) = timed.phases
    assert phase.name == "connect"
    assert phase.duration == 0.5


def test_budget_describe_aggregates_phases() -> None:
    clock = FakeClock()
    budget = EndToEndBudget(4.0, record_phases=True, clock=clock)
    with budget.track("connect"):
        clock.advance(1.0)
    with budget.track("first_read"):
        clock.advance(0.5)
    assert budget.describe() == (
        "1.500s elapsed; consumed by connect=1.000s, first_read=0.500s"
    )


def test_budget_describe_without_recorded_phases() -> None:
    clock = FakeClock()
    budget = EndToEndBudget(1.0, clock=clock)
    clock.advance(1.0)
    assert "record_phases=True" in str(budget.exceeded())


async def test_middleware_subrequests_share_one_budget() -> None:
    """The scheduling-service scenario: a middleware fetches holidays and
    then forwards the original request; both must share one deadline."""
    clock = FakeClock()
    budget = EndToEndBudget(2.0, record_phases=True, clock=clock)
    responses = [_make_response(clock, 0.4), _make_response(clock, 0.4)]
    connect_delays = []
    seen_requests = []

    async def connect(
        req: ClientRequest, traces: list[Trace], timeout: ClientTimeout
    ) -> Connection:
        # Controlled wait point: a cold connection costs 0.8s, a pooled
        # one is free.
        delay = 0.8 if not connect_delays else 0.0
        connect_delays.append(delay)
        clock.advance(delay)
        seen_requests.append(req)
        return mock.MagicMock(spec=Connection)

    async def scheduling_middleware(
        req: ClientRequest, handler: ClientHandlerType
    ) -> ClientResponse:
        async with req._session.get(
            "http://rules.local/holidays", budget=req.budget
        ) as holidays:
            await holidays.read()
        return await handler(req)

    async with ClientSession() as session:
        assert session._connector is not None
        with mock.patch.object(session._connector, "connect", connect):
            with mock.patch.object(ClientRequest, "_send", side_effect=responses):
                resp = await session.get(
                    "http://service.local/schedule",
                    budget=budget,
                    middlewares=(scheduling_middleware,),
                )

    assert resp is responses[1]
    assert connect_delays == [0.8, 0.0]
    # Both the sub-request and the forwarded request ran under the budget.
    assert all(req.budget is budget for req in seen_requests)
    # 2.0 - (0.8 cold connect + 0.4 read + 0.0 reused connect + 0.4 read)
    assert budget.remaining == pytest.approx(0.4)
    names = [phase.name for phase in budget.phases]
    assert names == ["connect", "first_read", "subrequest"] * 2
    connects = [phase.duration for phase in budget.phases if phase.name == "connect"]
    assert connects[0] == pytest.approx(0.8)
    # The reused connection did not restart the clock.
    assert connects[1] == pytest.approx(0.0)


async def test_budget_exhaustion_reports_where_time_went() -> None:
    clock = FakeClock()
    budget = EndToEndBudget(1.0, record_phases=True, clock=clock)

    async def connect(
        req: ClientRequest, traces: list[Trace], timeout: ClientTimeout
    ) -> Connection:
        # Controlled wait point: the cold connection eats the whole budget.
        clock.advance(1.0)
        return mock.MagicMock(spec=Connection)

    async with ClientSession() as session:
        assert session._connector is not None
        with mock.patch.object(session._connector, "connect", connect):
            with pytest.raises(EndToEndBudgetExceeded) as exc_info:
                await session.get("http://service.local/schedule", budget=budget)

    exc = exc_info.value
    assert exc.budget is budget
    assert isinstance(exc, asyncio.TimeoutError)
    message = str(exc)
    assert "budget of 1.000s exhausted" in message
    assert "connect=1.000s" in message


async def test_budget_already_expired_fails_fast() -> None:
    clock = FakeClock()
    budget = EndToEndBudget(1.0, record_phases=True, clock=clock)
    clock.advance(2.0)
    connect = mock.AsyncMock()

    async with ClientSession() as session:
        assert session._connector is not None
        with mock.patch.object(session._connector, "connect", connect):
            with pytest.raises(EndToEndBudgetExceeded):
                await session.get("http://service.local/schedule", budget=budget)

    connect.assert_not_called()


async def test_sequential_requests_cold_then_reused_connection() -> None:
    """One cold connection and one pool reuse share a single clock."""
    clock = FakeClock()
    budget = EndToEndBudget(2.0, record_phases=True, clock=clock)
    responses = [_make_response(clock, 0.3), _make_response(clock, 0.3)]
    connect_delays = []

    async def connect(
        req: ClientRequest, traces: list[Trace], timeout: ClientTimeout
    ) -> Connection:
        # Controlled wait point: the first call is a cold connection, the
        # second one comes straight from the pool.
        delay = 0.8 if not connect_delays else 0.0
        connect_delays.append(delay)
        clock.advance(delay)
        return mock.MagicMock(spec=Connection)

    async with ClientSession() as session:
        assert session._connector is not None
        with mock.patch.object(session._connector, "connect", connect):
            with mock.patch.object(ClientRequest, "_send", side_effect=responses):
                await session.get("http://service.local/schedule", budget=budget)
                remaining_after_first = budget.remaining
                await session.get("http://service.local/schedule", budget=budget)

    assert connect_delays == [0.8, 0.0]
    assert remaining_after_first == pytest.approx(2.0 - 0.8 - 0.3)
    # The reused connection kept counting down from the same deadline
    # instead of restarting the clock at 2.0s.
    assert budget.remaining == pytest.approx(remaining_after_first - 0.3)


async def test_budget_exhaustion_during_first_read() -> None:
    clock = FakeClock()
    budget = EndToEndBudget(1.0, record_phases=True, clock=clock)
    responses = [_make_response(clock, 0.6)]

    async def connect(
        req: ClientRequest, traces: list[Trace], timeout: ClientTimeout
    ) -> Connection:
        # Controlled wait point: the cold connection burns 0.6s.
        clock.advance(0.6)
        return mock.MagicMock(spec=Connection)

    async with ClientSession() as session:
        assert session._connector is not None
        with mock.patch.object(session._connector, "connect", connect):
            with mock.patch.object(ClientRequest, "_send", side_effect=responses):
                with pytest.raises(EndToEndBudgetExceeded) as exc_info:
                    await session.get("http://service.local/schedule", budget=budget)

    message = str(exc_info.value)
    assert "connect=0.600s" in message
    assert "first_read=0.600s" in message
