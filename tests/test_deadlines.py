from __future__ import annotations

import threading

import pytest

import dramatiq
from dramatiq import pipeline
from dramatiq.deadline import FakeClock, use_clock
from dramatiq.middleware import Deadlines
from dramatiq.results import Results
from dramatiq.results.backends import StubBackend
from dramatiq.results.errors import ResultFailure


def _deadlines_middleware(broker) -> Deadlines:
    return next(middleware for middleware in broker.middleware if isinstance(middleware, Deadlines))


def test_pipeline_deadline_expires_after_second_step_and_stops_success_chain(stub_broker, stub_worker):
    # Given a result backend so the terminal deadline outcome is observable
    backend = StubBackend()
    stub_broker.add_middleware(Results(backend=backend, store_results=True))

    # And a fake clock that only advances when the test moves it
    clock = FakeClock(start=1_700_000_000_000)

    # Synchronization points so the second step can wait "inside" the
    # pipeline while the test advances the fake clock past the deadline.
    second_started = threading.Event()
    release_second = threading.Event()
    calls: list[str] = []
    deadline_notifications: list[dict] = []
    success_calls: list[object] = []

    @dramatiq.actor
    def review_step_one(ticket):
        calls.append("one")
        return ticket

    @dramatiq.actor
    def review_step_two(ticket):
        calls.append("two")
        second_started.set()
        release_second.wait(timeout=10)
        return "checked"

    @dramatiq.actor
    def review_step_three(payload):
        calls.append("three")
        return payload

    @dramatiq.actor
    def on_deadline(message_data, deadline_data):
        deadline_notifications.append(deadline_data)

    @dramatiq.actor
    def on_success(message_data, result):
        success_calls.append(result)

    deadline = clock.now_millis() + 10_000

    with use_clock(clock):
        # A three-step review pipeline with one package-wide deadline.
        pipe = pipeline(
            [
                review_step_one.message("ticket-42"),
                review_step_two.message_with_options(
                    on_success=on_success,
                    on_deadline_exceeded=on_deadline,
                ),
                review_step_three.message(),
            ],
            deadline=deadline,
        )
        pipe.run()

        # The first step succeeds and the second step is waiting.
        assert second_started.wait(timeout=10), "second step never started"

        # Time passes beyond the review deadline, then the waiting step
        # is allowed to finish.
        clock.advance(11_000)
        release_second.set()

        stub_broker.join("default", fail_fast=False, timeout=20_000)
        stub_worker.join()

    # Then the first two steps ran but the third actor was never called.
    assert calls == ["one", "two"]

    # And the deadline expiry was recorded as an observable terminal event.
    deadlines = _deadlines_middleware(stub_broker)
    assert len(deadlines.events) == 1
    event = deadlines.events[0]
    assert event["actor_name"] == "review_step_two"
    assert event["deadline"] == deadline
    assert event["now"] >= deadline
    assert event["phase"] == "after_process"
    assert event["callback"] == "on_deadline"

    # The deadline callback actor received the terminal payload.
    assert len(deadline_notifications) == 1
    notification = deadline_notifications[0]
    assert notification["type"] == "DeadlineExceeded"
    assert notification["deadline"] == deadline
    assert notification["phase"] == "after_process"

    # The success callback on the expired step did not run.
    assert success_calls == []

    # The expired step's result backend entry is the terminal DeadlineExceeded.
    with pytest.raises(ResultFailure) as exc_info:
        pipe.messages[1].get_result(backend=backend)
    assert exc_info.value.orig_exc_type == "DeadlineExceeded"


def test_deadline_set_on_first_message_propagates_through_pipeline(stub_broker, stub_worker):
    # Given a fake clock and a three-step pipeline where the deadline is
    # only attached to the first message
    clock = FakeClock(start=10_000)
    second_started = threading.Event()
    release_second = threading.Event()
    calls: list[str] = []

    @dramatiq.actor
    def step_one(value):
        calls.append("one")
        return value

    @dramatiq.actor
    def step_two(value):
        calls.append("two")
        second_started.set()
        release_second.wait(timeout=10)
        return value

    @dramatiq.actor
    def step_three(value):
        calls.append("three")

    deadline = clock.now_millis() + 10_000
    with use_clock(clock):
        first = step_one.message_with_options(args=("ticket-1",), deadline=deadline)
        pipe = pipeline([first, step_two.message(), step_three.message()])
        pipe.run()

        assert second_started.wait(timeout=10)
        clock.advance(11_000)
        release_second.set()

        stub_broker.join("default", fail_fast=False, timeout=20_000)
        stub_worker.join()

    # The deadline propagated to the second hop and stopped the chain.
    assert calls == ["one", "two"]
    event = _deadlines_middleware(stub_broker).events[0]
    assert event["actor_name"] == "step_two"
    assert event["deadline"] == deadline


def test_downstream_deadline_can_explicitly_tighten_propagated_deadline(stub_broker, stub_worker):
    # Given an upstream deadline of 10 seconds and a tighter 5 second
    # deadline on the second step
    clock = FakeClock(start=0)
    second_started = threading.Event()
    release_second = threading.Event()
    calls: list[str] = []

    @dramatiq.actor
    def step_one(value):
        calls.append("one")
        return value

    @dramatiq.actor
    def step_two(value):
        calls.append("two")
        second_started.set()
        release_second.wait(timeout=10)
        return value

    @dramatiq.actor
    def step_three(value):
        calls.append("three")

    upstream_deadline = clock.now_millis() + 10_000
    tighter_deadline = clock.now_millis() + 5_000

    with use_clock(clock):
        pipe = pipeline(
            [
                step_one.message_with_options(args=("ticket-1",), deadline=upstream_deadline),
                step_two.message_with_options(deadline=tighter_deadline),
                step_three.message(),
            ]
        )
        pipe.run()

        assert second_started.wait(timeout=10)
        # Only 6 seconds elapse: past the tighter deadline but not the
        # upstream one.
        clock.advance(6_000)
        release_second.set()

        stub_broker.join("default", fail_fast=False, timeout=20_000)
        stub_worker.join()

    assert calls == ["one", "two"]
    event = _deadlines_middleware(stub_broker).events[0]
    assert event["actor_name"] == "step_two"
    assert event["deadline"] == tighter_deadline


def test_message_already_past_deadline_is_not_called_and_is_observable(stub_broker, stub_worker):
    # Given a result backend and a clock that already sits past a
    # message's deadline
    backend = StubBackend()
    stub_broker.add_middleware(Results(backend=backend, store_results=True))

    clock = FakeClock(start=5_000)
    calls: list[int] = []
    notifications: list[dict] = []

    @dramatiq.actor
    def doomed():
        calls.append(1)

    @dramatiq.actor
    def report_deadline(message_data, deadline_data):
        notifications.append(deadline_data)

    with use_clock(clock):
        message = doomed.send_with_options(
            deadline=clock.now_millis() - 1_000,
            on_deadline_exceeded=report_deadline,
        )
        stub_broker.join("default", fail_fast=False, timeout=20_000)
        stub_worker.join()

    # The actor itself must never run.
    assert calls == []

    # The before-processing expiry was recorded and the callback fired.
    deadlines = _deadlines_middleware(stub_broker)
    assert len(deadlines.events) == 1
    assert deadlines.events[0]["phase"] == "before_process"
    assert len(notifications) == 1
    assert notifications[0]["phase"] == "before_process"

    # And the terminal outcome is readable from the result backend.
    with pytest.raises(ResultFailure) as exc_info:
        message.get_result(backend=backend)
    assert exc_info.value.orig_exc_type == "DeadlineExceeded"


def test_messages_without_deadline_keep_original_retry_mechanism(stub_broker, stub_worker):
    # Given an actor that fails twice and succeeds on its third attempt,
    # configured with the ordinary retry options
    attempts: list[int] = []

    @dramatiq.actor(max_retries=3, min_backoff=1, max_backoff=10)
    def flaky():
        attempts.append(1)
        if len(attempts) < 3:
            raise RuntimeError("temporary failure")
        return "ok"

    flaky.send()

    # When the queue is joined (no dead letters expected)
    stub_broker.join(flaky.queue_name, timeout=20_000)
    stub_worker.join()

    # Then the original retry/backoff mechanism produced exactly three
    # attempts and no deadline events.
    assert attempts == [1, 1, 1]
    assert _deadlines_middleware(stub_broker).events == []


def test_deadline_with_remaining_time_still_allows_ordinary_retries(stub_broker, stub_worker):
    # Given a deadline far in the future on a fake clock and an actor
    # that fails twice before succeeding
    clock = FakeClock(start=0)
    attempts: list[int] = []

    @dramatiq.actor(max_retries=3, min_backoff=1, max_backoff=10)
    def flaky_with_deadline():
        attempts.append(1)
        if len(attempts) < 3:
            raise RuntimeError("temporary failure")
        return "ok"

    with use_clock(clock):
        flaky_with_deadline.send_with_options(deadline=clock.now_millis() + 60_000)
        stub_broker.join(flaky_with_deadline.queue_name, timeout=20_000)
        stub_worker.join()

    # Retries follow the original mechanism while the deadline is still
    # in the future, and no expiry event is recorded.
    assert attempts == [1, 1, 1]
    assert _deadlines_middleware(stub_broker).events == []


def test_deadline_helpers_normalize_inputs_and_tighten():
    from datetime import timedelta

    from dramatiq.deadline import (
        is_deadline_exceeded,
        normalize_deadline_options,
        resolve_deadline,
        tighten_deadline,
    )

    clock = FakeClock(start=1_000)

    assert resolve_deadline(deadline=2_000) == 2_000
    assert resolve_deadline(deadline_timeout=500, clock=clock) == 1_500
    assert resolve_deadline(deadline=2_000, deadline_timeout=500, clock=clock) == 1_500
    assert resolve_deadline(deadline=timedelta(milliseconds=250), clock=clock) == 1_250

    assert tighten_deadline(None, 5_000, 10_000, 3_000) == 3_000
    assert tighten_deadline(None, None) is None

    assert is_deadline_exceeded(1_000, now_millis=1_000) is True
    assert is_deadline_exceeded(1_001, now_millis=1_000) is False

    options = {"deadline_timeout": 42, "unrelated": "value"}
    normalize_deadline_options(options, clock=clock)
    assert options == {"deadline": 1_042, "unrelated": "value"}


def test_message_construction_resolves_relative_deadline_once():
    from dramatiq.message import Message

    clock = FakeClock(start=0)
    with use_clock(clock):
        message = Message(
            queue_name="default",
            actor_name="actor",
            args=(),
            kwargs={},
            options={"deadline_timeout": 1000},
        )
        assert message.deadline == 1_000

        # Re-normalizing an already-absolute deadline must not extend it.
        message.options["deadline_timeout"] = 1000
        normalized = Message.decode(message.encode())
        assert normalized.deadline == 1_000
        assert "deadline_timeout" not in normalized.options


def test_pipeline_accepts_relative_deadline_timeout(stub_broker):
    clock = FakeClock(start=0)

    @dramatiq.actor
    def add(x):
        return x

    with use_clock(clock):
        pipe = pipeline([add.message(1), add.message(2)], deadline_timeout=5_000)
        assert all(message.deadline == 5_000 for message in pipe.messages)

        pipe.run(deadline_timeout=1_000)
        assert pipe.messages[0].deadline == 1_000
