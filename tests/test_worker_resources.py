from __future__ import annotations

import threading
import time

import pytest

import dramatiq
from dramatiq.brokers.stub import StubBroker
from dramatiq.errors import Retry
from dramatiq.middleware import Retries, TimeLimit, TimeLimitExceeded, default_middleware
from dramatiq.middleware.resources import ResourceLimits
from dramatiq.worker import Worker


def wait_until(predicate, timeout=2.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.005)
    raise AssertionError("timed out waiting for condition")


def resource_broker():
    broker = StubBroker(middleware=[m() for m in default_middleware] + [ResourceLimits()])
    dramatiq.set_broker(broker)
    return broker


@pytest.mark.parametrize(
    "claim_sequence",
    ["large-small", "small-large", "same-queue-small-after-large"],
)
def test_worker_reserves_multiple_resources_across_two_queues(claim_sequence):
    broker = resource_broker()
    start_order = []
    results = []
    large_started = threading.Event()
    small_started = threading.Event()
    release_large = threading.Event()
    release_small = threading.Event()
    queue_name = "acoustic" if claim_sequence == "same-queue-small-after-large" else "compatible"

    @dramatiq.actor(queue_name="acoustic", resources={"cells": 4, "extensions": 1})
    def large(task_id):
        start_order.append(("large", task_id))
        results.append(("large", task_id))
        large_started.set()
        release_large.wait(2)

    @dramatiq.actor(queue_name=queue_name, resources={"cells": 1})
    def small(task_id):
        start_order.append(("small", task_id))
        results.append(("small", task_id))
        small_started.set()
        release_small.wait(2)

    worker = Worker(
        broker,
        resources={"cells": 4, "extensions": 2},
        worker_threads=4,
        worker_timeout=50,
    )
    worker.start()

    try:
        if claim_sequence == "large-small":
            large.send(1)
            small.send(1)
            wait_until(large_started.is_set)
            assert start_order == [("large", 1)]
            assert worker.resource_manager.allocated == {"cells": 4, "extensions": 1}
            allocated = worker.resource_manager.allocated
            capacity = worker.resource_manager.resources
            assert sum(allocated.values()) <= sum(capacity.values())
            release_large.set()
            wait_until(small_started.is_set)
        else:
            if claim_sequence == "small-large":
                small.send(1)
                large.send(1)
            else:
                large.send(1)
                small.send(1)
            if claim_sequence == "same-queue-small-after-large":
                wait_until(large_started.is_set)
                assert start_order == [("large", 1)]
                release_large.set()
                wait_until(small_started.is_set)
            else:
                wait_until(small_started.is_set)
                assert not large_started.is_set()
                release_small.set()
                wait_until(large_started.is_set)

        release_small.set()
        release_large.set()
        broker.join("acoustic", fail_fast=False)
        if queue_name == "compatible":
            broker.join("compatible", fail_fast=False)
        worker.join()

        assert worker.resource_manager.allocated == {"cells": 0, "extensions": 0}
        assert set(results) == {("large", 1), ("small", 1)}
        assert len(start_order) == 2
    finally:
        release_large.set()
        release_small.set()
        worker.stop()
        broker.close()


def test_worker_runs_compatible_small_tasks_without_starving_large_task():
    broker = resource_broker()
    start_order = []
    release_small = threading.Event()

    @dramatiq.actor(queue_name="acoustic", resources={"cells": 4})
    def large():
        start_order.append("large")

    @dramatiq.actor(queue_name="acoustic", resources={"cells": 1})
    def same_queue_small():
        start_order.append("same-queue-small")

    @dramatiq.actor(queue_name="compatible", resources={"cells": 1}, max_retries=0)
    def other_queue_small():
        start_order.append("other-queue-small")
        release_small.wait(2)

    worker = Worker(broker, resources={"cells": 4}, worker_threads=4, worker_timeout=50)
    worker.start()

    try:
        other_queue_small.send()
        wait_until(lambda: "other-queue-small" in start_order)
        large.send()
        same_queue_small.send()

        time.sleep(0.1)
        assert "same-queue-small" not in start_order

        release_small.set()
        wait_until(lambda: "large" in start_order)
        broker.join("acoustic")
        broker.join("compatible")
        worker.join()
        assert set(start_order) == {"other-queue-small", "large", "same-queue-small"}
        assert start_order.index("large") < start_order.index("same-queue-small")
        assert worker.resource_manager.allocated == {"cells": 0}
    finally:
        release_small.set()
        worker.stop()
        broker.close()


def test_worker_requeues_deferred_message_on_stop():
    broker = resource_broker()
    release_small = threading.Event()
    small_started = threading.Event()

    @dramatiq.actor(queue_name="acoustic", resources={"cells": 4})
    def large():
        pass

    @dramatiq.actor(queue_name="compatible", resources={"cells": 1})
    def other_queue_small():
        small_started.set()
        release_small.wait(0.1)

    worker = Worker(broker, resources={"cells": 4}, worker_threads=2, worker_timeout=20)
    worker.start()

    try:
        other_queue_small.send()
        wait_until(small_started.is_set)
        large.send()
        wait_until(lambda: worker.work_queue.blocked_items)
    finally:
        worker.stop()
        release_small.set()

    queue = broker.queues["acoustic"]
    assert queue.qsize() == 1
    assert queue.unfinished_tasks == 1
    broker.close()


@pytest.mark.parametrize("failure", ["error", "retry", "timeout"])
def test_worker_releases_resources_after_failure_retry_and_timeout(failure):
    broker = StubBroker(middleware=[TimeLimit(), Retries(), ResourceLimits()])
    dramatiq.set_broker(broker)
    attempts = []
    started = threading.Event()
    release = threading.Event()

    @dramatiq.actor(
        queue_name="acoustic",
        resources={"cells": 4},
        max_retries=1,
        min_backoff=20,
        max_backoff=20,
        time_limit=100,
    )
    def flaky():
        attempts.append(1)
        started.set()
        if len(attempts) == 1:
            if failure == "error":
                raise RuntimeError("boom")
            if failure == "retry":
                raise Retry(delay=20)
            release.wait(2)
            raise TimeLimitExceeded()

    worker = Worker(broker, resources={"cells": 4}, worker_threads=2, worker_timeout=50)
    broker.emit_after("process_boot")
    worker.start()

    try:
        flaky.send()
        started.wait(2)
        assert worker.resource_manager.allocated == {"cells": 4}

        if failure == "timeout":
            release.set()

        broker.join("acoustic", fail_fast=False)
        worker.join()
        assert len(attempts) == 2
        assert worker.resource_manager.allocated == {"cells": 0}
    finally:
        release.set()
        worker.stop()
        broker.flush_all()
        broker.close()
