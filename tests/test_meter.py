from __future__ import annotations

import asyncio
import gc
import json
import os
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import blinker
import pytest
from blinker import CallNode
from blinker import CallStatus
from blinker import Meter
from blinker.meter import DEFAULT_OWNER

REPO_ROOT = Path(__file__).resolve().parent.parent
DEMO_SCRIPT = REPO_ROOT / "examples" / "meter_trace_demo.py"


def build_chain() -> tuple[
    Meter, blinker.NamedSignal, blinker.NamedSignal, dict, list[str]
]:
    """Build the headline A outer-calls-B, B recursively calls A chain."""
    post = blinker.NamedSignal("test.image.postprocess")
    route = blinker.NamedSignal("test.image.route")
    meter = Meter(name="test-chain")
    image = {"id": "IMG-001", "hops": 0}
    calls: list[str] = []

    def plugin_a(sender: object, **kwargs: object) -> None:
        calls.append("A")
        if image["hops"] == 0:
            route.send(image)

    def plugin_b(sender: object, **kwargs: object) -> None:
        calls.append("B")
        image["hops"] += 1
        post.send(image)

    post.connect(plugin_a, owner="A", weak=False)
    route.connect(plugin_b, owner="B", weak=False)
    return meter, post, route, image, calls


def test_headline_chain_tree_and_reconciliation() -> None:
    meter, post, _route, image, calls = build_chain()

    with meter:
        results = post.send(image)

    assert calls == ["A", "B", "A"]
    assert len(results) == 1  # only the outer post signal has A

    events = meter.events
    assert [event.owner for event in events] == ["A", "B", "A"]
    assert meter.counts_by_owner() == {"A": 2, "B": 1}

    reconciliation = meter.reconcile()
    assert reconciliation.balanced
    assert (
        reconciliation.events,
        reconciliation.owner_billed,
        reconciliation.status_accounted,
        reconciliation.dispatches,
    ) == (3, 3, 3, 3)
    meter.assert_reconciled()

    bills = meter.bills()
    assert bills["A"].total == 2
    assert bills["A"].success == 2
    assert bills["A"].sync_calls == 2
    assert bills["A"].nested_calls == 1
    assert bills["B"].total == 1
    assert bills["B"].nested_calls == 1

    first_a, b, recursive_a = events
    assert first_a.parent_event_id is None
    assert b.parent_event_id == first_a.event_id
    assert recursive_a.parent_event_id == b.event_id
    assert len({event.trace_id for event in events}) == 1

    dispatches = meter.dispatches
    d1, d2, d3 = dispatches
    assert d1.parent_dispatch_id is None
    assert d2.parent_dispatch_id == d1.dispatch_id
    assert d3.parent_dispatch_id == d2.dispatch_id
    assert [dispatch.mode for dispatch in dispatches] == ["sync"] * 3
    assert all(dispatch.status is CallStatus.SUCCESS for dispatch in dispatches)

    roots = meter.tree()
    assert len(roots) == 1
    root = roots[0]
    assert root.record.owner == "A"
    assert len(root.children) == 1
    assert root.children[0].record.owner == "B"
    assert len(root.children[0].children) == 1
    assert root.children[0].children[0].record.owner == "A"

    rendered = meter.render_tree()
    assert "owner=A" in rendered
    assert "owner=B" in rendered
    assert first_a.event_id in rendered
    assert b.event_id in rendered
    assert recursive_a.event_id in rendered
    assert "nested" in rendered
    report = meter.report()
    assert "Owner bills" in report and "balanced=True" in report


def test_demo_script_is_a_self_checking_walkthrough() -> None:
    result = subprocess.run(
        [sys.executable, str(DEMO_SCRIPT)],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        timeout=60,
        env={**os.environ, "PYTHONPATH": str(REPO_ROOT / "src")},
    )
    assert result.returncode == 0, result.stderr
    assert "METER DEMO PASSED" in result.stdout
    assert "bills={'A': 2, 'B': 1}" in result.stdout
    assert "balanced=True" in result.stdout
    assert "owner=A" in result.stdout and "owner=B" in result.stdout
    assert "cancelled" in result.stdout and "error" in result.stdout


def test_no_meter_keeps_original_dispatch_behavior() -> None:
    signal = blinker.Signal()
    seen: list[object] = []
    signal.connect(lambda sender: seen.append(sender), weak=False)

    results = signal.send("payload")

    assert seen == ["payload"]
    assert results[0][0].__name__ == "<lambda>"
    assert results[0][1] is None


def test_muted_and_receiverless_dispatches_consume_no_owner_quota() -> None:
    meter = Meter()
    signal = blinker.Signal()
    signal.connect(lambda sender: None, owner="plugin", weak=False)
    empty = blinker.Signal()

    with meter:
        with signal.muted():
            assert signal.send("image") == []
        assert empty.send("image") == []

    assert meter.events == []
    assert meter.bills() == {}
    assert len(meter.dispatches) == 1
    assert meter.dispatches[0].event_count == 0
    assert meter.reconcile().balanced


def test_owner_defaults_to_unowned_when_not_declared() -> None:
    meter = Meter()
    signal = blinker.NamedSignal("test.owner-default")
    signal.connect(lambda sender: None, owner="plugin-a", weak=False)
    signal.connect(lambda sender: None, weak=False)

    with meter:
        signal.send("image")

    assert meter.counts_by_owner()["plugin-a"] == 1
    assert meter.counts_by_owner()[DEFAULT_OWNER] == 1
    assert meter.bills()[DEFAULT_OWNER].total == 1


def test_same_callback_on_multiple_sender_paths_bills_per_event() -> None:
    meter = Meter()
    signal = blinker.Signal()
    seen: list[str] = []

    def callback(sender: object) -> None:
        seen.append(str(sender))

    signal.connect(callback, sender="path-a", owner="shared-owner", weak=False)
    signal.connect(callback, sender="path-b", owner="shared-owner", weak=False)
    signal.connect(callback, sender=blinker.ANY, owner="shared-owner", weak=False)

    with meter:
        signal.send("path-a")
        signal.send("path-b")
        signal.send("path-c")

    assert seen == ["path-a", "path-b", "path-c"]
    assert len(meter.events) == 3
    assert meter.counts_by_owner() == {"shared-owner": 3}


def test_connect_via_forwards_owner() -> None:
    meter = Meter()
    signal = blinker.Signal()

    @signal.connect_via("sender-key", owner="decorated-owner")
    def receiver(sender: object) -> int:
        return 1

    with meter:
        result = signal.send("sender-key")

    assert result == [(receiver, 1)]
    assert meter.events[0].owner == "decorated-owner"


def test_context_start_stop_and_alias_activation() -> None:
    signal = blinker.Signal()
    signal.connect(lambda sender: None, owner="plugin", weak=False)

    meter = Meter()
    meter.start()
    signal.send("x")
    meter.stop()
    signal.send("x")
    assert len(meter.events) == 1

    with meter:
        signal.send("x")
    assert len(meter.events) == 2

    other = Meter()
    other.install()
    try:
        signal.send("x")
        assert len(other.events) == 1
    finally:
        other.uninstall()
    signal.send("x")
    assert len(other.events) == 1


def test_attach_detach_and_constructor_binding() -> None:
    signal = blinker.Signal()
    signal.connect(lambda sender: None, owner="attached", weak=False)
    meter = Meter()
    meter.attach(signal)

    signal.send("x")
    assert len(meter.events) == 1

    meter.detach(signal)
    signal.send("x")
    assert len(meter.events) == 1

    constructor_meter = Meter()
    constructed = blinker.Signal(meter=constructor_meter)
    constructed.connect(lambda sender: None, owner="ctor", weak=False)
    constructed.send("x")
    assert len(constructor_meter.events) == 1
    assert constructor_meter.events[0].owner == "ctor"

    named_meter = Meter()
    named = blinker.NamedSignal("test.ctor-named", meter=named_meter)
    named.connect(lambda sender: None, owner="named-ctor", weak=False)
    named.send("x")
    assert len(named_meter.events) == 1


def test_weak_receiver_cleanup_drops_owner_bookkeeping() -> None:
    signal = blinker.Signal()
    meter = Meter()
    meter.attach(signal)

    def temporary_receiver(sender: object) -> None:
        return None

    signal.connect(temporary_receiver, owner="temporary-plugin")
    receiver_id = next(iter(signal._owner_by_receiver))
    assert receiver_id in signal._owner_by_receiver
    assert signal.receivers

    del temporary_receiver

    gc.collect()
    gc.collect()

    assert receiver_id not in signal._owner_by_receiver
    assert not signal.receivers
    signal.send("image")
    assert meter.events == []


def test_receiver_error_is_recorded_and_still_propagates() -> None:
    meter = Meter()
    signal = blinker.Signal()

    def failing_receiver(sender: object) -> None:
        raise RuntimeError("boom-detail")

    signal.connect(failing_receiver, owner="bad-plugin", weak=False)

    with meter:
        with pytest.raises(RuntimeError, match="boom-detail"):
            signal.send("image")

    events = meter.events
    assert len(events) == 1
    event = events[0]
    assert event.status is CallStatus.ERROR
    assert event.failed and not event.ok and not event.cancelled
    assert event.error_type == "RuntimeError"
    assert event.error_message is not None and "boom-detail" in event.error_message
    assert meter.bills()["bad-plugin"].error == 1
    assert meter.by_status()[CallStatus.ERROR] == 1
    assert meter.reconcile().balanced
    assert meter.dispatches[0].status is CallStatus.ERROR


async def test_send_async_records_separate_traces_per_dispatch() -> None:
    meter = Meter()
    async_signal = blinker.NamedSignal("test.async-basic")
    sync_signal = blinker.Signal()

    async def async_receiver(sender: object) -> int:
        return 42

    def sync_receiver(sender: object) -> None:
        return None

    async_signal.connect(async_receiver, owner="async-plugin", weak=False)
    sync_signal.connect(sync_receiver, owner="sync-plugin", weak=False)

    with meter:
        first = await async_signal.send_async("job-1")
        second = await async_signal.send_async("job-2")
        sync_signal.send("job-sync")

    assert [value for _receiver, value in first] == [42]
    assert [value for _receiver, value in second] == [42]

    events = meter.events
    assert len(events) == 3
    assert all(event.mode == "async" for event in events[:2])
    assert events[2].mode == "sync"
    assert all(event.status is CallStatus.SUCCESS for event in events)
    trace_ids = [event.trace_id for event in events]
    assert len(set(trace_ids)) == 3
    assert len(meter.traces()) == 3
    assert meter.bills()["async-plugin"].async_calls == 2
    assert meter.bills()["sync-plugin"].sync_calls == 1
    assert meter.reconcile().balanced


def test_sync_send_with_async_wrapper_is_metered() -> None:
    meter = Meter()
    signal = blinker.Signal()

    async def async_receiver(sender: object) -> str:
        return "async-result"

    def async_wrapper(
        receiver: object,
    ) -> object:
        def invoke(sender: object, **kwargs: object) -> str:
            return asyncio.run(receiver(sender, **kwargs))  # type: ignore[operator]

        return invoke

    signal.connect(async_receiver, owner="wrapped-async", weak=False)

    with meter:
        results = signal.send("x", _async_wrapper=async_wrapper)

    assert results[0][1] == "async-result"
    event = meter.events[0]
    assert event.mode == "sync"
    assert event.status is CallStatus.SUCCESS
    assert event.result_repr == "'async-result'"

    strict = blinker.Signal()
    strict.connect(async_receiver, owner="missing-wrapper", weak=False)
    strict_meter = Meter()
    with strict_meter:
        with pytest.raises(RuntimeError, match="Cannot send to a coroutine"):
            strict.send("x")
    assert strict_meter.events == []
    assert strict_meter.dispatches[0].status is CallStatus.ERROR


async def test_send_async_with_sync_wrapper_is_metered() -> None:
    meter = Meter()
    signal = blinker.Signal()

    def sync_receiver(sender: object) -> int:
        return 7

    def sync_wrapper(receiver: object) -> object:
        async def invoke(sender: object, **kwargs: object) -> int:
            return receiver(sender, **kwargs)  # type: ignore[operator]

        return invoke

    signal.connect(sync_receiver, owner="wrapped-sync", weak=False)

    with meter:
        results = await signal.send_async("x", _sync_wrapper=sync_wrapper)

    assert results[0][1] == 7
    event = meter.events[0]
    assert event.mode == "async"
    assert event.status is CallStatus.SUCCESS
    assert event.result_repr == "7"


async def test_cancelled_async_receiver_is_distinguishable() -> None:
    meter = Meter()
    signal = blinker.Signal()
    started = asyncio.Event()

    async def slow_receiver(sender: object) -> None:
        started.set()
        await asyncio.Event().wait()

    signal.connect(slow_receiver, owner="cancellable", weak=False)

    with meter:
        task = asyncio.create_task(signal.send_async("job"))
        await started.wait()
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    events = meter.events
    assert len(events) == 1
    assert events[0].status is CallStatus.CANCELLED
    assert events[0].cancelled
    assert events[0].error_type == "CancelledError"
    bill = meter.bills()["cancellable"]
    assert bill.cancelled == 1 and bill.total == 1
    assert meter.by_status()[CallStatus.CANCELLED] == 1
    assert meter.dispatches[0].status is CallStatus.CANCELLED
    assert meter.reconcile().balanced


async def test_async_recursion_builds_same_chain_tree() -> None:
    post = blinker.NamedSignal("test.async-post")
    route = blinker.NamedSignal("test.async-route")
    meter = Meter(name="async-chain")
    image = {"hops": 0}

    async def plugin_a(sender: object, **kwargs: object) -> None:
        if image["hops"] == 0:
            await route.send_async(image)

    async def plugin_b(sender: object, **kwargs: object) -> None:
        image["hops"] += 1
        await post.send_async(image)

    post.connect(plugin_a, owner="A", weak=False)
    route.connect(plugin_b, owner="B", weak=False)

    with meter:
        await post.send_async(image)

    events = meter.events
    assert [event.owner for event in events] == ["A", "B", "A"]
    assert all(event.mode == "async" for event in events)
    assert len({event.trace_id for event in events}) == 1
    assert events[1].parent_event_id == events[0].event_id
    assert events[2].parent_event_id == events[1].event_id
    roots = meter.tree()
    assert [node.record.owner for node in _flatten(roots)] == ["A", "B", "A"]
    assert meter.counts_by_owner() == {"A": 2, "B": 1}
    assert meter.reconcile().balanced


def _flatten(nodes: list[CallNode]) -> list[CallNode]:
    result: list[CallNode] = []
    for node in nodes:
        result.append(node)
        result.extend(_flatten(node.children))
    return result


def test_snapshot_is_json_serializable() -> None:
    meter, _post, _route, _image, _calls = build_chain()
    with meter:
        _post.send(_image)

    payload = json.loads(meter.to_json())
    assert payload["meter"] == "test-chain"
    assert payload["reconciliation"]["balanced"] is True
    assert len(payload["events"]) == 3
    assert payload["bills"]["A"]["total"] == 2
    assert payload["bills"]["B"]["total"] == 1
    assert {event["status"] for event in payload["events"]} == {"success"}


def test_threads_using_attached_meter_get_independent_traces() -> None:
    meter = Meter()
    signal = blinker.Signal()
    meter.attach(signal)
    seen: list[str] = []

    def receiver_one(sender: object) -> None:
        seen.append("one")

    def receiver_two(sender: object) -> None:
        seen.append("two")

    signal.connect(
        receiver_one, sender="sender-one", owner="thread-owner-1", weak=False
    )
    signal.connect(
        receiver_two, sender="sender-two", owner="thread-owner-2", weak=False
    )

    def send_one() -> None:
        signal.send("sender-one")

    def send_two() -> None:
        signal.send("sender-two")

    with ThreadPoolExecutor(max_workers=2) as pool:
        future_one = pool.submit(send_one)
        future_two = pool.submit(send_two)
        future_one.result(timeout=10)
        future_two.result(timeout=10)

    assert sorted(seen) == ["one", "two"]
    events = meter.events
    assert len(events) == 2
    assert len({event.trace_id for event in events}) == 2
    assert meter.counts_by_owner() == {"thread-owner-1": 1, "thread-owner-2": 1}
    assert meter.reconcile().balanced
