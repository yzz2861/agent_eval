#!/usr/bin/env python3
"""On-site troubleshooting script for Blinker call metering.

Run from the repository root (no install required; the local src tree
is added to sys.path automatically)::

    python examples/meter_trace_demo.py

Headline scenario for one image:

* the outer image.postprocess dispatch calls plugin A;
* A forwards to image.route which calls plugin B;
* B recursively sends image.postprocess, calling A once more;

The script prints the causal tree and the per-owner bills and asserts that
the total call count equals both the sum of owner bills and the sum of
terminal statuses. A second section covers independent send_async
correlation plus error and cancellation outcomes.
"""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path

SRC = Path(__file__).resolve().parent.parent / "src"
if SRC.is_dir() and str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

import blinker  # noqa: E402
from blinker import CallStatus  # noqa: E402
from blinker import Meter  # noqa: E402


def run_headline() -> Meter:
    post = blinker.signal("meter-demo.image.postprocess")
    route = blinker.signal("meter-demo.image.route")
    meter = Meter(name="IMG-001")
    image = {"id": "IMG-001", "hops": 0}
    calls: list[tuple[str, int]] = []

    def plugin_a(sender: object, **kwargs: object) -> None:
        calls.append(("A", image["hops"]))
        print(f"  [A] outer post-process image={image['id']} hops={image['hops']}")
        if image["hops"] == 0:
            route.send(image)

    def plugin_b(sender: object, **kwargs: object) -> None:
        calls.append(("B", image["hops"]))
        print("  [B] route post-process; recursively re-trigger postprocess")
        image["hops"] += 1
        post.send(image)

    post.connect(plugin_a, owner="A", weak=False)
    route.connect(plugin_b, owner="B", weak=False)

    with meter:
        post.send(image)

    print(meter.report())
    by_owner = meter.counts_by_owner()
    reconciliation = meter.reconcile()
    statuses = {status.value: count for status, count in meter.by_status().items()}
    print(
        f"[check] callback_invocations={len(calls)} "
        f"meter_events={len(meter.events)} bills={by_owner} "
        f"statuses={statuses} balanced={reconciliation.balanced}"
    )

    assert len(calls) == 3, calls
    assert by_owner == {"A": 2, "B": 1}, by_owner
    assert reconciliation.balanced
    meter.assert_reconciled()
    return meter


async def run_async_section() -> Meter:
    print("=" * 78)
    print("Scenario 2: independent send_async correlation, error and cancel")
    print("=" * 78)
    meter = Meter(name="async-jobs")

    ok_signal = blinker.signal("meter-demo.async.ok")

    async def async_plugin(sender: object, **kwargs: object) -> str:
        return "done"

    ok_signal.connect(async_plugin, owner="async-A", weak=False)

    with meter:
        await ok_signal.send_async("job-1")
        await ok_signal.send_async("job-2")

    fail_signal = blinker.Signal()

    def failing_plugin(sender: object, **kwargs: object) -> None:
        raise ValueError("intentional post-process failure")

    fail_signal.connect(failing_plugin, owner="plugin-F", weak=False)

    with meter:
        try:
            fail_signal.send("job-fail")
        except ValueError as exc:
            print(f"  [expected] receiver failure propagated: {exc}")

    cancel_signal = blinker.Signal()
    started = asyncio.Event()

    async def slow_plugin(sender: object, **kwargs: object) -> None:
        started.set()
        await asyncio.Event().wait()

    cancel_signal.connect(slow_plugin, owner="plugin-C", weak=False)

    with meter:
        task = asyncio.create_task(cancel_signal.send_async("job-cancel"))
        await started.wait()
        task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            print("  [expected] send_async receiver cancelled")

    print(meter.report())
    statuses = meter.by_status()
    reconciliation = meter.reconcile()
    print(
        "[check] "
        f"success={statuses[CallStatus.SUCCESS]} "
        f"error={statuses[CallStatus.ERROR]} "
        f"cancelled={statuses[CallStatus.CANCELLED]} "
        f"traces={len(meter.traces())} balanced={reconciliation.balanced}"
    )

    assert statuses[CallStatus.SUCCESS] == 2
    assert statuses[CallStatus.ERROR] == 1
    assert statuses[CallStatus.CANCELLED] == 1
    assert len(meter.traces()) == 4
    assert reconciliation.balanced
    meter.assert_reconciled()
    return meter


def main() -> int:
    print("=" * 78)
    print("Scenario 1: outer A calls B; B recursively triggers A once")
    print("=" * 78)
    run_headline()
    asyncio.run(run_async_section())
    print()
    print(
        "METER DEMO PASSED: totals and owner bills reconcile; "
        "recursion/async correlations are separate; failure and "
        "cancellation are distinguishable."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
