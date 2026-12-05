from __future__ import annotations

import gc
import sys
import typing as t

import blinker
import pytest


def collect_acyclic_refs() -> None:
    if sys.implementation.name == "pypy":
        gc.collect()


class Failure(Exception):
    pass


def test_shared_and_independent_sample_key_scope() -> None:
    ingest = blinker.Signal()
    enrich = blinker.Signal()
    debug = blinker.Signal()
    context = blinker.SamplingContext(rate=0.0)
    observed: list[str] = []

    ingest.connect(
        lambda sender: observed.append("ingest"),
        sample_key=blinker.SHARED,
        weak=False,
    )
    enrich.connect(
        lambda sender: observed.append("enrich"),
        sample_key=blinker.SHARED,
        weak=False,
    )
    independent = debug.connect(
        lambda sender: observed.append("debug"), sample_key=blinker.INDEPENDENT
    )

    with context.sample("report-1"):
        ingest.send("ingest")
        enrich.send("enrich")
        debug.send("debug")

    assert observed == []
    assert list(context.sample_decisions) == [
        ("shared", "report-1"),
        ("independent", "report-1", id(independent)),
    ]


def test_sampling_decisions_are_reused_across_signals() -> None:
    first = blinker.Signal()
    second = blinker.Signal()
    context = blinker.SamplingContext(rate=1.0, seed=7)
    observed: list[str] = []

    first.connect(
        lambda sender: observed.append("first"),
        sample_key=blinker.SHARED,
        weak=False,
    )
    second.connect(
        lambda sender: observed.append("second"),
        sample_key=blinker.SHARED,
        weak=False,
    )

    with context.sample("report-1"):
        first.send("first")
        second.send("second")

    assert observed == ["first", "second"]
    assert context.sample_decisions == {("shared", "report-1"): True}


def test_reports_and_nested_samples_have_separate_keys() -> None:
    sig = blinker.Signal()
    context = blinker.SamplingContext(rate=1.0)
    observed: list[t.Any] = []

    sig.connect(
        lambda sender, **kwargs: observed.append((sender, kwargs["stage"])),
        sample_key=blinker.SHARED,
        weak=False,
    )

    with context.sample("outer"):
        sig.send("outer", stage="outer")

        with context.sample("inner"):
            sig.send("inner", stage="inner")

        sig.send("outer-again", stage="outer")

    assert observed == [
        ("outer", "outer"),
        ("inner", "inner"),
        ("outer-again", "outer"),
    ]
    assert context.sample_decisions == {
        ("shared", "outer"): True,
        ("shared", "inner"): True,
    }


def test_decorator_and_temp_connection_support_sampling_options() -> None:
    sig = blinker.Signal()
    context = blinker.SamplingContext(rate=0.0)
    observed: list[str] = []

    @sig.connect_via(blinker.ANY, sample_key=blinker.SHARED)
    def decorated_receiver(sender: t.Any) -> None:
        observed.append("decorated")

    def temporary_receiver(sender: t.Any) -> None:
        observed.append("temporary")

    with sig.connected_to(
        temporary_receiver, sample_key=blinker.SHARED, side_consumer=True
    ):
        with context.sample("report-1"):
            sig.send("sender")

    assert observed == []
    assert context.sample_decisions == {("shared", "report-1"): False}
    assert decorated_receiver in sig.receivers.values()
    assert temporary_receiver not in sig.receivers.values()


def test_weak_sampling_receiver_is_cleaned_up() -> None:
    sig = blinker.Signal()
    context = blinker.SamplingContext()
    observed: list[str] = []

    class Receiver:
        def receive(self, sender: t.Any) -> None:
            observed.append("received")

    receiver = Receiver()
    sig.connect(receiver.receive, sample_key=blinker.SHARED, side_consumer=True)
    receiver_id = (id(Receiver.receive), id(receiver))
    assert receiver_id in sig._receiver_options

    del receiver
    collect_acyclic_refs()

    with context.sample("report-1"):
        sig.send("sender")

    assert observed == []
    assert not sig.receivers
    assert receiver_id not in sig._receiver_options
    assert context.sample_decisions == {}


def test_receiver_send_reuses_active_sample_context() -> None:
    outer = blinker.Signal()
    inner = blinker.Signal()
    context = blinker.SamplingContext(rate=0.0)
    observed: list[str] = []

    def outer_receiver(sender: t.Any) -> None:
        observed.append("outer")
        inner.send("inner")

    def inner_receiver(sender: t.Any) -> None:
        observed.append("inner")

    outer.connect(outer_receiver, sample_key=blinker.SHARED, weak=False)
    inner.connect(inner_receiver, sample_key=blinker.SHARED, weak=False)

    with context.sample("report-1"):
        outer.send("outer")

    assert observed == []
    assert context.sample_decisions == {("shared", "report-1"): False}


def test_side_channel_error_does_not_stop_business_receiver() -> None:
    sig = blinker.Signal()
    context = blinker.SamplingContext()
    observed: list[str] = []

    def failing_side_channel(sender: t.Any) -> None:
        raise Failure("debug listener failed")

    def business_receiver(sender: t.Any) -> str:
        observed.append("business")
        return "ok"

    sig.connect(failing_side_channel, side_consumer=True, weak=False)
    sig.connect(business_receiver, weak=False)

    with context.sample("report-1"):
        results = sig.send("sender")

    assert observed == ["business"]
    assert results == [(business_receiver, "ok")]
    assert len(context.side_errors) == 1
    assert isinstance(context.side_errors[0], Failure)


async def test_async_side_channel_error_does_not_stop_business_receiver() -> None:
    sig = blinker.Signal()
    context = blinker.SamplingContext()
    observed: list[str] = []

    async def failing_side_channel(sender: t.Any) -> None:
        raise Failure("debug listener failed")

    async def business_receiver(sender: t.Any) -> str:
        observed.append("business")
        return "ok"

    sig.connect(failing_side_channel, side_consumer=True, weak=False)
    sig.connect(business_receiver, weak=False)

    with context.sample("report-1"):
        results = await sig.send_async()

    assert observed == ["business"]
    assert results == [(business_receiver, "ok")]
    assert len(context.side_errors) == 1
    assert isinstance(context.side_errors[0], Failure)


def test_business_receiver_error_still_propagates() -> None:
    sig = blinker.Signal()
    context = blinker.SamplingContext()

    def business_receiver(sender: t.Any) -> None:
        raise Failure("business failed")

    sig.connect(business_receiver, weak=False)

    with context.sample("report-1"):
        with pytest.raises(Failure):
            sig.send("sender")

    assert context.side_errors == []


def test_side_channel_error_is_isolated_without_context() -> None:
    sig = blinker.Signal()
    observed: list[str] = []

    def failing_side_channel(sender: t.Any) -> None:
        raise Failure("debug listener failed")

    def business_receiver(sender: t.Any) -> None:
        observed.append("business")

    sig.connect(failing_side_channel, side_consumer=True, weak=False)
    sig.connect(business_receiver, weak=False)

    sig.send("sender")

    assert observed == ["business"]


def test_invalid_sampling_rate_and_sample_key_are_rejected() -> None:
    with pytest.raises(ValueError):
        blinker.SamplingContext(rate=1.1)

    sig = blinker.Signal()

    with pytest.raises(ValueError):
        sig.connect(lambda sender: None, sample_key="shared", weak=False)
