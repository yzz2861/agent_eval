from __future__ import annotations

import gc
import typing as t

import blinker
import pytest
from blinker import OrderingError
from blinker import Signal
from blinker._utilities import make_id


class Recorder:
    """Collect the keys of receivers as they are dispatched."""

    def __init__(self) -> None:
        self.calls: list[str] = []

    def make(self, key: str) -> t.Callable[..., None]:
        def receiver(sender: t.Any, **kwargs: t.Any) -> None:
            self.calls.append(key)

        return receiver


def test_unconstrained_receivers_follow_registration_order() -> None:
    recorder = Recorder()
    signal = Signal()
    receiver_a = recorder.make("A")
    receiver_b = recorder.make("B")
    receiver_c = recorder.make("C")

    signal.connect(receiver_a)
    signal.connect(receiver_b)
    signal.connect(receiver_c)

    signal.send()

    assert recorder.calls == ["A", "B", "C"]
    assert list(signal.receivers_for(None)) == [
        receiver_a,
        receiver_b,
        receiver_c,
    ]


def test_reverse_registration_then_remove_middle_keeps_remaining_order() -> None:
    """Register A, B, C in reverse (C, B, A), remove the middle listener
    B, and verify the surviving listeners keep their registration order."""
    recorder = Recorder()
    signal = Signal()
    receiver_a = recorder.make("A")
    receiver_b = recorder.make("B")
    receiver_c = recorder.make("C")

    signal.connect(receiver_c)
    signal.connect(receiver_b)
    signal.connect(receiver_a)

    signal.send()
    assert recorder.calls == ["C", "B", "A"]
    assert list(signal.receivers_for(None)) == [
        receiver_c,
        receiver_b,
        receiver_a,
    ]

    signal.disconnect(receiver_b)
    recorder.calls.clear()

    signal.send()
    assert recorder.calls == ["C", "A"]
    assert list(signal.receivers_for(None)) == [receiver_c, receiver_a]


def test_before_constraint_overrides_plugin_load_order() -> None:
    """The persistence listener must run before the alert listener even
    though the alert plugin was registered first."""
    recorder = Recorder()
    signal = Signal()
    alert = recorder.make("alert")
    persist = recorder.make("persist")

    signal.connect(alert)
    signal.connect(persist, before=alert)

    signal.send("task-completed")

    assert recorder.calls == ["persist", "alert"]


def test_after_constraint_expresses_same_order() -> None:
    recorder = Recorder()
    signal = Signal()
    persist = recorder.make("persist")
    alert = recorder.make("alert")

    signal.connect(persist)
    signal.connect(alert, after=persist)

    signal.send()

    assert recorder.calls == ["persist", "alert"]


def test_constraint_can_reference_a_receiver_connected_later() -> None:
    recorder = Recorder()
    signal = Signal()
    persist = recorder.make("persist")
    alert = recorder.make("alert")

    # Plugin load order is not known when persistence declares the edge.
    signal.connect(persist, before=alert)
    signal.connect(alert)

    signal.send()

    assert recorder.calls == ["persist", "alert"]


@pytest.mark.parametrize("container", [list, tuple, set, iter])
def test_before_and_after_accept_iterable_targets(
    container: type[t.Iterable[t.Any]],
) -> None:
    recorder = Recorder()
    signal = Signal()
    first = recorder.make("Q")
    second = recorder.make("R")
    gate = recorder.make("S")
    ordered = recorder.make("P")

    signal.connect(first)
    signal.connect(second)
    signal.connect(gate)
    signal.connect(
        ordered,
        before=container([first, second]),
        after=container([gate]),
    )

    signal.send()

    assert recorder.calls == ["S", "P", "Q", "R"]


def test_sender_specific_and_any_receivers_are_merged_for_ordering() -> None:
    recorder = Recorder()
    signal = Signal()
    any_receiver = recorder.make("ANY")
    specific_receiver = recorder.make("SPEC")
    other_any = recorder.make("OTHER_ANY")

    signal.connect(any_receiver)
    signal.connect(specific_receiver, sender="task", before=any_receiver)
    signal.connect(other_any)

    signal.send("task")
    assert recorder.calls == ["SPEC", "ANY", "OTHER_ANY"]

    recorder.calls.clear()
    signal.send("unrelated")
    assert recorder.calls == ["ANY", "OTHER_ANY"]

    recorder.calls.clear()
    signal.send()
    assert recorder.calls == ["ANY", "OTHER_ANY"]


def test_duplicate_subscription_is_dispatched_once_and_keeps_order() -> None:
    recorder = Recorder()
    signal = Signal()
    duplicate = recorder.make("DUP")
    other = recorder.make("OTHER")

    signal.connect(duplicate, sender="task")
    signal.connect(duplicate)  # same receiver also subscribed to ANY

    signal.send("task")
    assert recorder.calls == ["DUP"]

    signal.send()
    assert recorder.calls == ["DUP", "DUP"]

    # Re-subscribing with a constraint merges the constraint without creating
    # a second dispatch entry.
    signal.connect(other)
    signal.connect(duplicate, before=other)

    recorder.calls.clear()
    signal.send()
    assert recorder.calls == ["DUP", "OTHER"]
    assert len(list(signal.receivers_for(None))) == 2


def test_dead_weak_receiver_is_pruned_before_ordering() -> None:
    recorder = Recorder()
    signal = Signal()
    live = recorder.make("LIVE")
    doomed = recorder.make("DOOM")
    doomed_id = make_id(doomed)

    signal.connect(doomed)
    signal.connect(live)

    del doomed
    gc.collect()

    assert doomed_id not in signal._receiver_sequence

    signal.send()
    assert recorder.calls == ["LIVE"]

    # Driving receivers_for also performs the lazy weak-ref cleanup path.
    assert list(signal.receivers_for(None)) == [live]


def test_dead_constrained_receiver_removes_its_edges() -> None:
    recorder = Recorder()
    signal = Signal()
    receiver_a = recorder.make("A")
    receiver_b = recorder.make("B")
    receiver_c = recorder.make("C")

    # Reverse registration, with A (registered last) constraining B and C.
    signal.connect(receiver_c)
    signal.connect(receiver_b)
    signal.connect(receiver_a, before=[receiver_b, receiver_c])

    del receiver_a
    gc.collect()

    signal.send()
    assert recorder.calls == ["C", "B"]


def test_cycle_raises_value_error_without_half_connection() -> None:
    recorder = Recorder()
    signal = Signal()
    receiver_a = recorder.make("A")
    receiver_b = recorder.make("B")
    receiver_b_id = make_id(receiver_b)

    signal.connect(receiver_a, before=receiver_b)

    with pytest.raises(OrderingError) as exc_info:
        signal.connect(receiver_b, before=receiver_a)

    assert isinstance(exc_info.value, ValueError)

    # The rejected second connection left no receiver, sequence, or edge.
    assert receiver_b_id not in signal.receivers
    assert receiver_b_id not in signal._receiver_sequence
    assert len(signal.receivers) == 1
    assert signal._order_edges == {make_id(receiver_a): {receiver_b_id}}

    signal.send()
    assert recorder.calls == ["A"]


def test_self_cycle_is_rejected_atomically() -> None:
    signal = Signal()
    receiver = Recorder().make("SELF")

    with pytest.raises(ValueError):
        signal.connect(receiver, before=receiver)

    assert not signal.receivers
    assert not signal._receiver_sequence
    assert not signal._order_edges


def test_cycle_spanning_multiple_new_edges_is_rejected() -> None:
    signal = Signal()
    recorder = Recorder()
    receiver_a = recorder.make("A")
    receiver_b = recorder.make("B")
    receiver_c = recorder.make("C")

    signal.connect(receiver_a, before=receiver_b)
    signal.connect(receiver_b)

    signal.send()
    assert recorder.calls == ["A", "B"]
    recorder.calls.clear()

    # Adds b -> c (c after b) and c -> a (c before a), closing a cycle.
    with pytest.raises(OrderingError):
        signal.connect(receiver_c, after=receiver_b, before=receiver_a)

    assert len(signal.receivers) == 2
    signal.send()
    assert recorder.calls == ["A", "B"]
    assert make_id(receiver_c) not in signal.receivers


def test_disconnect_middle_of_constraint_chain_keeps_remaining_order() -> None:
    recorder = Recorder()
    signal = Signal()
    receiver_a = recorder.make("A")
    receiver_b = recorder.make("B")
    receiver_c = recorder.make("C")

    signal.connect(receiver_a, before=receiver_b)
    signal.connect(receiver_b, before=receiver_c)
    signal.connect(receiver_c)

    signal.send()
    assert recorder.calls == ["A", "B", "C"]

    signal.disconnect(receiver_b)
    recorder.calls.clear()

    signal.send()
    assert recorder.calls == ["A", "C"]
    assert list(signal.receivers_for(None)) == [receiver_a, receiver_c]


def test_connect_via_passes_before_after_constraints() -> None:
    recorder = Recorder()
    signal = Signal()

    def alert(sender: t.Any) -> None:
        recorder.calls.append("alert")

    signal.connect(alert)

    @signal.connect_via(blinker.ANY, before=alert)
    def persist(sender: t.Any) -> None:
        recorder.calls.append("persist")

    signal.send()
    assert recorder.calls == ["persist", "alert"]


async def test_send_async_honors_resolved_order() -> None:
    recorder = Recorder()
    signal = Signal()
    receiver_a = recorder.make("A")
    receiver_b = recorder.make("B")

    signal.connect(receiver_a)
    signal.connect(receiver_b)

    def sync_to_async(
        func: t.Callable[..., t.Any],
    ) -> t.Callable[..., t.Coroutine[t.Any, t.Any, None]]:
        async def wrapper(*args: t.Any, **kwargs: t.Any) -> None:
            func(*args, **kwargs)

        return wrapper

    await signal.send_async(_sync_wrapper=sync_to_async)

    assert recorder.calls == ["A", "B"]
