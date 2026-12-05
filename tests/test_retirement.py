from __future__ import annotations

import gc
import json
import typing as t
import weakref

import blinker
import pytest
from blinker import Namespace
from blinker import NamespaceInventory
from blinker import RetiredSignalError
from blinker import Signal
from blinker import SignalInventory


def collect() -> None:
    gc.collect()
    gc.collect()


class Sender:
    """A weakref-able sender object."""


class Receiver:
    def __call__(self, *args: t.Any, **kwargs: t.Any) -> None:
        pass


def make_receiver() -> t.Callable[..., None]:
    def receiver(*args: t.Any, **kwargs: t.Any) -> None:
        pass

    return receiver


def test_retire_captures_identities_and_scopes() -> None:
    ns = Namespace()
    sig = ns.signal("orders")
    sender = Sender()
    weak_receiver = make_receiver()
    strong_receiver = make_receiver()

    sig.connect(weak_receiver, sender=sender, weak=True)
    sig.connect(strong_receiver, weak=False)
    sig.connect(strong_receiver, sender=sender, weak=False)

    inventory = ns.retire()

    assert isinstance(inventory, NamespaceInventory)
    assert inventory.namespace_id == id(ns)
    assert inventory.retired_at_count == 1
    assert not ns
    assert sig.retired is True
    assert sig.inventory is inventory.signals[0]
    assert isinstance(sig.inventory, SignalInventory)

    signal_inventory = inventory.signals[0]
    assert signal_inventory.name == "orders"
    assert signal_inventory.receiver_count == 2
    assert signal_inventory.sender_count == 2
    assert len(signal_inventory.receivers) == 2
    assert len(signal_inventory.senders) == 2

    receiver_by_label = {
        receiver.label: receiver for receiver in signal_inventory.receivers
    }
    strong_record = receiver_by_label[str(id(strong_receiver))]
    weak_record = receiver_by_label[str(id(weak_receiver))]
    assert strong_record.weak is False
    assert set(strong_record.sender_labels) == {"ANY", str(id(sender))}
    assert weak_record.weak is True
    assert weak_record.sender_labels == (str(id(sender)),)

    sender_by_label = {
        sender_record.label: sender_record for sender_record in signal_inventory.senders
    }
    assert sender_by_label["ANY"].weak is False
    assert sender_by_label[str(id(sender))].weak is True
    assert set(sender_by_label[str(id(sender))].receiver_labels) == {
        str(id(weak_receiver)),
        str(id(strong_receiver)),
    }

    serialized = json.dumps(inventory.to_dict())
    restored = json.loads(serialized)
    assert restored["signals"][0]["name"] == "orders"
    assert restored["signals"][0]["receivers"][0]["receiver_id"]["kind"] in {
        "int",
        "str",
        "bound_method",
    }
    assert "orders" in inventory.to_text()
    assert "receiver" in inventory.to_text()
    assert "sender ANY" in inventory.to_text()


async def test_retired_signal_is_read_only_or_rejects() -> None:
    ns = Namespace()
    sig = ns.signal("ro")
    sender = Sender()
    receiver = make_receiver()
    sig.connect(receiver, sender=sender, weak=False)
    ns.retire()

    # Read-only identity access stays available.
    assert sig.retired is True
    assert sig.has_receivers_for(sender) is True
    assert sig.has_receivers_for(Sender()) is False
    assert sig.has_receivers_for(blinker.ANY) is False
    assert sig.inventory is not None
    assert sig.inventory.receiver_count == 1
    assert repr(sig)

    # No callable listener objects are retained on the retired signal.
    assert sig.receivers == {}
    assert sig._weak_senders == {}

    with pytest.raises(RetiredSignalError):
        sig.connect(make_receiver())

    with pytest.raises(RetiredSignalError):
        sig.connect_via(sender)(make_receiver())

    with pytest.raises(RetiredSignalError):
        sig.disconnect(receiver)

    with pytest.raises(RetiredSignalError):
        sig.send(sender)

    with pytest.raises(RetiredSignalError):
        await sig.send_async(sender)

    with pytest.raises(RetiredSignalError):
        list(sig.receivers_for(sender))

    with pytest.raises(RetiredSignalError):
        with sig.connected_to(make_receiver()):
            pass

    with pytest.raises(RetiredSignalError):
        with sig.muted():
            pass

    with pytest.raises(RetiredSignalError):
        sig._clear_state()


def test_gc_and_same_name_rebuild_keep_inventories_distinct() -> None:
    ns = Namespace()
    first_signal = ns.signal("shared")
    first_sender = Sender()
    first_receiver = make_receiver()
    first_signal.connect(first_receiver, sender=first_sender, weak=True)

    first_inventory = ns.retire()
    first_receiver_id = id(first_receiver)
    first_sender_id = id(first_sender)

    sender_ref = weakref.ref(first_sender)
    receiver_ref = weakref.ref(first_receiver)
    del first_sender, first_receiver
    collect()
    assert sender_ref() is None
    assert receiver_ref() is None

    # Rebuilding the same name creates a distinct live signal, while the old
    # object still answers read-only identity questions from its inventory.
    second_signal = ns.signal("shared")
    assert second_signal is not first_signal
    assert second_signal.retired is False

    second_sender = Sender()
    second_receiver = make_receiver()
    second_signal.connect(second_receiver, sender=second_sender, weak=False)
    second_inventory = ns.retire()

    assert first_inventory is not second_inventory
    assert first_inventory.namespace_id == second_inventory.namespace_id
    assert len(first_inventory.signals) == len(second_inventory.signals) == 1

    old_record = first_inventory.signals[0]
    new_record = second_inventory.signals[0]
    assert old_record.name == new_record.name == "shared"
    assert old_record.receivers[0].receiver_id == first_receiver_id
    assert old_record.senders[0].sender_id == first_sender_id
    assert new_record.receivers[0].receiver_id == id(second_receiver)
    assert new_record.senders[0].sender_id == id(second_sender)
    assert old_record.to_dict() != new_record.to_dict()

    assert first_signal.inventory is old_record
    assert second_signal.inventory is new_record
    assert first_signal.has_receivers_for(first_sender_id) is True
    assert second_signal.has_receivers_for(first_sender_id) is False


def test_inventory_does_not_hold_listener_objects_alive() -> None:
    ns = Namespace()
    sig = ns.signal("ephemeral")
    sender = Sender()
    receiver = Receiver()
    method_receiver = Receiver()

    sig.connect(receiver, weak=True)
    sig.connect(method_receiver.__call__, sender=sender, weak=True)
    ns.retire()

    receiver_ref = weakref.ref(receiver)
    method_ref = weakref.ref(method_receiver)
    sender_ref = weakref.ref(sender)
    del receiver, method_receiver, sender
    collect()

    assert receiver_ref() is None
    assert method_ref() is None
    assert sender_ref() is None

    inventory = sig.inventory
    assert inventory is not None
    assert inventory.receiver_count == 2
    labels = [record.label for record in inventory.receivers]
    assert any(label.startswith("bound-method(") for label in labels)
    assert all("sender" in line for line in inventory.to_text().splitlines()[1:])


def test_strong_receivers_are_released_after_retirement() -> None:
    ns = Namespace()
    sig = ns.signal("strong")
    receiver = make_receiver()
    sig.connect(receiver, weak=False)
    ns.retire()

    receiver_ref = weakref.ref(receiver)
    del receiver
    collect()

    assert receiver_ref() is None
    assert sig.inventory is not None
    assert sig.inventory.receivers[0].weak is False


def test_dead_weak_receivers_are_not_recorded() -> None:
    ns = Namespace()
    sig = ns.signal("dead-weak")
    receiver = make_receiver()
    sig.connect(receiver, weak=True)

    del receiver
    collect()

    inventory = ns.retire()
    signal_inventory = inventory.signals[0]
    assert signal_inventory.receiver_count == 0
    assert signal_inventory.receivers == ()


def test_retire_single_signal_and_idempotent_retirement() -> None:
    ns = Namespace()
    keep = ns.signal("keep")
    retire = ns.signal("retire")
    retire.connect(make_receiver(), weak=False)

    inventory = ns.retire("retire")
    assert inventory.retired_at_count == 1
    assert inventory.signals[0].name == "retire"
    assert "keep" in ns
    assert "retire" not in ns
    assert keep.retired is False
    assert retire.retired is True
    assert retire.retire() is inventory.signals[0]

    rebuilt = ns.signal("retire")
    assert rebuilt is not retire

    with pytest.raises(KeyError):
        ns.retire("missing")


def test_retire_whole_namespace_records_every_signal() -> None:
    ns = Namespace()
    first = ns.signal("b")
    second = ns.signal("a")
    first.connect(make_receiver())
    second.connect(make_receiver(), sender="scope", weak=False)

    inventory = ns.retire()

    assert inventory.retired_at_count == 2
    assert [signal_inventory.name for signal_inventory in inventory.signals] == [
        "a",
        "b",
    ]
    assert not ns
    assert first.retired is True
    assert second.retired is True

    rebuilt_first = ns.signal("b")
    rebuilt_second = ns.signal("a")
    assert rebuilt_first is not first
    assert rebuilt_second is not second
    assert ns.retire().retired_at_count == 2


def test_anonymous_signal_can_be_retired_directly() -> None:
    sig = Signal()
    sender = "sender-scope"
    receiver = make_receiver()
    sig.connect(receiver, sender=sender, weak=False)

    inventory = sig.retire()

    assert inventory.name is None
    assert inventory.receivers[0].sender_labels == (repr(sender),)
    assert sig.has_receivers_for(sender) is True
    with pytest.raises(RetiredSignalError):
        sig.send(sender)


def test_meta_signal_retirement_is_nested() -> None:
    ns = Namespace()
    sig = ns.signal("with-meta")
    meta_receiver = make_receiver()
    sig.receiver_connected.connect(meta_receiver, weak=False)
    sig.connect(make_receiver(), weak=False)

    inventory = ns.retire()

    signal_inventory = inventory.signals[0]
    assert len(signal_inventory.sub_signals) == 1
    meta_inventory = signal_inventory.sub_signals[0]
    assert meta_inventory.name == "receiver_connected"
    assert meta_inventory.receiver_count == 1
    assert sig.receiver_connected.retired is True
