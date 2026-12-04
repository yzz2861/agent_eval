from __future__ import annotations

import gc
import json
import sys
import typing as t
import weakref

import blinker
import pytest
from blinker import NamedSignal
from blinker import Namespace
from blinker import SenderRegistry
from blinker import SubscriptionInventory

registry_events: list[tuple[t.Any, dict[str, t.Any]]] = []


def registry_receiver(sender: t.Any, **kwargs: t.Any) -> None:
    registry_events.append((sender, kwargs))


def collect_acyclic_refs() -> None:
    if sys.implementation.name == "pypy":
        gc.collect()


class NamedSource:
    def __init__(self, name: str) -> None:
        self.name = name


def test_inventory_exports_and_imports_declared_sender() -> None:
    registry_events.clear()
    source_namespace = Namespace()
    target_namespace = Namespace()
    source_registry = SenderRegistry()
    target_registry = SenderRegistry()

    source_signal = source_namespace.signal("order.created")
    target_signal = target_namespace.signal("order.created")
    exported_source = NamedSource("payments")
    local_source = NamedSource("payments")
    unnamed_source = NamedSource("payments")

    source_registry.declare("payments", exported_source)
    target_registry.declare("payments", local_source)

    inventory = SubscriptionInventory()
    inventory.add(
        source_signal,
        registry_receiver,
        exported_source,
        weak=False,
        sender_registry=source_registry,
    )

    data = json.loads(json.dumps(inventory.to_dict()))
    receiver_path = f"{registry_receiver.__module__}:{registry_receiver.__qualname__}"
    assert data == {
        "version": 1,
        "subscriptions": [
            {
                "signal": "order.created",
                "receiver": receiver_path,
                "sender": "payments",
                "weak": False,
            }
        ],
    }

    SubscriptionInventory.from_dict(data).bind(target_namespace, target_registry)

    target_signal.send(local_source, value=1)
    target_signal.send(unnamed_source, value=2)

    assert registry_events == [(local_source, {"value": 1})]


def test_anonymous_sender_requires_declared_identity() -> None:
    signal = NamedSignal("order.created")
    sender = NamedSource("payments")
    inventory = SubscriptionInventory()

    with pytest.raises(blinker.SenderNotDeclaredError):
        inventory.add(signal, registry_receiver, sender)

    with pytest.raises(blinker.SenderNotDeclaredError):
        SenderRegistry().identity_for(sender)


def test_dead_sender_is_reported_during_import_and_not_bound() -> None:
    namespace = Namespace()
    signal = namespace.signal("order.created")
    registry = SenderRegistry()
    data = {
        "version": 1,
        "subscriptions": [
            {
                "signal": "order.created",
                "receiver": "tests.test_registry:registry_receiver",
                "sender": "payments",
                "weak": False,
            }
        ],
    }

    sender = NamedSource("payments")
    registry.declare("payments", sender)
    sender_ref = weakref.ref(sender)
    del sender
    collect_acyclic_refs()

    assert sender_ref() is None

    with pytest.raises(blinker.DeadSenderError):
        SubscriptionInventory.from_dict(data).bind(namespace, registry)

    assert not signal.receivers


def test_any_sender_is_exported_without_sender_registry() -> None:
    registry_events.clear()
    source_namespace = Namespace()
    target_namespace = Namespace()
    source_signal = source_namespace.signal("order.created")
    target_signal = target_namespace.signal("order.created")

    inventory = SubscriptionInventory()
    inventory.add(source_signal, registry_receiver)
    data = inventory.to_dict()
    receiver_path = f"{registry_receiver.__module__}:{registry_receiver.__qualname__}"

    assert data["subscriptions"][0] == {
        "signal": "order.created",
        "receiver": receiver_path,
        "sender": "ANY",
        "weak": True,
    }

    SubscriptionInventory.from_dict(data).bind(target_namespace)
    sender = NamedSource("payments")
    target_signal.send(sender)

    assert registry_events == [(sender, {})]

    with pytest.raises(blinker.SubscriptionValidationError):
        SenderRegistry().declare("ANY", NamedSource("payments"))

    with pytest.raises(blinker.SubscriptionValidationError):
        SenderRegistry().identity_for(blinker.ANY)


def test_top_level_import_helper_binds_inventory() -> None:
    registry_events.clear()
    source_namespace = Namespace()
    target_namespace = Namespace()
    source_signal = source_namespace.signal("order.created")
    target_signal = target_namespace.signal("order.created")

    inventory = SubscriptionInventory()
    inventory.add(source_signal, registry_receiver, weak=False)

    blinker.import_subscriptions(inventory.to_dict(), target_namespace)
    sender = NamedSource("payments")
    target_signal.send(sender)

    assert registry_events == [(sender, {})]


def test_registry_uses_weak_references_and_allows_redeclaration() -> None:
    registry = SenderRegistry()
    first = NamedSource("payments")
    registry.declare("payments", first)
    first_ref = weakref.ref(first)

    del first
    collect_acyclic_refs()

    assert first_ref() is None

    with pytest.raises(blinker.DeadSenderError):
        registry.resolve("payments")

    second = NamedSource("payments")
    assert registry.declare("payments", second) is second
    assert registry.resolve("payments") is second


def test_same_identity_cannot_be_redeclared_for_live_different_object() -> None:
    registry = SenderRegistry()
    first = NamedSource("payments")
    second = NamedSource("payments")

    registry.declare("payments", first)

    with pytest.raises(blinker.DuplicateSenderError):
        registry.declare("payments", second)

    assert registry.resolve("payments") is first


def test_non_weakrefable_sender_is_rejected() -> None:
    registry = SenderRegistry()

    with pytest.raises(blinker.UnsupportedSenderError):
        registry.declare("number", 123)

    with pytest.raises(blinker.UnsupportedSenderError):
        registry.declare("text", "payments")


def test_import_validation_is_atomic() -> None:
    namespace = Namespace()
    first_signal = namespace.signal("first")
    second_signal = namespace.signal("second")
    registry = SenderRegistry()
    data = {
        "version": 1,
        "subscriptions": [
            {
                "signal": "first",
                "receiver": "tests.test_registry:registry_receiver",
                "sender": "ANY",
                "weak": False,
            },
            {
                "signal": "second",
                "receiver": "tests.test_registry:registry_receiver",
                "sender": "payments",
                "weak": False,
            },
        ],
    }

    sender = NamedSource("payments")
    registry.declare("payments", sender)
    del sender
    collect_acyclic_refs()

    with pytest.raises(blinker.DeadSenderError):
        SubscriptionInventory.from_dict(data).bind(namespace, registry)

    assert not first_signal.receivers
    assert not second_signal.receivers


def test_invalid_inventory_and_imports_are_rejected() -> None:
    namespace = Namespace()
    namespace.signal("order.created")
    inventory = SubscriptionInventory()

    with pytest.raises(blinker.SubscriptionValidationError):
        inventory.add(blinker.Signal(), registry_receiver)

    def local_receiver(sender: t.Any) -> None:
        pass

    with pytest.raises(blinker.SubscriptionValidationError):
        inventory.add(NamedSignal("order.created"), local_receiver)

    invalid_cases = [
        {},
        {"version": 2, "subscriptions": []},
        {"version": 1, "subscriptions": {}},
        {
            "version": 1,
            "subscriptions": [
                {
                    "signal": "order.created",
                    "receiver": "missing",
                    "sender": "ANY",
                    "weak": False,
                }
            ],
        },
        {
            "version": 1,
            "subscriptions": [
                {
                    "signal": "order.created",
                    "receiver": "tests.test_registry:registry_receiver",
                    "sender": "",
                    "weak": False,
                }
            ],
        },
        {
            "version": 1,
            "subscriptions": [
                {
                    "signal": "order.created",
                    "receiver": "tests.test_registry:registry_receiver",
                    "sender": "ANY",
                    "weak": "false",
                }
            ],
        },
    ]

    for data in invalid_cases:
        with pytest.raises(blinker.SubscriptionValidationError):
            SubscriptionInventory.from_dict(data)

    missing_signal = {
        "version": 1,
        "subscriptions": [
            {
                "signal": "missing",
                "receiver": "tests.test_registry:registry_receiver",
                "sender": "ANY",
                "weak": False,
            }
        ],
    }

    with pytest.raises(blinker.SubscriptionImportError):
        SubscriptionInventory.from_dict(missing_signal).bind(namespace)

    missing_receiver = {
        "version": 1,
        "subscriptions": [
            {
                "signal": "order.created",
                "receiver": "tests.test_registry:missing_receiver",
                "sender": "ANY",
                "weak": False,
            }
        ],
    }

    with pytest.raises(blinker.SubscriptionImportError):
        SubscriptionInventory.from_dict(missing_receiver).bind(namespace)


def test_unknown_sender_identity_is_rejected() -> None:
    namespace = Namespace()
    namespace.signal("order.created")
    data = {
        "version": 1,
        "subscriptions": [
            {
                "signal": "order.created",
                "receiver": "tests.test_registry:registry_receiver",
                "sender": "payments",
                "weak": False,
            }
        ],
    }

    with pytest.raises(blinker.UnknownSenderError):
        SubscriptionInventory.from_dict(data).bind(namespace, SenderRegistry())

    with pytest.raises(blinker.UnknownSenderError):
        SubscriptionInventory.from_dict(data).bind(namespace)


def test_inventory_deduplicates_equal_subscriptions() -> None:
    namespace = Namespace()
    signal = namespace.signal("order.created")
    registry = SenderRegistry()
    sender = NamedSource("payments")
    registry.declare("payments", sender)

    inventory = SubscriptionInventory()
    inventory.add(signal, registry_receiver, sender, False, registry)
    inventory.add(signal, registry_receiver, sender, False, registry)

    assert len(inventory) == 1
    assert len(inventory.to_dict()["subscriptions"]) == 1
