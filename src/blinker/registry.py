from __future__ import annotations

import collections.abc as c
import importlib
import inspect
import sys
import typing as t
import weakref
from dataclasses import dataclass

from .base import ANY
from .base import default_namespace
from .base import NamedSignal
from .base import Namespace

INVENTORY_VERSION = 1
ANY_IDENTITY = "ANY"


class SubscriptionError(Exception):
    """Base class for subscription inventory errors."""


class SubscriptionValidationError(SubscriptionError):
    """Raised when a subscription cannot be represented in an inventory."""


class SubscriptionImportError(SubscriptionError):
    """Raised when an inventory cannot be loaded in the local process."""


class UnsupportedSenderError(SubscriptionValidationError):
    """Raised when a sender cannot be held by a weak reference."""


class DuplicateSenderError(SubscriptionValidationError):
    """Raised when an identity is already declared for another live sender."""


class SenderNotDeclaredError(SubscriptionValidationError):
    """Raised when exporting a sender without a transferable identity."""


class UnknownSenderError(SubscriptionImportError):
    """Raised when an imported sender identity was never declared locally."""


class DeadSenderError(SubscriptionImportError):
    """Raised when the local sender for an imported identity no longer exists."""


class SenderRegistry:
    """Map transferable sender identities to local sender objects.

    Senders are stored with weak references, so declaring a sender does not
    keep it alive. A sender must be declared in each process that needs to
    resolve its identity.
    """

    def __init__(self) -> None:
        self._refs: dict[str, weakref.ref[t.Any]] = {}
        self._dead: set[str] = set()

    def declare(self, identity: str, sender: t.Any) -> t.Any:
        """Declare that ``identity`` refers to the local ``sender`` object."""
        if not isinstance(identity, str) or not identity:
            raise SubscriptionValidationError(
                "Sender identity must be a non-empty string."
            )

        if identity == ANY_IDENTITY:
            raise SubscriptionValidationError("Sender identity 'ANY' is reserved.")

        if sender is ANY:
            raise SubscriptionValidationError("ANY cannot be declared as a sender.")

        existing_ref = self._refs.get(identity)

        if existing_ref is not None:
            existing = existing_ref()

            if existing is not None:
                if existing is not sender:
                    raise DuplicateSenderError(
                        f"Sender identity {identity!r} is already declared "
                        "for another object."
                    )

                return sender

            self._refs.pop(identity, None)
            self._dead.add(identity)

        try:
            sender_ref = weakref.ref(sender, self._make_cleanup(identity))
        except TypeError as error:
            raise UnsupportedSenderError(
                f"Sender {sender!r} must support weak references."
            ) from error

        self._refs[identity] = sender_ref
        self._dead.discard(identity)
        return sender

    def resolve(self, identity: str) -> t.Any:
        """Return the live local sender declared for ``identity``."""
        if identity == ANY_IDENTITY:
            raise SubscriptionValidationError(
                "Use ANY directly instead of resolving it."
            )

        sender_ref = self._refs.get(identity)

        if sender_ref is None:
            if identity in self._dead:
                raise DeadSenderError(
                    f"Sender identity {identity!r} refers to a dead object."
                )

            raise UnknownSenderError(f"Sender identity {identity!r} is not declared.")

        sender = sender_ref()

        if sender is None:
            self._refs.pop(identity, None)
            self._dead.add(identity)
            raise DeadSenderError(
                f"Sender identity {identity!r} refers to a dead object."
            )

        return sender

    def identity_for(self, sender: t.Any) -> str:
        """Return the declared transferable identity for ``sender``."""
        if sender is ANY:
            raise SubscriptionValidationError("ANY does not have a sender identity.")

        for identity, sender_ref in self._refs.items():
            if sender_ref() is sender:
                return identity

        raise SenderNotDeclaredError(f"Sender {sender!r} has no declared identity.")

    def _make_cleanup(self, identity: str) -> c.Callable[[weakref.ref[t.Any]], None]:
        def cleanup(ref: weakref.ref[t.Any]) -> None:
            if sys.is_finalizing():
                return

            if self._refs.get(identity) is ref:
                self._refs.pop(identity, None)
                self._dead.add(identity)

        return cleanup


@dataclass(frozen=True)
class Subscription:
    """A transferable description of one signal connection."""

    signal_name: str
    receiver_path: str
    sender_identity: str
    weak: bool

    def to_dict(self) -> dict[str, object]:
        return {
            "signal": self.signal_name,
            "receiver": self.receiver_path,
            "sender": self.sender_identity,
            "weak": self.weak,
        }


class SubscriptionInventory:
    """A collection of subscriptions that can be exchanged between processes."""

    def __init__(self, subscriptions: c.Iterable[Subscription] = ()) -> None:
        self._subscriptions: list[Subscription] = []

        for subscription in subscriptions:
            if subscription not in self._subscriptions:
                self._subscriptions.append(subscription)

    def __iter__(self) -> c.Iterator[Subscription]:
        return iter(self._subscriptions)

    def __len__(self) -> int:
        return len(self._subscriptions)

    def add(
        self,
        signal: NamedSignal,
        receiver: c.Callable[..., t.Any],
        sender: t.Any = ANY,
        weak: bool = True,
        sender_registry: SenderRegistry | None = None,
    ) -> None:
        """Add a locally connected subscription to the exchangeable inventory."""
        signal_name = _validate_signal(signal)
        receiver_path = _receiver_path(receiver)

        if sender is ANY:
            sender_identity = ANY_IDENTITY
        else:
            if sender_registry is None:
                raise SenderNotDeclaredError(
                    f"Sender {sender!r} must be declared before it can be exported."
                )

            sender_identity = sender_registry.identity_for(sender)

        subscription = Subscription(signal_name, receiver_path, sender_identity, weak)

        if subscription not in self._subscriptions:
            self._subscriptions.append(subscription)

    def to_dict(self) -> dict[str, object]:
        """Return JSON-compatible data for this inventory."""
        return {
            "version": INVENTORY_VERSION,
            "subscriptions": [item.to_dict() for item in self._subscriptions],
        }

    @classmethod
    def from_dict(cls, data: dict[str, t.Any]) -> SubscriptionInventory:
        """Validate and create an inventory from exchanged data."""
        if not isinstance(data, dict) or set(data) != {"version", "subscriptions"}:
            raise SubscriptionValidationError(
                "Inventory must contain version and subscriptions."
            )

        if data.get("version") != INVENTORY_VERSION:
            raise SubscriptionValidationError(
                f"Unsupported inventory version {data.get('version')!r}."
            )

        raw_subscriptions = data["subscriptions"]

        if not isinstance(raw_subscriptions, list):
            raise SubscriptionValidationError("Subscriptions must be a list.")

        subscriptions: list[Subscription] = []

        for item in raw_subscriptions:
            if not isinstance(item, dict) or set(item) != {
                "signal",
                "receiver",
                "sender",
                "weak",
            }:
                raise SubscriptionValidationError(
                    "Each subscription has an invalid structure."
                )

            signal_name = item["signal"]
            receiver_path = item["receiver"]
            sender_identity = item["sender"]
            weak: t.Any = item["weak"]

            if not isinstance(signal_name, str) or not signal_name:
                raise SubscriptionValidationError(
                    "Signal name must be a non-empty string."
                )

            if not isinstance(receiver_path, str) or ":" not in receiver_path:
                raise SubscriptionValidationError(
                    "Receiver must be an importable path."
                )

            if not isinstance(sender_identity, str) or not sender_identity:
                raise SubscriptionValidationError(
                    "Sender identity must be a non-empty string."
                )

            if not isinstance(weak, bool):
                raise SubscriptionValidationError(
                    "Receiver weak flag must be a boolean."
                )

            subscription = Subscription(
                signal_name, receiver_path, sender_identity, weak
            )

            if subscription not in subscriptions:
                subscriptions.append(subscription)

        return cls(subscriptions)

    def bind(
        self,
        namespace: Namespace = default_namespace,
        sender_registry: SenderRegistry | None = None,
    ) -> None:
        """Validate all entries against local objects, then connect them."""
        connections: list[tuple[NamedSignal, c.Callable[..., t.Any], t.Any, bool]] = []

        for subscription in self._subscriptions:
            local_signal = namespace.get(subscription.signal_name)

            if not isinstance(local_signal, NamedSignal):
                raise SubscriptionImportError(
                    f"Signal {subscription.signal_name!r} is not available locally."
                )

            receiver = _load_callable(subscription.receiver_path)

            if subscription.sender_identity == ANY_IDENTITY:
                sender: t.Any = ANY
            else:
                if sender_registry is None:
                    raise UnknownSenderError(
                        f"Sender identity {subscription.sender_identity!r} "
                        "is not declared."
                    )

                sender = sender_registry.resolve(subscription.sender_identity)

            connections.append((local_signal, receiver, sender, subscription.weak))

        for local_signal, receiver, sender, weak in connections:
            local_signal.connect(receiver, sender=sender, weak=weak)

    @classmethod
    def import_subscriptions(
        cls,
        data: dict[str, t.Any],
        namespace: Namespace = default_namespace,
        sender_registry: SenderRegistry | None = None,
    ) -> None:
        """Validate exchanged data and bind it to local signals."""
        cls.from_dict(data).bind(namespace, sender_registry)


def import_subscriptions(
    data: dict[str, t.Any],
    namespace: Namespace = default_namespace,
    sender_registry: SenderRegistry | None = None,
) -> None:
    """Validate exchanged data and bind it to local signals."""
    SubscriptionInventory.import_subscriptions(data, namespace, sender_registry)


def _validate_signal(signal: NamedSignal) -> str:
    if not isinstance(signal, NamedSignal):
        raise SubscriptionValidationError(
            "Only named signals can be included in a subscription inventory."
        )

    if not isinstance(signal.name, str) or not signal.name:
        raise SubscriptionValidationError("Signal name must be a non-empty string.")

    return signal.name


def _receiver_path(receiver: c.Callable[..., t.Any]) -> str:
    if inspect.ismethod(receiver) or not callable(receiver):
        raise SubscriptionValidationError("Receiver must be an importable callable.")

    if not (
        inspect.isfunction(receiver)
        or inspect.isbuiltin(receiver)
        or isinstance(receiver, type)
    ):
        raise SubscriptionValidationError("Receiver must be an importable callable.")

    module = getattr(receiver, "__module__", None)
    qualname = getattr(receiver, "__qualname__", None)

    if (
        not isinstance(module, str)
        or not module
        or not isinstance(qualname, str)
        or not qualname
        or "<" in qualname
    ):
        raise SubscriptionValidationError("Receiver must be an importable callable.")

    return f"{module}:{qualname}"


def _load_callable(path: str) -> c.Callable[..., t.Any]:
    try:
        module_name, separator, attribute_path = path.partition(":")

        if not separator or not module_name or not attribute_path:
            raise ValueError

        module = importlib.import_module(module_name)
        imported: t.Any = module

        for attribute in attribute_path.split("."):
            if not attribute:
                raise ValueError

            imported = getattr(imported, attribute)

        if not callable(imported):
            raise ValueError
    except (ImportError, AttributeError, ValueError) as error:
        raise SubscriptionImportError(
            f"Receiver {path!r} cannot be imported."
        ) from error

    return imported
