from __future__ import annotations

import collections.abc as c
import sys
import typing as t
import weakref
from collections import defaultdict
from contextlib import contextmanager
from dataclasses import dataclass
from dataclasses import field
from functools import cached_property
from inspect import iscoroutinefunction
from weakref import WeakMethod

from ._utilities import make_id
from ._utilities import make_ref
from ._utilities import Symbol

F = t.TypeVar("F", bound=c.Callable[..., t.Any])

ANY = Symbol("ANY")
"""Symbol for "any sender"."""

ANY_ID = 0


class RetiredSignalError(RuntimeError):
    """Raised when an operation that would change a retired signal is
    attempted.

    A signal is retired when its namespace is decommissioned through
    :meth:`Namespace.retire`. Retired signals keep the historical identity
    metadata available through read-only accessors such as
    :meth:`Signal.has_receivers_for`, but can no longer receive connections,
    disconnections, or dispatches.
    """


def describe_id(identity: c.Hashable) -> str:
    """Render a receiver or sender identity produced by :func:`make_id` as a
    human-readable label.
    """
    if identity == ANY_ID:
        return repr(ANY)

    if isinstance(identity, tuple):
        func_id, self_id = identity
        return f"bound-method(func=0x{int(func_id):x}, self=0x{int(self_id):x})"

    if isinstance(identity, str):
        return repr(identity)

    if isinstance(identity, int):
        return str(identity)

    # make_id only returns ANY_ID, tuples, str/int values, or id() integers.
    # Keep a defensive rendering for other hashable identity implementations.
    return repr(identity)


def id_to_data(identity: c.Hashable) -> dict[str, t.Any]:
    """Convert a receiver or sender identity into JSON-serializable data."""
    if identity == ANY_ID:
        return {"kind": "any"}

    if isinstance(identity, tuple):
        func_id, self_id = identity
        return {
            "kind": "bound_method",
            "func_id": int(func_id),
            "self_id": int(self_id),
        }

    if isinstance(identity, str):
        return {"kind": "str", "value": identity}

    if isinstance(identity, int):
        return {"kind": "int", "value": identity}

    return {"kind": "other", "value": repr(identity)}


@dataclass(frozen=True)
class ReceiverIdentity:
    """Read-only record of a receiver that was connected when a signal retired.

    Only the receiver's stable identity and the sender scopes it was connected
    to are retained. No reference to the live receiver callable is held, so
    receivers can be garbage collected normally once they are no longer used
    elsewhere.
    """

    receiver_id: c.Hashable
    """Stable identity of the receiver, as produced by :func:`make_id`."""

    sender_ids: tuple[c.Hashable, ...]
    """Sender scopes the receiver was connected to, including :data:`ANY`."""

    weak: bool
    """Whether the receiver was tracked through a weak reference."""

    @property
    def label(self) -> str:
        """Human-readable label for :attr:`receiver_id`."""
        return describe_id(self.receiver_id)

    @property
    def sender_labels(self) -> tuple[str, ...]:
        """Human-readable labels for :attr:`sender_ids`."""
        return tuple(describe_id(sender_id) for sender_id in self.sender_ids)

    def to_dict(self) -> dict[str, t.Any]:
        """Return a JSON-serializable representation of the record."""
        return {
            "receiver_id": id_to_data(self.receiver_id),
            "receiver_label": self.label,
            "sender_ids": [id_to_data(sender_id) for sender_id in self.sender_ids],
            "sender_labels": list(self.sender_labels),
            "weak": self.weak,
        }

    def to_text(self) -> str:
        """Render the record as a human-readable line."""
        scopes = ", ".join(self.sender_labels)
        kind = "weak" if self.weak else "strong"
        return f"receiver {self.label} ({kind}); senders: {scopes}"


@dataclass(frozen=True)
class SenderIdentity:
    """Read-only record of a sender scope that existed when a signal retired.

    Only the sender's stable identity and the identities of the receivers
    connected to that scope are retained. No reference to the live sender is
    held.
    """

    sender_id: c.Hashable
    """Stable identity of the sender, as produced by :func:`make_id`."""

    weak: bool
    """Whether the sender was tracked through a weak reference."""

    receiver_ids: tuple[c.Hashable, ...]
    """Identities of the receivers connected to this sender scope."""

    @property
    def label(self) -> str:
        """Human-readable label for :attr:`sender_id`."""
        return describe_id(self.sender_id)

    @property
    def receiver_labels(self) -> tuple[str, ...]:
        """Human-readable labels for :attr:`receiver_ids`."""
        return tuple(describe_id(receiver_id) for receiver_id in self.receiver_ids)

    def to_dict(self) -> dict[str, t.Any]:
        """Return a JSON-serializable representation of the record."""
        return {
            "sender_id": id_to_data(self.sender_id),
            "sender_label": self.label,
            "weak": self.weak,
            "receiver_ids": [
                id_to_data(receiver_id) for receiver_id in self.receiver_ids
            ],
            "receiver_labels": list(self.receiver_labels),
        }

    def to_text(self) -> str:
        """Render the record as a human-readable line."""
        kind = "weak" if self.weak else "scope"
        receivers = ", ".join(self.receiver_labels)
        return f"sender {self.label} ({kind}); receivers: {receivers}"


@dataclass(frozen=True)
class SignalInventory:
    """Read-only identity inventory captured when a signal retires.

    The inventory stores identities and scopes, never the live receiver or
    sender objects. It remains available both as a standalone object and via
    :attr:`Signal.inventory` on the retired signal instance.
    """

    name: str | None
    """Name of the signal within its namespace, or ``None`` for meta signals."""

    receiver_count: int
    """Number of connected receivers at retirement."""

    sender_count: int
    """Number of distinct sender scopes at retirement."""

    receivers: tuple[ReceiverIdentity, ...] = field(default_factory=tuple)
    """Receiver records, ordered by their readable labels."""

    senders: tuple[SenderIdentity, ...] = field(default_factory=tuple)
    """Sender scope records, ordered by their readable labels."""

    sub_signals: tuple[SignalInventory, ...] = field(default_factory=tuple)
    """Inventories of retired ``receiver_connected``/``receiver_disconnected``
    meta signals.
    """

    def to_dict(self) -> dict[str, t.Any]:
        """Return a JSON-serializable representation of the inventory."""
        return {
            "name": self.name,
            "receiver_count": self.receiver_count,
            "sender_count": self.sender_count,
            "receivers": [receiver.to_dict() for receiver in self.receivers],
            "senders": [sender.to_dict() for sender in self.senders],
            "sub_signals": [sub_signal.to_dict() for sub_signal in self.sub_signals],
        }

    def to_text(self, indent: int = 0) -> str:
        """Render the inventory as a human-readable, indented block."""
        pad = "  " * indent
        lines = [
            f"{pad}signal {self.name!r}: {self.receiver_count} receiver(s), "
            f"{self.sender_count} sender scope(s)"
        ]

        for receiver in self.receivers:
            lines.append(f"{pad}  - {receiver.to_text()}")

        for sender in self.senders:
            lines.append(f"{pad}  - {sender.to_text()}")

        for sub_signal in self.sub_signals:
            lines.append(f"{pad}  - meta signal:")
            lines.append(sub_signal.to_text(indent + 2))

        return "\n".join(lines)


@dataclass(frozen=True)
class NamespaceInventory:
    """Read-only identity inventory captured when a namespace retires."""

    namespace_id: int
    """Stable :func:`id` of the retired namespace instance."""

    retired_at_count: int
    """Number of signals removed from the namespace at retirement."""

    signals: tuple[SignalInventory, ...] = field(default_factory=tuple)
    """Per-signal inventories, ordered by signal name."""

    def to_dict(self) -> dict[str, t.Any]:
        """Return a JSON-serializable representation of the inventory."""
        return {
            "namespace_id": self.namespace_id,
            "retired_at_count": self.retired_at_count,
            "signals": [
                signal_inventory.to_dict() for signal_inventory in self.signals
            ],
        }

    def to_text(self) -> str:
        """Render the inventory as a human-readable block."""
        header = (
            f"namespace 0x{self.namespace_id:x}: "
            f"{self.retired_at_count} retired signal(s)"
        )

        if not self.signals:
            return header

        body = "\n".join(
            signal_inventory.to_text(indent=1) for signal_inventory in self.signals
        )
        return f"{header}\n{body}"


class Signal:
    """A notification emitter.

    :param doc: The docstring for the signal.
    """

    ANY = ANY
    """An alias for the :data:`~blinker.ANY` sender symbol."""

    set_class: type[set[t.Any]] = set
    """The set class to use for tracking connected receivers and senders.
    Python's ``set`` is unordered. If receivers must be dispatched in the order
    they were connected, an ordered set implementation can be used.

    .. versionadded:: 1.7
    """

    @cached_property
    def receiver_connected(self) -> Signal:
        """Emitted at the end of each :meth:`connect` call.

        The signal sender is the signal instance, and the :meth:`connect`
        arguments are passed through: ``receiver``, ``sender``, and ``weak``.

        .. versionadded:: 1.2
        """
        return Signal(doc="Emitted after a receiver connects.")

    @cached_property
    def receiver_disconnected(self) -> Signal:
        """Emitted at the end of each :meth:`disconnect` call.

        The sender is the signal instance, and the :meth:`disconnect` arguments
        are passed through: ``receiver`` and ``sender``.

        This signal is emitted **only** when :meth:`disconnect` is called
        explicitly. This signal cannot be emitted by an automatic disconnect
        when a weakly referenced receiver or sender goes out of scope, as the
        instance is no longer be available to be used as the sender for this
        signal.

        An alternative approach is available by subscribing to
        :attr:`receiver_connected` and setting up a custom weakref cleanup
        callback on weak receivers and senders.

        .. versionadded:: 1.2
        """
        return Signal(doc="Emitted after a receiver disconnects.")

    def __init__(self, doc: str | None = None) -> None:
        if doc:
            self.__doc__ = doc

        self.receivers: dict[
            t.Any, weakref.ref[c.Callable[..., t.Any]] | c.Callable[..., t.Any]
        ] = {}
        """The map of connected receivers. Useful to quickly check if any
        receivers are connected to the signal: ``if s.receivers:``. The
        structure and data is not part of the public API, but checking its
        boolean value is.
        """

        self.is_muted: bool = False
        self.retired: bool = False
        """Whether the signal has been retired by :meth:`Namespace.retire`.
        Retired signals expose read-only identity metadata but reject any
        operation that would dispatch or change their connections.
        """

        self.inventory: SignalInventory | None = None
        """The read-only identity inventory captured when the signal retired,
        or ``None`` while the signal is active.
        """

        # Values become ``frozenset`` snapshots after retirement, so the
        # mutable ``set`` interface is only assumed inside guarded active-only
        # paths such as :meth:`_disconnect`.
        self._by_receiver: dict[t.Any, c.Set[t.Any]] = defaultdict(self.set_class)
        self._by_sender: dict[t.Any, c.Set[t.Any]] = defaultdict(self.set_class)
        self._weak_senders: dict[t.Any, weakref.ref[t.Any]] = {}

    def _require_active(self, operation: str) -> None:
        if self.retired:
            raise RetiredSignalError(
                f"Cannot {operation} a retired signal; it is retained for"
                " read-only identity queries only."
            )

    def connect(self, receiver: F, sender: t.Any = ANY, weak: bool = True) -> F:
        """Connect ``receiver`` to be called when the signal is sent by
        ``sender``.

        :param receiver: The callable to call when :meth:`send` is called with
            the given ``sender``, passing ``sender`` as a positional argument
            along with any extra keyword arguments.
        :param sender: Any object or :data:`ANY`. ``receiver`` will only be
            called when :meth:`send` is called with this sender. If ``ANY``, the
            receiver will be called for any sender. A receiver may be connected
            to multiple senders by calling :meth:`connect` multiple times.
        :param weak: Track the receiver with a :mod:`weakref`. The receiver will
            be automatically disconnected when it is garbage collected. When
            connecting a receiver defined within a function, set to ``False``,
            otherwise it will be disconnected when the function scope ends.
        """
        self._require_active("connect a receiver to")

        receiver_id = make_id(receiver)
        sender_id = ANY_ID if sender is ANY else make_id(sender)

        if weak:
            self.receivers[receiver_id] = make_ref(
                receiver, self._make_cleanup_receiver(receiver_id)
            )
        else:
            self.receivers[receiver_id] = receiver

        t.cast(set[t.Any], self._by_sender[sender_id]).add(receiver_id)
        t.cast(set[t.Any], self._by_receiver[receiver_id]).add(sender_id)

        if sender is not ANY and sender_id not in self._weak_senders:
            # store a cleanup for weakref-able senders
            try:
                self._weak_senders[sender_id] = make_ref(
                    sender, self._make_cleanup_sender(sender_id)
                )
            except TypeError:
                pass

        if "receiver_connected" in self.__dict__ and self.receiver_connected.receivers:
            try:
                self.receiver_connected.send(
                    self, receiver=receiver, sender=sender, weak=weak
                )
            except TypeError:
                # TODO no explanation or test for this
                self.disconnect(receiver, sender)
                raise

        return receiver

    def connect_via(self, sender: t.Any, weak: bool = False) -> c.Callable[[F], F]:
        """Connect the decorated function to be called when the signal is sent
        by ``sender``.

        The decorated function will be called when :meth:`send` is called with
        the given ``sender``, passing ``sender`` as a positional argument along
        with any extra keyword arguments.

        :param sender: Any object or :data:`ANY`. ``receiver`` will only be
            called when :meth:`send` is called with this sender. If ``ANY``, the
            receiver will be called for any sender. A receiver may be connected
            to multiple senders by calling :meth:`connect` multiple times.
        :param weak: Track the receiver with a :mod:`weakref`. The receiver will
            be automatically disconnected when it is garbage collected. When
            connecting a receiver defined within a function, set to ``False``,
            otherwise it will be disconnected when the function scope ends.=

        .. versionadded:: 1.1
        """

        def decorator(fn: F) -> F:
            self._require_active("connect a receiver to")
            self.connect(fn, sender, weak)
            return fn

        return decorator

    @contextmanager
    def connected_to(
        self, receiver: c.Callable[..., t.Any], sender: t.Any = ANY
    ) -> c.Generator[None, None, None]:
        """A context manager that temporarily connects ``receiver`` to the
        signal while a ``with`` block executes. When the block exits, the
        receiver is disconnected. Useful for tests.

        :param receiver: The callable to call when :meth:`send` is called with
            the given ``sender``, passing ``sender`` as a positional argument
            along with any extra keyword arguments.
        :param sender: Any object or :data:`ANY`. ``receiver`` will only be
            called when :meth:`send` is called with this sender. If ``ANY``, the
            receiver will be called for any sender.

        .. versionadded:: 1.1
        """
        self._require_active("connect a receiver to")
        self.connect(receiver, sender=sender, weak=False)

        try:
            yield None
        finally:
            self.disconnect(receiver)

    @contextmanager
    def muted(self) -> c.Generator[None, None, None]:
        """A context manager that temporarily disables the signal. No receivers
        will be called if the signal is sent, until the ``with`` block exits.
        Useful for tests.
        """
        self._require_active("mute")
        self.is_muted = True

        try:
            yield None
        finally:
            self.is_muted = False

    def send(
        self,
        sender: t.Any | None = None,
        /,
        *,
        _async_wrapper: c.Callable[
            [c.Callable[..., c.Coroutine[t.Any, t.Any, t.Any]]], c.Callable[..., t.Any]
        ]
        | None = None,
        **kwargs: t.Any,
    ) -> list[tuple[c.Callable[..., t.Any], t.Any]]:
        """Call all receivers that are connected to the given ``sender``
        or :data:`ANY`. Each receiver is called with ``sender`` as a positional
        argument along with any extra keyword arguments. Return a list of
        ``(receiver, return value)`` tuples.

        The order receivers are called is undefined, but can be influenced by
        setting :attr:`set_class`.

        If a receiver raises an exception, that exception will propagate up.
        This makes debugging straightforward, with an assumption that correctly
        implemented receivers will not raise.

        :param sender: Call receivers connected to this sender, in addition to
            those connected to :data:`ANY`.
        :param _async_wrapper: Will be called on any receivers that are async
            coroutines to turn them into sync callables. For example, could run
            the receiver with an event loop.
        :param kwargs: Extra keyword arguments to pass to each receiver.

        .. versionchanged:: 1.7
            Added the ``_async_wrapper`` argument.
        """
        self._require_active("send")

        if self.is_muted:
            return []

        results = []

        for receiver in self.receivers_for(sender):
            if iscoroutinefunction(receiver):
                if _async_wrapper is None:
                    raise RuntimeError("Cannot send to a coroutine function.")

                result = _async_wrapper(receiver)(sender, **kwargs)
            else:
                result = receiver(sender, **kwargs)

            results.append((receiver, result))

        return results

    async def send_async(
        self,
        sender: t.Any | None = None,
        /,
        *,
        _sync_wrapper: c.Callable[
            [c.Callable[..., t.Any]], c.Callable[..., c.Coroutine[t.Any, t.Any, t.Any]]
        ]
        | None = None,
        **kwargs: t.Any,
    ) -> list[tuple[c.Callable[..., t.Any], t.Any]]:
        """Await all receivers that are connected to the given ``sender``
        or :data:`ANY`. Each receiver is called with ``sender`` as a positional
        argument along with any extra keyword arguments. Return a list of
        ``(receiver, return value)`` tuples.

        The order receivers are called is undefined, but can be influenced by
        setting :attr:`set_class`.

        If a receiver raises an exception, that exception will propagate up.
        This makes debugging straightforward, with an assumption that correctly
        implemented receivers will not raise.

        :param sender: Call receivers connected to this sender, in addition to
            those connected to :data:`ANY`.
        :param _sync_wrapper: Will be called on any receivers that are sync
            callables to turn them into async coroutines. For example,
            could call the receiver in a thread.
        :param kwargs: Extra keyword arguments to pass to each receiver.

        .. versionadded:: 1.7
        """
        self._require_active("send to")

        if self.is_muted:
            return []

        results = []

        for receiver in self.receivers_for(sender):
            if not iscoroutinefunction(receiver):
                if _sync_wrapper is None:
                    raise RuntimeError("Cannot send to a non-coroutine function.")

                result = await _sync_wrapper(receiver)(sender, **kwargs)
            else:
                result = await receiver(sender, **kwargs)

            results.append((receiver, result))

        return results

    def has_receivers_for(self, sender: t.Any) -> bool:
        """Check if there is at least one receiver that will be called with the
        given ``sender``. A receiver connected to :data:`ANY` will always be
        called, regardless of sender. Does not check if weakly referenced
        receivers are still live. See :meth:`receivers_for` for a stronger
        search.

        :param sender: Check for receivers connected to this sender, in addition
            to those connected to :data:`ANY`.
        """
        if self.retired:
            if sender is ANY:
                return False

            return make_id(sender) in self._by_sender

        if not self.receivers:
            return False

        if self._by_sender[ANY_ID]:
            return True

        if sender is ANY:
            return False

        return make_id(sender) in self._by_sender

    def receivers_for(
        self, sender: t.Any
    ) -> c.Generator[c.Callable[..., t.Any], None, None]:
        """Yield each receiver to be called for ``sender``, in addition to those
        to be called for :data:`ANY`. Weakly referenced receivers that are not
        live will be disconnected and skipped.

        :param sender: Yield receivers connected to this sender, in addition
            to those connected to :data:`ANY`.
        """
        if self.retired:
            raise RetiredSignalError(
                "Retired signals no longer hold receiver callables; inspect"
                " ``signal.inventory`` for the historical receiver identities"
                " and sender scopes instead."
            )

        # TODO: test receivers_for(ANY)
        if not self.receivers:
            return

        sender_id = make_id(sender)

        if sender_id in self._by_sender:
            ids = self._by_sender[ANY_ID] | self._by_sender[sender_id]
        else:
            ids = self._by_sender[ANY_ID].copy()

        for receiver_id in ids:
            receiver = self.receivers.get(receiver_id)

            if receiver is None:
                continue

            if isinstance(receiver, weakref.ref):
                strong = receiver()

                if strong is None:
                    self._disconnect(receiver_id, ANY_ID)
                    continue

                yield strong
            else:
                yield receiver

    def disconnect(self, receiver: c.Callable[..., t.Any], sender: t.Any = ANY) -> None:
        """Disconnect ``receiver`` from being called when the signal is sent by
        ``sender``.

        :param receiver: A connected receiver callable.
        :param sender: Disconnect from only this sender. By default, disconnect
            from all senders.
        """
        self._require_active("disconnect a receiver from")

        sender_id: c.Hashable

        if sender is ANY:
            sender_id = ANY_ID
        else:
            sender_id = make_id(sender)

        receiver_id = make_id(receiver)
        self._disconnect(receiver_id, sender_id)

        if (
            "receiver_disconnected" in self.__dict__
            and self.receiver_disconnected.receivers
        ):
            self.receiver_disconnected.send(self, receiver=receiver, sender=sender)

    def _disconnect(self, receiver_id: c.Hashable, sender_id: c.Hashable) -> None:
        if sender_id == ANY_ID:
            if self._by_receiver.pop(receiver_id, None) is not None:
                for bucket in self._by_sender.values():
                    t.cast(set[t.Any], bucket).discard(receiver_id)

            self.receivers.pop(receiver_id, None)
        else:
            t.cast(set[t.Any], self._by_sender[sender_id]).discard(receiver_id)
            t.cast(set[t.Any], self._by_receiver[receiver_id]).discard(sender_id)

    def _make_cleanup_receiver(
        self, receiver_id: c.Hashable
    ) -> c.Callable[[weakref.ref[c.Callable[..., t.Any]]], None]:
        """Create a callback function to disconnect a weakly referenced
        receiver when it is garbage collected.
        """

        def cleanup(ref: weakref.ref[c.Callable[..., t.Any]]) -> None:
            # If the interpreter is shutting down, disconnecting can result in a
            # weird ignored exception. Don't call it in that case.
            if not sys.is_finalizing():
                self._disconnect(receiver_id, ANY_ID)

        return cleanup

    def _make_cleanup_sender(
        self, sender_id: c.Hashable
    ) -> c.Callable[[weakref.ref[t.Any]], None]:
        """Create a callback function to disconnect all receivers for a weakly
        referenced sender when it is garbage collected.
        """
        assert sender_id != ANY_ID

        def cleanup(ref: weakref.ref[t.Any]) -> None:
            self._weak_senders.pop(sender_id, None)

            for receiver_id in self._by_sender.pop(sender_id, ()):
                t.cast(set[t.Any], self._by_receiver[receiver_id]).discard(sender_id)

        return cleanup

    def _cleanup_bookkeeping(self) -> None:
        """Prune unused sender/receiver bookkeeping. Not threadsafe.

        Connecting & disconnecting leaves behind a small amount of bookkeeping
        data. Typical workloads using Blinker, for example in most web apps,
        Flask, CLI scripts, etc., are not adversely affected by this
        bookkeeping.

        With a long-running process performing dynamic signal routing with high
        volume, e.g. connecting to function closures, senders are all unique
        object instances. Doing all of this over and over may cause memory usage
        to grow due to extraneous bookkeeping. (An empty ``set`` for each stale
        sender/receiver pair.)

        This method will prune that bookkeeping away, with the caveat that such
        pruning is not threadsafe. The risk is that cleanup of a fully
        disconnected receiver/sender pair occurs while another thread is
        connecting that same pair. If you are in the highly dynamic, unique
        receiver/sender situation that has lead you to this method, that failure
        mode is perhaps not a big deal for you.
        """
        for mapping in (self._by_sender, self._by_receiver):
            for ident, bucket in list(mapping.items()):
                if not bucket:
                    mapping.pop(ident, None)

    def retire(self) -> SignalInventory:
        """Retire this signal and return its read-only identity inventory.

        After retirement, the signal keeps historical receiver and sender
        identities available for read-only queries, but rejects operations that
        would dispatch or change its connections. No live receiver or sender
        object is retained by the returned inventory.

        Named signals are normally retired through :meth:`Namespace.retire`,
        which also removes them from the namespace and rebuilds a fresh signal
        for the same name on the next request. This method is useful for
        anonymous signals or when a signal instance is already on hand.
        """
        name = getattr(self, "name", None)
        return self._retire(name)

    def _retire(self, name: str | None = None) -> SignalInventory:
        """Snapshot the signal's identity metadata and mark it read-only.

        The returned inventory contains only stable receiver/sender identities
        and their scopes. All live receiver callables and weak references are
        dropped, so the retired signal does not keep any listener or sender
        object alive for the sake of later queries.
        """
        if self.retired and self.inventory is not None:
            return self.inventory

        self._cleanup_bookkeeping()

        # Weak receivers may have died without their cleanup running yet, for
        # example on implementations where garbage collection is deferred.
        # Prune them while the signal is still active so the inventory only
        # records identities that were live at retirement.
        for receiver_id, stored in list(self.receivers.items()):
            if isinstance(stored, (weakref.ref, WeakMethod)) and stored() is None:
                self._disconnect(receiver_id, ANY_ID)

        self._cleanup_bookkeeping()

        sub_signal_inventories: list[SignalInventory] = []

        for meta_name in ("receiver_connected", "receiver_disconnected"):
            meta_signal = self.__dict__.get(meta_name)

            if isinstance(meta_signal, Signal):
                sub_signal_inventories.append(meta_signal._retire(meta_name))

        receiver_records: list[ReceiverIdentity] = []

        for receiver_id in sorted(self._by_receiver, key=describe_id):
            stored = self.receivers.get(receiver_id)

            if stored is None:
                continue

            is_weak = isinstance(stored, (weakref.ref, WeakMethod))
            sender_ids = tuple(sorted(self._by_receiver[receiver_id], key=describe_id))
            receiver_records.append(
                ReceiverIdentity(
                    receiver_id=receiver_id,
                    sender_ids=sender_ids,
                    weak=is_weak,
                )
            )

        sender_records: list[SenderIdentity] = []

        for sender_id in sorted(self._by_sender, key=describe_id):
            receiver_ids = tuple(sorted(self._by_sender[sender_id], key=describe_id))
            sender_records.append(
                SenderIdentity(
                    sender_id=sender_id,
                    weak=sender_id in self._weak_senders,
                    receiver_ids=receiver_ids,
                )
            )

        inventory = SignalInventory(
            name=name,
            receiver_count=len(receiver_records),
            sender_count=len(sender_records),
            receivers=tuple(receiver_records),
            senders=tuple(sender_records),
            sub_signals=tuple(sub_signal_inventories),
        )

        frozen_by_receiver = {
            ident: frozenset(bucket) for ident, bucket in self._by_receiver.items()
        }
        frozen_by_sender = {
            ident: frozenset(bucket) for ident, bucket in self._by_sender.items()
        }

        # Drop every strong and weak reference to live listeners and senders.
        # Only identity integers and hashable scope values remain available for
        # read-only historical queries.
        self.receivers = {}
        self._weak_senders = {}
        self._by_receiver = frozen_by_receiver
        self._by_sender = frozen_by_sender
        self.retired = True
        self.inventory = inventory
        return inventory

    def _clear_state(self) -> None:
        """Disconnect all receivers and senders. Useful for tests."""
        self._require_active("clear")
        self._weak_senders.clear()
        self.receivers.clear()
        self._by_sender.clear()
        self._by_receiver.clear()


class NamedSignal(Signal):
    """A named generic notification emitter. The name is not used by the signal
    itself, but matches the key in the :class:`Namespace` that it belongs to.

    :param name: The name of the signal within the namespace.
    :param doc: The docstring for the signal.
    """

    def __init__(self, name: str, doc: str | None = None) -> None:
        super().__init__(doc)

        #: The name of this signal.
        self.name: str = name

    def __repr__(self) -> str:
        base = super().__repr__()
        return f"{base[:-1]}; {self.name!r}>"  # noqa: E702


class Namespace(dict[str, NamedSignal]):
    """A dict mapping names to signals."""

    def signal(self, name: str, doc: str | None = None) -> NamedSignal:
        """Return the :class:`NamedSignal` for the given ``name``, creating it
        if required. Repeated calls with the same name return the same signal.

        :param name: The name of the signal.
        :param doc: The docstring of the signal.
        """
        if name not in self:
            self[name] = NamedSignal(name, doc)

        return self[name]

    def retire(self, name: str | None = None) -> NamespaceInventory:
        """Retire signals and capture their identity metadata in an inventory.

        With no ``name``, every signal in the namespace is retired and removed,
        leaving the namespace empty and ready to create fresh signals with the
        same names. With a ``name``, only that signal is retired and removed.

        Retirement snapshots the historical receiver and sender identities and
        their scopes. No live receiver or sender object is retained by the
        inventory, and each retired signal rejects later mutating or dispatch
        operations with :class:`RetiredSignalError` while keeping its identity
        metadata available as read-only data.

        :param name: Name of a single signal to retire, or ``None`` to retire
            the whole namespace.
        """
        if name is None:
            names = sorted(self)
            signals = [self.pop(signal_name) for signal_name in names]
        else:
            signals = [self.pop(name)]
            names = [name]

        inventories = tuple(
            retired_signal._retire(signal_name)
            for signal_name, retired_signal in zip(names, signals)
        )

        return NamespaceInventory(
            namespace_id=id(self),
            retired_at_count=len(inventories),
            signals=inventories,
        )


class _PNamespaceSignal(t.Protocol):
    def __call__(self, name: str, doc: str | None = None) -> NamedSignal: ...


default_namespace: Namespace = Namespace()
"""A default :class:`Namespace` for creating named signals. :func:`signal`
creates a :class:`NamedSignal` in this namespace.
"""

signal: _PNamespaceSignal = default_namespace.signal
"""Return a :class:`NamedSignal` in :data:`default_namespace` with the given
``name``, creating it if required. Repeated calls with the same name return the
same signal.
"""
