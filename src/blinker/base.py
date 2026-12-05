from __future__ import annotations

import collections.abc as c
import sys
import threading
import typing as t
import weakref
from collections import defaultdict
from contextlib import contextmanager
from functools import cached_property
from inspect import iscoroutinefunction

from ._utilities import make_id
from ._utilities import make_ref
from ._utilities import Symbol

F = t.TypeVar("F", bound=c.Callable[..., t.Any])

ANY = Symbol("ANY")
"""Symbol for "any sender"."""

ANY_ID = 0


class Takeover:
    """The state of an explicit receiver takeover.

    An instance is returned by :meth:`Signal.takeover`. It records the
    receiver that is being replaced, the receiver that takes its place, and
    the sender associations that are moving between them. A takeover created
    while a signal is dispatching stays :attr:`pending` until that dispatch
    finishes, so an in-flight send never sees a half-applied transfer. It can
    be cancelled with :meth:`rollback` before that boundary is crossed.

    A takeover may also be used as a context manager. A normal exit requests
    :meth:`commit`, while an exception requests :meth:`rollback`.
    """

    __slots__ = (
        "_signal",
        "_receiver_ref",
        "_receiver_strong",
        "_replacement",
        "_sender",
        "_weak",
        "_weak_arg",
        "_old_id",
        "_new_id",
        "_snapshot",
        "_new_snapshot",
        "_new_existed",
        "_new_prior_weak",
        "_transferred",
        "_status",
    )

    def __init__(
        self,
        signal: Signal,
        receiver: c.Callable[..., t.Any],
        replacement: c.Callable[..., t.Any],
        sender: t.Any,
        weak: bool | None,
    ) -> None:
        self._signal = signal
        self._replacement = replacement
        self._sender = sender
        self._weak_arg = weak
        self._old_id = make_id(receiver)
        self._new_id = make_id(replacement)

        # Keep the source observable without necessarily keeping it alive. A
        # weak receiver may be collected while a takeover is pending; the
        # sender associations captured here are enough to complete it.
        try:
            self._receiver_ref: weakref.ref[c.Callable[..., t.Any]] | None = (
                make_ref(receiver)
            )
            self._receiver_strong: c.Callable[..., t.Any] | None = None
        except TypeError:
            self._receiver_ref = None
            self._receiver_strong = receiver

        source_entry = signal.receivers.get(self._old_id)
        self._snapshot = set(signal._by_receiver.get(self._old_id, ()))
        self._new_snapshot = set(signal._by_receiver.get(self._new_id, ()))
        self._new_existed = self._new_id in signal.receivers
        self._new_prior_weak = (
            isinstance(signal.receivers[self._new_id], weakref.ref)
            if self._new_existed
            else None
        )

        if weak is None:
            self._weak = (
                isinstance(source_entry, weakref.ref)
                if source_entry is not None
                else True
            )
        else:
            self._weak = weak

        self._transferred: set[t.Any] = set()
        self._status = "pending"

    @property
    def receiver(self) -> c.Callable[..., t.Any] | None:
        """The receiver being replaced, or ``None`` if it was collected."""
        if self._receiver_ref is None:
            return self._receiver_strong

        return self._receiver_ref()

    source = receiver
    old = receiver
    old_receiver = receiver

    @property
    def replacement(self) -> c.Callable[..., t.Any]:
        """The receiver that receives the sender associations."""
        return self._replacement

    target = replacement
    new = replacement
    new_receiver = replacement

    @property
    def sender(self) -> t.Any:
        """The sender whose associations move, or :data:`ANY` for all."""
        return self._sender

    @property
    def weak(self) -> bool:
        """Whether the replacement uses a weak subscription."""
        return self._weak

    @property
    def status(self) -> str:
        """``"pending"``, ``"applied"``, or ``"rolled_back"``."""
        return self._status

    @property
    def pending(self) -> bool:
        return self._status == "pending"

    @property
    def applied(self) -> bool:
        return self._status == "applied"

    effective = applied
    committed = applied

    @property
    def rolled_back(self) -> bool:
        return self._status == "rolled_back"

    @property
    def done(self) -> bool:
        return self._status != "pending"

    def commit(self) -> Takeover:
        """Make the takeover effective as soon as no send is in progress."""
        self._signal._commit_takeover(self)
        return self

    apply = commit

    def rollback(self) -> Takeover:
        """Cancel a pending takeover, or undo one that is already effective."""
        self._signal._rollback_takeover(self)
        return self

    cancel = rollback
    abort = rollback

    def __enter__(self) -> Takeover:
        return self

    def __exit__(self, exc_type: t.Any, exc: t.Any, tb: t.Any) -> None:
        if exc_type is None:
            self.commit()
        else:
            self.rollback()

    def __repr__(self) -> str:
        return (
            f"<{type(self).__name__} {self._status} "
            f"{self.receiver!r} -> {self._replacement!r}>"
        )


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
        self._by_receiver: dict[t.Any, set[t.Any]] = defaultdict(self.set_class)
        self._by_sender: dict[t.Any, set[t.Any]] = defaultdict(self.set_class)
        self._weak_senders: dict[t.Any, weakref.ref[t.Any]] = {}
        self._takeover_lock = threading.RLock()
        self._dispatch_count = 0
        self._pending_takeovers: list[Takeover] = []
        self._applying_takeover = 0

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
        receiver_id = make_id(receiver)
        sender_id = ANY_ID if sender is ANY else make_id(sender)

        if weak:
            self.receivers[receiver_id] = make_ref(
                receiver, self._make_cleanup_receiver(receiver_id)
            )
        else:
            self.receivers[receiver_id] = receiver

        self._by_sender[sender_id].add(receiver_id)
        self._by_receiver[receiver_id].add(sender_id)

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
        self.is_muted = True

        try:
            yield None
        finally:
            self.is_muted = False

    def takeover(
        self,
        receiver: c.Callable[..., t.Any],
        replacement: c.Callable[..., t.Any],
        sender: t.Any = ANY,
        weak: bool | None = None,
        *,
        defer: bool = False,
    ) -> Takeover:
        """Move ``receiver``'s subscriptions to ``replacement``.

        The sender associations and the weak or strong subscription mode of
        ``receiver`` are handed to ``replacement`` at an atomic boundary. Pass
        a specific ``sender`` to move only that association, or leave it as
        :data:`ANY` to move every association. Pass ``weak`` to override the
        source receiver's weak or strong subscription mode.

        If a send is currently in progress, the takeover stays pending until
        that send finishes. This guarantees that an in-flight signal calls the
        old receiver or the new receiver completely, never a mix of both and
        never neither because a weak receiver vanished between lookups. The
        returned :class:`Takeover` can be rolled back while it is pending.
        Setting ``defer`` to ``True`` keeps the takeover pending even when no
        send is in progress, so it can be committed or rolled back explicitly.

        .. versionadded:: 1.10
        """
        with self._takeover_lock:
            transfer = Takeover(self, receiver, replacement, sender, weak)

            if defer or self._dispatch_count or self._applying_takeover:
                self._pending_takeovers.append(transfer)
            else:
                self._apply_takeover(transfer)

        return transfer

    def take_over(
        self,
        receiver: c.Callable[..., t.Any],
        replacement: c.Callable[..., t.Any],
        sender: t.Any = ANY,
        weak: bool | None = None,
        *,
        defer: bool = False,
    ) -> Takeover:
        """Alias for :meth:`takeover`."""
        return self.takeover(receiver, replacement, sender, weak, defer=defer)

    def handover(
        self,
        receiver: c.Callable[..., t.Any],
        replacement: c.Callable[..., t.Any],
        sender: t.Any = ANY,
        weak: bool | None = None,
        *,
        defer: bool = False,
    ) -> Takeover:
        """Alias for :meth:`takeover`."""
        return self.takeover(receiver, replacement, sender, weak, defer=defer)

    hand_off = handover
    hand_over = handover
    handoff = handover

    def transfer(
        self,
        receiver: c.Callable[..., t.Any],
        replacement: c.Callable[..., t.Any],
        sender: t.Any = ANY,
        weak: bool | None = None,
        *,
        defer: bool = False,
    ) -> Takeover:
        """Alias for :meth:`takeover`."""
        return self.takeover(receiver, replacement, sender, weak, defer=defer)

    def adopt(
        self,
        receiver: c.Callable[..., t.Any],
        replacement: c.Callable[..., t.Any],
        sender: t.Any = ANY,
        weak: bool | None = None,
        *,
        defer: bool = False,
    ) -> Takeover:
        """Alias for :meth:`takeover`."""
        return self.takeover(receiver, replacement, sender, weak, defer=defer)

    def prepare_takeover(
        self,
        receiver: c.Callable[..., t.Any],
        replacement: c.Callable[..., t.Any],
        sender: t.Any = ANY,
        weak: bool | None = None,
    ) -> Takeover:
        """Create a takeover that stays pending until committed."""
        return self.takeover(receiver, replacement, sender, weak, defer=True)

    takeover_receiver = takeover
    handover_receiver = takeover
    transfer_receiver = takeover

    @property
    def pending_takeovers(self) -> tuple[Takeover, ...]:
        """The takeovers waiting for the current dispatch to finish."""
        return tuple(self._pending_takeovers)

    @property
    def is_dispatching(self) -> bool:
        """Whether a send is currently in progress."""
        return self._dispatch_count > 0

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
        if self.is_muted:
            return []

        results = []

        with self._takeover_lock:
            if self._dispatch_count == 0 and self._applying_takeover == 0:
                self._flush_orphaned_takeovers()

            self._dispatch_count += 1

        try:
            for receiver in self.receivers_for(sender):
                if iscoroutinefunction(receiver):
                    if _async_wrapper is None:
                        raise RuntimeError("Cannot send to a coroutine function.")

                    result = _async_wrapper(receiver)(sender, **kwargs)
                else:
                    result = receiver(sender, **kwargs)

                results.append((receiver, result))

            return results
        finally:
            with self._takeover_lock:
                self._dispatch_count -= 1

                if self._dispatch_count == 0 and self._applying_takeover == 0:
                    self._flush_takeovers()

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
        if self.is_muted:
            return []

        results = []

        with self._takeover_lock:
            if self._dispatch_count == 0 and self._applying_takeover == 0:
                self._flush_orphaned_takeovers()

            self._dispatch_count += 1

        try:
            for receiver in self.receivers_for(sender):
                if not iscoroutinefunction(receiver):
                    if _sync_wrapper is None:
                        raise RuntimeError("Cannot send to a non-coroutine function.")

                    result = await _sync_wrapper(receiver)(sender, **kwargs)
                else:
                    result = await receiver(sender, **kwargs)

                results.append((receiver, result))

            return results
        finally:
            with self._takeover_lock:
                self._dispatch_count -= 1

                if self._dispatch_count == 0 and self._applying_takeover == 0:
                    self._flush_takeovers()

    def has_receivers_for(self, sender: t.Any) -> bool:
        """Check if there is at least one receiver that will be called with the
        given ``sender``. A receiver connected to :data:`ANY` will always be
        called, regardless of sender. Does not check if weakly referenced
        receivers are still live. See :meth:`receivers_for` for a stronger
        search.

        :param sender: Check for receivers connected to this sender, in addition
            to those connected to :data:`ANY`.
        """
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
        # TODO: test receivers_for(ANY)
        if not self.receivers:
            return

        sender_id = make_id(sender)

        if sender_id in self._by_sender:
            ids = self._by_sender[ANY_ID] | self._by_sender[sender_id]
        else:
            ids = self._by_sender[ANY_ID].copy()

        # Resolve the whole batch before yielding the first receiver. A send
        # can mutate subscriptions while it is dispatching, for example by
        # starting a takeover. The batch must remain a complete snapshot so
        # that the sender's packet is never split between old and new receivers
        # or dropped when a weak reference is pruned between two lookups.
        resolved: list[c.Callable[..., t.Any]] = []

        for receiver_id in list(ids):
            receiver = self.receivers.get(receiver_id)

            if receiver is None:
                continue

            if isinstance(receiver, weakref.ref):
                strong = receiver()

                if strong is None:
                    self._disconnect(receiver_id, ANY_ID)
                    continue

                resolved.append(strong)
            else:
                resolved.append(receiver)

        yield from resolved

    def disconnect(self, receiver: c.Callable[..., t.Any], sender: t.Any = ANY) -> None:
        """Disconnect ``receiver`` from being called when the signal is sent by
        ``sender``.

        :param receiver: A connected receiver callable.
        :param sender: Disconnect from only this sender. By default, disconnect
            from all senders.
        """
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
                    bucket.discard(receiver_id)

            self.receivers.pop(receiver_id, None)
        else:
            self._by_sender[sender_id].discard(receiver_id)
            self._by_receiver[receiver_id].discard(sender_id)

    def _commit_takeover(self, transfer: Takeover) -> None:
        with self._takeover_lock:
            if transfer._status != "pending":
                return

            if self._dispatch_count or self._applying_takeover:
                if not any(item is transfer for item in self._pending_takeovers):
                    self._pending_takeovers.append(transfer)

                # It will be applied at the dispatch boundary.
                return

            self._pending_takeovers[:] = [
                item for item in self._pending_takeovers if item is not transfer
            ]
            self._apply_takeover(transfer)

    def _rollback_takeover(self, transfer: Takeover) -> None:
        with self._takeover_lock:
            if transfer._status == "pending":
                self._pending_takeovers[:] = [
                    item
                    for item in self._pending_takeovers
                    if item is not transfer
                ]
                transfer._status = "rolled_back"
            elif transfer._status == "applied":
                self._reverse_takeover(transfer)
                transfer._status = "rolled_back"

    def _flush_takeovers(self) -> None:
        """Apply queued takeovers now that no dispatch is in progress."""
        if self._applying_takeover:
            return

        while self._pending_takeovers:
            transfer = self._pending_takeovers.pop(0)

            if transfer._status == "pending":
                self._apply_takeover(transfer)

    def _flush_orphaned_takeovers(self) -> None:
        """Complete pending takeovers whose source receiver was collected.

        The captured sender associations make the handoff possible even though
        the weak source is gone. Applying it before a new dispatch starts keeps
        the first packet after collection from being delivered to nobody.
        """
        if self._applying_takeover:
            return

        for transfer in list(self._pending_takeovers):
            if transfer._status == "pending" and transfer.receiver is None:
                self._pending_takeovers[:] = [
                    item for item in self._pending_takeovers if item is not transfer
                ]
                self._apply_takeover(transfer, flush=False)

    def _sender_is_live(self, sender_id: t.Any) -> bool:
        """Whether a captured sender association still has a live sender."""
        if sender_id == ANY_ID:
            return True

        if isinstance(sender_id, (str, int)):
            # Value-identified senders remain usable even if their bookkeeping
            # bucket was pruned while the takeover was pending.
            return True

        return sender_id in self._weak_senders or sender_id in self._by_sender

    def _apply_takeover(self, transfer: Takeover, *, flush: bool = True) -> None:
        """Atomically replace the source receiver with the replacement."""
        if transfer._status != "pending":
            return

        self._applying_takeover += 1

        try:
            self._apply_takeover_inner(transfer)
        finally:
            self._applying_takeover -= 1

            if (
                flush
                and self._dispatch_count == 0
                and self._applying_takeover == 0
            ):
                self._flush_takeovers()

    def _apply_takeover_inner(self, transfer: Takeover) -> None:
        if transfer._status != "pending":
            return

        old_id = transfer._old_id
        new_id = transfer._new_id
        sender = transfer._sender
        receiver = transfer.receiver
        source_entry = self.receivers.get(old_id)

        if old_id == new_id:
            transfer._status = "applied"
            return

        if source_entry is None:
            if receiver is not None:
                # The source was explicitly disconnected after the takeover
                # was requested. There is nothing left to hand over.
                senders: set[t.Any] = set()
            else:
                # The weak source was collected before the boundary. Its
                # associations were snapshotted when the takeover started.
                senders = set(transfer._snapshot)

            if sender is not ANY:
                senders.intersection_update({make_id(sender)})

            senders = {
                sender_id
                for sender_id in senders
                if self._sender_is_live(sender_id)
            }
        else:
            current = set(self._by_receiver.get(old_id, ()))

            if sender is ANY:
                senders = current
            else:
                senders = {make_id(sender)} & current

        if transfer._weak_arg is not None:
            weak = transfer._weak_arg
        elif source_entry is not None:
            weak = isinstance(source_entry, weakref.ref)
        else:
            weak = transfer._weak

        if not senders:
            transfer._status = "applied"
            return

        if sender is ANY:
            for sender_id in senders:
                self._by_sender[sender_id].discard(old_id)

            self._by_receiver.pop(old_id, None)
            self.receivers.pop(old_id, None)
        else:
            for sender_id in senders:
                self._by_sender[sender_id].discard(old_id)

            receiver_bucket = self._by_receiver.get(old_id)

            if receiver_bucket is not None:
                receiver_bucket.difference_update(senders)

                if not receiver_bucket:
                    self._by_receiver.pop(old_id, None)
                    self.receivers.pop(old_id, None)

        # Apply the source's weak or strong subscription mode to the
        # replacement. If the replacement already had subscriptions, the mode
        # is shared by all of them, just as it is for ``connect``.
        if weak:
            try:
                self.receivers[new_id] = make_ref(
                    transfer._replacement,
                    self._make_cleanup_receiver(new_id),
                )
            except TypeError:
                self.receivers[new_id] = transfer._replacement
        else:
            self.receivers[new_id] = transfer._replacement

        for sender_id in senders:
            self._by_sender[sender_id].add(new_id)
            self._by_receiver[new_id].add(sender_id)

        transfer._transferred = set(senders)
        transfer._status = "applied"

        # Both sides are now visible in the bookkeeping. Notifications are
        # emitted only after that swap, so observers never see a half handoff.
        disconnected = self.__dict__.get("receiver_disconnected")

        if (
            disconnected is not None
            and disconnected.receivers
            and receiver is not None
        ):
            disconnected.send(self, receiver=receiver, sender=sender)

        connected = self.__dict__.get("receiver_connected")

        if connected is not None and connected.receivers:
            connected.send(
                self,
                receiver=transfer._replacement,
                sender=sender,
                weak=weak,
            )

    def _reverse_takeover(self, transfer: Takeover) -> None:
        """Undo an applied takeover, as far as the source still exists."""
        old_id = transfer._old_id
        new_id = transfer._new_id
        prior_new = set(transfer._new_snapshot)

        for sender_id in transfer._transferred:
            if sender_id not in prior_new:
                self._by_sender[sender_id].discard(new_id)
                receiver_bucket = self._by_receiver.get(new_id)

                if receiver_bucket is not None:
                    receiver_bucket.discard(sender_id)

        if not transfer._new_existed:
            receiver_bucket = self._by_receiver.get(new_id)

            if receiver_bucket is not None and not receiver_bucket:
                self._by_receiver.pop(new_id, None)
                self.receivers.pop(new_id, None)
        elif new_id in self.receivers:
            if transfer._new_prior_weak:
                try:
                    self.receivers[new_id] = make_ref(
                        transfer._replacement,
                        self._make_cleanup_receiver(new_id),
                    )
                except TypeError:
                    self.receivers[new_id] = transfer._replacement
            else:
                self.receivers[new_id] = transfer._replacement

        receiver = transfer.receiver

        if receiver is None:
            return

        if old_id not in self.receivers:
            if transfer._weak:
                try:
                    self.receivers[old_id] = make_ref(
                        receiver,
                        self._make_cleanup_receiver(old_id),
                    )
                except TypeError:
                    self.receivers[old_id] = receiver
            else:
                self.receivers[old_id] = receiver

        for sender_id in transfer._transferred:
            self._by_sender[sender_id].add(old_id)
            self._by_receiver[old_id].add(sender_id)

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
                self._by_receiver[receiver_id].discard(sender_id)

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

    def _clear_state(self) -> None:
        """Disconnect all receivers and senders. Useful for tests."""
        for transfer in self._pending_takeovers:
            if transfer._status == "pending":
                transfer._status = "rolled_back"

        self._pending_takeovers.clear()
        self._dispatch_count = 0
        self._applying_takeover = 0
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


def takeover(
    signal: Signal,
    receiver: c.Callable[..., t.Any],
    replacement: c.Callable[..., t.Any],
    sender: t.Any = ANY,
    weak: bool | None = None,
    *,
    defer: bool = False,
) -> Takeover:
    """Move ``receiver``'s subscriptions on ``signal`` to ``replacement``.

    This is a convenience wrapper for :meth:`Signal.takeover`.
    """
    return signal.takeover(receiver, replacement, sender, weak, defer=defer)


def handover(
    signal: Signal,
    receiver: c.Callable[..., t.Any],
    replacement: c.Callable[..., t.Any],
    sender: t.Any = ANY,
    weak: bool | None = None,
    *,
    defer: bool = False,
) -> Takeover:
    """Alias for :func:`takeover`."""
    return signal.takeover(receiver, replacement, sender, weak, defer=defer)


def take_over(
    signal: Signal,
    receiver: c.Callable[..., t.Any],
    replacement: c.Callable[..., t.Any],
    sender: t.Any = ANY,
    weak: bool | None = None,
    *,
    defer: bool = False,
) -> Takeover:
    """Alias for :func:`takeover`."""
    return signal.takeover(receiver, replacement, sender, weak, defer=defer)


def transfer(
    signal: Signal,
    receiver: c.Callable[..., t.Any],
    replacement: c.Callable[..., t.Any],
    sender: t.Any = ANY,
    weak: bool | None = None,
    *,
    defer: bool = False,
) -> Takeover:
    """Alias for :func:`takeover`."""
    return signal.takeover(receiver, replacement, sender, weak, defer=defer)


def adopt(
    signal: Signal,
    receiver: c.Callable[..., t.Any],
    replacement: c.Callable[..., t.Any],
    sender: t.Any = ANY,
    weak: bool | None = None,
    *,
    defer: bool = False,
) -> Takeover:
    """Alias for :func:`takeover`."""
    return signal.takeover(receiver, replacement, sender, weak, defer=defer)


Handover = Takeover
Transfer = Takeover
Adoption = Takeover
ReceiverTakeover = Takeover
