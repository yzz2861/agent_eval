# An optional transaction archive view for Connection.
#
# This lets observers (proxies, samplers, test harnesses, ...) watch the
# events flowing through a Connection and have them grouped into
# "transactions": one transaction per request/response cycle. A transaction
# stays open -- accumulating observations from *both* sides -- until each
# side has individually reached a terminal state (finished its message with
# EndOfMessage, or definitively closed/errored). This means that an early
# final response (e.g. a 202 sent while the request body is still streaming)
# does NOT close the books: the rest of the request keeps being recorded
# into the same transaction. And if something goes wrong, the current
# transaction is sealed immediately, so data from a following transaction
# can never be misfiled into the previous one's account.
from dataclasses import dataclass
from typing import TYPE_CHECKING, Dict, List, Optional, Tuple, Type

from ._events import Event
from ._state import (
    CLIENT,
    CLOSED,
    DONE,
    ERROR,
    MUST_CLOSE,
    SERVER,
    SWITCHED_PROTOCOL,
)
from ._util import Sentinel

if TYPE_CHECKING:
    from ._connection import Connection

# Everything in __all__ gets re-exported as part of the h11 public API.
__all__ = ["ObservedEvent", "TransactionReceipt", "TransactionArchive"]


# States in which a side has individually finished its part of a
# transaction: either it completed its message (DONE), or the connection is
# definitively closing/closed for it (MUST_CLOSE/CLOSED), or it can no
# longer continue (ERROR), or the HTTP transaction was ended by a protocol
# switch (SWITCHED_PROTOCOL).
_TERMINAL_STATES = (DONE, MUST_CLOSE, CLOSED, ERROR, SWITCHED_PROTOCOL)


@dataclass(frozen=True)
class ObservedEvent:
    """A single event observed by a :class:`TransactionArchive`.

    Fields:

    .. attribute:: role

       The role that emitted the event: :data:`h11.CLIENT` or
       :data:`h11.SERVER`.

    .. attribute:: event

       The event itself -- the same object that passed through
       :meth:`Connection.send` or :meth:`Connection.next_event`.

    """

    role: Type[Sentinel]
    event: Event


class TransactionReceipt:
    """The accounting record for a single transaction.

    While the transaction is still being observed, :attr:`sealed` is
    False and :attr:`events` keeps growing. Once both sides have
    individually reached a terminal state -- or an error forces the books
    closed -- the receipt is *sealed* and never changes again.

    .. attribute:: index

       The 0-based position of this transaction within its
       :class:`TransactionArchive`.

    """

    def __init__(self, index: int) -> None:
        self.index = index
        self._events: List[ObservedEvent] = []
        # role -> number of events recorded when that role first reached a
        # terminal state; used to derive finish_order.
        self._finished_at: Dict[Type[Sentinel], int] = {}
        self._error_roles: List[Type[Sentinel]] = []
        self._sealed = False

    @property
    def events(self) -> Tuple[ObservedEvent, ...]:
        """The events observed so far, in the order they occurred."""
        return tuple(self._events)

    @property
    def sealed(self) -> bool:
        """True once this receipt has been frozen."""
        return self._sealed

    @property
    def errored(self) -> bool:
        """True if this transaction was sealed by a protocol error."""
        return bool(self._error_roles)

    @property
    def error_roles(self) -> Tuple[Type[Sentinel], ...]:
        """The roles that errored, if any, in the order they errored."""
        return tuple(self._error_roles)

    @property
    def complete(self) -> bool:
        """True if sealed because both sides finished, with no error."""
        return self._sealed and not self._error_roles

    @property
    def finish_order(self) -> Tuple[Type[Sentinel], ...]:
        """The roles in the order each reached a terminal state.

        A tuple containing :data:`h11.CLIENT` and/or
        :data:`h11.SERVER`, ordered by when each side individually
        finished its part of the transaction. A side that never finished is
        simply absent.
        """
        return tuple(
            role
            for role, _ in sorted(self._finished_at.items(), key=lambda item: item[1])
        )

    def __repr__(self) -> str:
        return (
            f"<TransactionReceipt index={self.index} "
            f"events={len(self._events)} sealed={self._sealed} "
            f"errored={self.errored}>"
        )


class TransactionArchive:
    """An optional transaction archive view over a :class:`Connection`.

    Pass an instance to :class:`Connection` via its
    *transaction_archive* argument, and every event that successfully passes
    through the connection -- in either direction -- will be recorded here,
    grouped into :class:`TransactionReceipt` objects.

    A transaction opens when the first event of a request/response cycle is
    observed, and is sealed only once *both* sides have individually
    finished (reached :data:`DONE` via :class:`EndOfMessage`,
    or definitively closed, or errored). An early final response therefore
    does not end the transaction: any remaining request events keep being
    added to the same receipt. A protocol error seals the current receipt
    immediately, so events from a following transaction can never leak into
    the previous one's account.
    """

    def __init__(self) -> None:
        self._receipts: List[TransactionReceipt] = []
        self._open: Optional[TransactionReceipt] = None
        # Number of events observed since the last receipt was sealed; used
        # to avoid recording duplicate empty receipts when an error is
        # reported repeatedly (e.g. send_failed() called in a loop).
        self._events_since_seal = 0

    @property
    def receipts(self) -> Tuple[TransactionReceipt, ...]:
        """The sealed receipts, oldest first."""
        return tuple(self._receipts)

    @property
    def current(self) -> Optional[TransactionReceipt]:
        """The receipt currently being filled, or None."""
        return self._open

    # The remaining methods are private hooks called by Connection.

    def _start(self) -> TransactionReceipt:
        receipt = TransactionReceipt(index=len(self._receipts))
        self._open = receipt
        return receipt

    def _seal(self, receipt: TransactionReceipt) -> None:
        receipt._sealed = True
        self._receipts.append(receipt)
        self._open = None
        self._events_since_seal = 0

    def _note_finished(self, conn: "Connection", receipt: TransactionReceipt) -> None:
        states = conn.states
        for role in (CLIENT, SERVER):
            if role not in receipt._finished_at and states[role] in _TERMINAL_STATES:
                receipt._finished_at[role] = len(receipt._events)

    def _observe(self, conn: "Connection", role: Type[Sentinel], event: Event) -> None:
        receipt = self.current
        if receipt is None:
            receipt = self._start()
        receipt._events.append(ObservedEvent(role=role, event=event))
        self._events_since_seal += 1
        self._note_finished(conn, receipt)
        if len(receipt._finished_at) == 2:
            self._seal(receipt)

    def _observe_error(self, conn: "Connection", role: Type[Sentinel]) -> None:
        # An error freezes the current accounting interval immediately, so
        # that nothing from a later transaction can be booked into it.
        receipt = self.current
        if receipt is None:
            if (
                self._events_since_seal == 0
                and self._receipts
                and self._receipts[-1].errored
            ):
                # We already sealed an errored receipt for this failure and
                # nothing new has happened since; don't pile up duplicates.
                return
            receipt = self._start()
        receipt._error_roles.append(role)
        self._note_finished(conn, receipt)
        self._seal(receipt)

    def _observe_cycle_reset(self, conn: "Connection") -> None:
        # Defensive: start_next_cycle requires both sides DONE, which
        # normally seals the receipt already. Seal any straggler so the next
        # cycle always starts a fresh receipt.
        receipt = self.current
        if receipt is not None:
            self._seal(receipt)
