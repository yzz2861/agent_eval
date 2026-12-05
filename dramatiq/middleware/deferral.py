# This file is a part of Dramatiq.
#
# Copyright (C) 2017,2018,2019 CLEARTYPE SRL <bogdan@cleartype.io>
#
# Dramatiq is free software; you can redistribute it and/or modify it
# under the terms of the GNU Lesser General Public License as published by
# the Free Software Foundation, either version 3 of the License, or (at
# your option) any later version.
#
# Dramatiq is distributed in the hope that it will be useful, but WITHOUT
# ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or
# FITNESS FOR A PARTICULAR PURPOSE. See the GNU Lesser General Public
# License for more details.
#
# You should have received a copy of the GNU Lesser General Public
# License along with this program.  If not, see <http://www.gnu.org/licenses/>.

from __future__ import annotations

import threading
from typing import TYPE_CHECKING, Optional

from ..logging import get_logger
from .middleware import Middleware, SkipMessage

if TYPE_CHECKING:
    from ..broker import Broker, MessageProxy
    from ..message import Message

#: The deferral is registered and waiting for a notification.
PENDING = "pending"

#: The deferral was released by a notification and its message re-enqueued.
RELEASED = "released"

#: The deferral was cancelled before any notification arrived.
CANCELLED = "cancelled"


class Defer(SkipMessage):
    """An exception actors may raise to defer the current message until
    an external notification releases it.

    Unlike raising :class:`Retry<dramatiq.Retry>`, deferring does not
    requeue the message on a timer:  the current delivery is
    acknowledged and the message is held by the :class:`Deferrals`
    middleware until :meth:`Deferrals.notify` is called with the same
    key, at which point the message is re-enqueued exactly once.

    Parameters:
      reason(str): A human-readable description of why the message is
        being deferred.  It is stored on the deferral ticket.
      key(str): The identity of the deferral.  Notifications and
        cancellations reference this key.  Defaults to the id of the
        message being processed.
    """

    def __init__(self, reason: str, *, key: Optional[str] = None) -> None:
        super().__init__(reason)
        self.reason = reason
        self.key = key


class DeferralTicket:
    """A handle to a message held by :class:`Deferrals`.

    Tickets may be inspected at any time through their :attr:`status`
    and may be cancelled while they are still pending.

    Attributes:
      key(str): The identity of the deferral.
      reason(str): The reason given to :class:`Defer`.
      status(str): One of ``pending``, ``released`` or
        ``cancelled``.
    """

    def __init__(self, deferrals: Deferrals, key: str, reason: str) -> None:
        self._deferrals = deferrals
        self.key = key
        self.reason = reason
        self.status = PENDING
        self._message: Optional[Message] = None

    @property
    def done(self) -> bool:
        """Whether this ticket has been resolved (released or cancelled)."""
        return self.status != PENDING

    def cancel(self) -> bool:
        """Cancel this ticket, dropping the deferred message.  Returns
        False if the ticket was already resolved.
        """
        return self._deferrals.cancel(self.key)

    def __repr__(self) -> str:
        return f"<{self.__class__.__qualname__} key={self.key!r} status={self.status!r} reason={self.reason!r}>"


class Deferrals(Middleware):
    """Middleware that lets actors defer messages until an external
    notification releases them.

    This is useful when a task cannot make progress until some
    out-of-band event occurs (for example, an imported record that
    must wait for external review) and polling via retries would be
    wasteful::

        >>> deferrals = Deferrals()
        >>> broker.add_middleware(deferrals)

        >>> @actor
        ... def transcode(grid_id):
        ...     if not review_completed(grid_id):
        ...         raise Defer("awaiting review", key=grid_id)
        ...     ...

        >>> deferrals.notify(grid_id)  # called by the review callback

    The deferred message is acknowledged as soon as it is deferred and
    is re-enqueued exactly once when the notification arrives, even if
    the notification arrives before the deferral is registered, if it
    is delivered multiple times or if the original message is
    redelivered while deferred.

    Note:
      Tickets are kept in the memory of the process that deferred the
      message, so notifications must reach that same process and
      pending deferrals do not survive a restart.
    """

    def __init__(self) -> None:
        self.logger = get_logger(__name__, type(self))
        self._lock = threading.Lock()
        self._tickets: dict[str, DeferralTicket] = {}
        self._early_notifications: set[str] = set()
        self._broker: Optional[Broker] = None

    def after_process_boot(self, broker: Broker) -> None:
        self._broker = broker

    def after_skip_message(self, broker: Broker, message: MessageProxy) -> None:
        defer = message._exception
        if not isinstance(defer, Defer):
            return

        self._broker = broker
        key = defer.key or message.message_id
        self._register(broker, key, defer.reason, message.copy())

    def _register(self, broker: Broker, key: str, reason: str, message: Message) -> DeferralTicket:
        with self._lock:
            ticket = self._tickets.get(key)
            if ticket is not None:
                self.logger.info(
                    "Deferral %r is already %s; dropping redelivery of message %r.",
                    key, ticket.status, message.message_id,
                )
                return ticket

            ticket = DeferralTicket(self, key, reason)
            self._tickets[key] = ticket
            notified = key in self._early_notifications
            if notified:
                self._early_notifications.discard(key)
                ticket.status = RELEASED
            else:
                ticket._message = message

        if notified:
            self.logger.info(
                "Deferral %r was notified before it registered; releasing message %r.",
                key, message.message_id,
            )
            broker.enqueue(message)
        else:
            self.logger.debug("Deferred message %r under key %r: %s", message.message_id, key, reason)
        return ticket

    def get(self, key: str) -> Optional[DeferralTicket]:
        """Look up the ticket registered under ``key``, if any."""
        with self._lock:
            return self._tickets.get(key)

    def notify(self, key: str) -> bool:
        """Release the message deferred under ``key``.

        If no deferral has been registered under ``key`` yet, the
        notification is remembered and the message is released as soon
        as it is deferred.  Notifications for deferrals that have
        already been released or cancelled are ignored.

        Returns:
          bool: False if the notification was ignored because the
          deferral was already resolved, True otherwise.
        """
        with self._lock:
            ticket = self._tickets.get(key)
            if ticket is None:
                self._early_notifications.add(key)
                return True
            if ticket.status != PENDING:
                return False
            ticket.status = RELEASED
            message = ticket._message
            ticket._message = None

        assert message is not None, "pending tickets always hold a message"
        broker = self._broker
        assert broker is not None, "a broker is bound once a deferral has been registered"
        self.logger.info("Releasing message %r deferred under key %r.", message.message_id, key)
        broker.enqueue(message)
        return True

    def cancel(self, key: str) -> bool:
        """Cancel the deferral registered under ``key``, dropping its
        message.  Also discards any notification that arrived before
        the deferral was registered.

        Returns:
          bool: True if a pending deferral was cancelled.
        """
        with self._lock:
            self._early_notifications.discard(key)
            ticket = self._tickets.get(key)
            if ticket is None or ticket.status != PENDING:
                return False
            ticket.status = CANCELLED
            ticket._message = None
            return True

    def forget(self, key: str) -> bool:
        """Drop the ticket registered under ``key`` so that its memory
        can be reclaimed.  Only resolved (released or cancelled)
        tickets may be forgotten.

        Returns:
          bool: True if a resolved ticket was dropped.
        """
        with self._lock:
            ticket = self._tickets.get(key)
            if ticket is None or ticket.status == PENDING:
                return False
            del self._tickets[key]
            return True
