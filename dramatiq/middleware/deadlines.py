# This file is a part of Dramatiq.
#
# Copyright (C) 2026 CLEARTYPE SRL <bogdan@cleartype.io>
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
# You should have received a copy of the GNU Lesser General Public License
# along with this program.  If not, see <http://www.gnu.org/licenses/>.

from __future__ import annotations

import threading
from typing import Any, Optional

from ..deadline import (
    DEADLINE_CALLBACK_OPTION,
    DEADLINE_EXPIRED_MARKER,
    DEADLINE_OPTION,
    clock_now_millis,
    duration_to_millis,
    get_clock,
    is_deadline_exceeded,
    normalize_deadline,
)
from ..errors import ActorNotFound, DeadlineExceeded
from ..logging import get_logger
from .middleware import Middleware, SkipMessage


class _DeadlineExceededSkip(DeadlineExceeded, SkipMessage):
    """Internal carrier that is both a :class:`DeadlineExceeded` and a
    :class:`SkipMessage`, so the worker skips the actor when a deadline
    has already passed before processing starts.
    """


class Deadlines(Middleware):
    """Middleware that enforces optional absolute deadlines on
    messages and the pipelines/groups they belong to.

    A deadline is an absolute UNIX timestamp in milliseconds carried in
    the ``deadline`` message option (it may be set via
    ``send_with_options(deadline=...)``, ``pipeline(..., deadline=...)``
    or the ``deadline_timeout`` relative option).  Deadlines are
    propagated along pipelines and retries because they live in the
    message options; a downstream message may tighten the propagated
    deadline by setting an earlier one of its own.

    Once a deadline is exceeded the message reaches a terminal state:

    * the actor is not invoked when the deadline has already passed
      before processing;
    * pipeline propagation (``pipe_target``) and ``on_success``
      callbacks are suppressed;
    * retries are not attempted, so the original retry mechanism is
      left untouched for messages without a deadline;
    * a :class:`DeadlineExceeded` outcome is stored in the result
      backend (when results are enabled) and recorded in
      :attr:`events`;
    * the optional ``on_deadline_exceeded`` actor is called with the
      original message data and a deadline payload.

    Parameters:
      clock: An optional clock object implementing ``now_millis()``.
        Defaults to the process-wide clock configured via
        :func:`dramatiq.deadline.set_clock` (the system clock unless
        overridden).  Tests typically pass a ``FakeClock`` here or
        install one globally.
    """

    def __init__(self, *, clock: Optional[Any] = None) -> None:
        self.logger = get_logger(__name__, type(self))
        self.clock = clock
        self._events: list[dict[str, Any]] = []
        self._events_lock = threading.Lock()

    @property
    def actor_options(self) -> set[str]:
        return {
            DEADLINE_OPTION,
            "deadline_timeout",
            "deadline_ttl",
            "deadline_at",
            "deadline_ms",
            DEADLINE_CALLBACK_OPTION,
        }

    @property
    def events(self) -> list[dict[str, Any]]:
        """A copy of the deadline-expiry events observed by this
        middleware.  Each event is a dictionary with the keys
        ``message_id``, ``actor_name``, ``deadline``, ``now``,
        ``phase``, ``callback`` and ``reason``.
        """
        with self._events_lock:
            return [dict(event) for event in self._events]

    def _now_millis(self) -> int:
        return clock_now_millis(self.clock or get_clock())

    def _effective_deadline(self, broker, message) -> Optional[int]:
        deadline = message.options.get(DEADLINE_OPTION)
        actor = None
        try:
            actor = broker.get_actor(message.actor_name)
        except ActorNotFound:
            pass

        if deadline is None and actor is not None:
            deadline = actor.options.get(DEADLINE_OPTION)
            timeout = actor.options.get("deadline_timeout") or actor.options.get("deadline_ttl")
            if deadline is None and timeout is not None:
                timeout_ms = duration_to_millis(timeout)
                if timeout_ms is not None:
                    deadline = self._now_millis() + timeout_ms

        return normalize_deadline(deadline, now_millis=self._now_millis())

    def before_process_message(self, broker, message) -> None:
        deadline = self._effective_deadline(broker, message)
        now = self._now_millis()
        if not is_deadline_exceeded(deadline, now_millis=now):
            return

        self._terminate(broker, message, deadline, now, phase="before_process")
        # Raise a SkipMessage-compatible signal so the worker never
        # invokes the actor.  The carrier is itself a
        # DeadlineExceeded; after_skip_message replaces it with the
        # canonical exception for result/DLQ observability.
        raise _DeadlineExceededSkip(
            "Message %r exceeded its deadline before processing." % message.message_id,
            deadline=deadline,
            now=now,
            phase="before_process",
        )

    def after_process_message(self, broker, message, *, result=None, exception=None) -> None:
        if message.options.get(DEADLINE_EXPIRED_MARKER):
            return

        deadline = self._effective_deadline(broker, message)
        now = self._now_millis()
        if not is_deadline_exceeded(deadline, now_millis=now):
            return

        self._terminate(
            broker,
            message,
            deadline,
            now,
            phase="after_process",
            original_exception=exception,
        )

    def after_skip_message(self, broker, message) -> None:
        exception = getattr(message, "_exception", None)
        if isinstance(exception, _DeadlineExceededSkip):
            # Restore the canonical exception type so result backends
            # and dead-letter inspection report ``DeadlineExceeded``.
            message.stuff_exception(
                DeadlineExceeded(
                    str(exception),
                    deadline=exception.deadline,
                    now=exception.now,
                    phase=exception.phase,
                )
            )

    def _terminate(
        self,
        broker,
        message,
        deadline: Optional[int],
        now: int,
        *,
        phase: str,
        original_exception: Optional[BaseException] = None,
    ) -> DeadlineExceeded:
        if message.options.get(DEADLINE_EXPIRED_MARKER):
            existing = getattr(message, "_exception", None)
            if isinstance(existing, DeadlineExceeded):
                return existing

        reason = "deadline exceeded"
        if isinstance(original_exception, DeadlineExceeded):
            reason = "deadline raised by actor"
        elif original_exception is not None:
            reason = "deadline exceeded after %s" % type(original_exception).__name__

        exc = DeadlineExceeded(
            "Message %r passed its deadline (%s <= %s) during %s." % (message.message_id, now, deadline, phase),
            deadline=deadline,
            now=now,
            phase=phase,
        )

        message.options[DEADLINE_EXPIRED_MARKER] = True
        message.fail()
        message.stuff_exception(exc)

        callback_name = self._send_callback(broker, message, deadline, now, phase)

        event = {
            "message_id": message.message_id,
            "actor_name": message.actor_name,
            "deadline": deadline,
            "now": now,
            "phase": phase,
            "reason": reason,
            "callback": callback_name,
        }
        with self._events_lock:
            self._events.append(event)

        self.logger.warning(
            "Deadline exceeded for message %r (actor=%s, deadline=%s, now=%s, phase=%s, reason=%s).",
            message.message_id,
            message.actor_name,
            deadline,
            now,
            phase,
            reason,
        )
        return exc

    def _send_callback(self, broker, message, deadline: Optional[int], now: int, phase: str) -> Optional[str]:
        target_name = message.options.get(DEADLINE_CALLBACK_OPTION)
        if not target_name:
            try:
                actor = broker.get_actor(message.actor_name)
            except ActorNotFound:
                actor = None
            if actor is not None:
                target_name = actor.options.get(DEADLINE_CALLBACK_OPTION)

        if not target_name:
            return None

        try:
            target_actor = broker.get_actor(target_name)
        except ActorNotFound:
            self.logger.error("Deadline callback actor %r was not found.", target_name)
            return target_name

        payload = {
            "type": DeadlineExceeded.__name__,
            "message": "Message deadline exceeded",
            "deadline": deadline,
            "now": now,
            "phase": phase,
        }
        try:
            target_actor.send(message.asdict(), payload)
        except Exception:  # pragma: no cover - broker/transport failure
            self.logger.exception("Failed to send deadline callback to actor %r.", target_name)
        return target_name


#: Public alias for the middleware class.
DeadlineMiddleware = Deadlines
