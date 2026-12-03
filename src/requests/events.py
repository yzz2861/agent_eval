"""
requests.events
~~~~~~~~~~~~~~

Observable events emitted while Requests processes a request.

The first event exposed here is the redirect-decision event. Unlike
``response.history``, which only records redirects that have already been
followed, redirect observers are notified about every redirect decision,
including decisions whose next hop is prepared but never sent (for example
when ``allow_redirects=False`` is used and the prepared request is exposed
through ``Response.next``).

Observers are strictly informational: any exception raised by an observer is
logged and swallowed so that it can never change the outcome of the request
that triggered the event.
"""

from __future__ import annotations

import logging
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, TypeAlias

if TYPE_CHECKING:
    from .models import PreparedRequest, Response

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class RedirectDecision:
    """A single redirect decision made while following a response.

    Instances are immutable. They describe what Requests decided to do with
    the next hop, including the method and request body that the next hop
    would carry and whether that next hop was actually transmitted.

    :param status_code: Status code of the redirect response that triggered
        the decision (for example ``303`` or ``307``).
    :param location: Resolved URL the next hop would be sent to.
    :param method: HTTP method that would be used for the next hop.
    :param previous_method: HTTP method used by the request that received the
        redirect response.
    :param body_retained: Whether the request body survived the redirect and
        is still attached to the next-hop request.
    :param sent: Whether the next hop was actually transmitted. ``False``
        means the request was only prepared (for example when redirects are
        disabled or the redirect generator is asked to yield requests).
    :param request: The prepared next-hop request.
    :param response: The redirect response that produced the decision.
    """

    status_code: int
    location: str
    method: str
    previous_method: str
    body_retained: bool
    sent: bool
    request: PreparedRequest
    response: Response


#: A callable notified with each :class:`RedirectDecision`.
RedirectObserver: TypeAlias = Callable[[RedirectDecision], Any]


def dispatch_redirect_observers(
    observers: Iterable[RedirectObserver],
    decision: RedirectDecision,
) -> None:
    """Notify *observers* about *decision* without letting one fail the call.

    Each observer is invoked in registration order. Exceptions raised by an
    observer are logged with a traceback and swallowed; the remaining
    observers still run and the originating request is unaffected.
    """
    for observer in list(observers):
        try:
            observer(decision)
        except Exception:
            logger.exception(
                "Redirect observer %r raised an exception; ignoring it",
                observer,
            )
