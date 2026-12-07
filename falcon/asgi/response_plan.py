"""Request-scoped response preparation coordination for ASGI apps."""

from __future__ import annotations

from collections.abc import Awaitable
from collections.abc import Callable
from collections.abc import Iterable
from inspect import isawaitable
import logging
from typing import Any, TYPE_CHECKING, Union

if TYPE_CHECKING:
    from .response import Response

__all__ = ('ResponsePreparation', 'ResponsePreparationPlan')

_logger = logging.getLogger('falcon.asgi.response_plan')

CleanupCallback = Callable[[], Union[Awaitable[Any], None]]


class ResponsePreparationPlan:
    """Coordinate a fallback response and request cleanup tasks.

    A resource can attach a plan to ``resp.preparation_plan`` before it
    starts streaming the primary response. The plan records whether an ASGI
    ``http.response.start`` event has actually been dispatched. If an
    exception occurs before that commit point, Falcon can send the attached
    legacy-compatible fallback response instead. After commit, a fallback
    cannot replace the response that is already on the wire.

    Middleware can call :meth:`mark_ready` to record that response preparation
    has reached its explicit completion point.

    Keyword Args:
        fallback: An ASGI response to send when preparation or streaming
            fails before the response has been committed.
        cleanup: Callbacks to run once when the request finalizes. Callbacks
            may be synchronous or return an awaitable. They are executed in
            reverse registration order.
        name: Optional label used by applications and diagnostics.

    Attributes:
        fallback: The optional legacy-compatible replacement response.
        name: The optional plan label.
        cleanup_errors: Exceptions raised by cleanup callbacks. These are
            captured and logged so that a cleanup failure cannot recursively
            enter an error handler.
    """

    def __init__(
        self,
        *,
        fallback: Response | None = None,
        cleanup: Iterable[CleanupCallback] | None = None,
        name: str | None = None,
    ) -> None:
        self.fallback = fallback
        self.name = name
        self.cleanup_errors: list[Exception] = []

        self._cleanup_callbacks: list[CleanupCallback] = []
        self._committed = False
        self._ready = False
        self._failed = False
        self._closed = False
        self._last_exception: Exception | None = None

        if cleanup is not None:
            for callback in cleanup:
                self.add_cleanup(callback)

    @property
    def committed(self) -> bool:
        """Return ``True`` after the primary response start was dispatched."""
        return self._committed

    @property
    def ready(self) -> bool:
        """Return whether preparation was marked complete."""
        return self._ready

    @property
    def prepared(self) -> bool:
        """Alias for :attr:`ready`."""
        return self._ready

    @property
    def failed(self) -> bool:
        """Return whether an exception was recorded for the request."""
        return self._failed

    @property
    def last_exception(self) -> Exception | None:
        """Return the most recent exception recorded by the plan, if any."""
        return self._last_exception

    def add_cleanup(self, callback: CleanupCallback) -> None:
        """Register a cleanup callback to run during request finalization.

        Args:
            callback: A zero-argument callable. It may return an awaitable.

        Raises:
            TypeError: If ``callback`` is not callable.
        """
        if not callable(callback):
            raise TypeError('A response preparation cleanup callback must be callable')
        self._cleanup_callbacks.append(callback)

    def mark_ready(self) -> None:
        """Mark the explicit response preparation stage as complete."""
        self._ready = True

    def mark_prepared(self) -> None:
        """Mark preparation complete; alias for :meth:`mark_ready`."""
        self.mark_ready()

    def mark_committed(self) -> None:
        """Record that an ``http.response.start`` event has been sent."""
        self._committed = True

    def note_exception(self, ex: Exception) -> None:
        """Record an exception encountered while preparing or sending.

        Args:
            ex: The original exception handled by the application.
        """
        self._failed = True
        self._last_exception = ex

    def should_use_fallback(self) -> bool:
        """Return whether the attached fallback should replace the response."""
        return self._failed and not self._committed and self.fallback is not None

    async def close(self) -> None:
        """Run cleanup callbacks once and isolate their errors.

        Callbacks run in reverse registration order. Errors are stored in
        :attr:`cleanup_errors` and logged; they do not invoke error handlers
        or prevent later cleanup callbacks from running.
        """
        if self._closed:
            return

        self._closed = True

        for callback in reversed(self._cleanup_callbacks):
            try:
                cleanup_result = callback()
                if isawaitable(cleanup_result):
                    await cleanup_result
            except Exception as ex:
                self.cleanup_errors.append(ex)
                _logger.error(
                    'Error while running Falcon response preparation cleanup',
                    exc_info=ex,
                )


#: Convenience alias using the wording commonly used in design discussions.
ResponsePreparation = ResponsePreparationPlan
