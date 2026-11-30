# defusedxml
#
# Copyright (c) 2013-2020 by Christian Heimes <christian@python.org>
# Licensed to PSF under a Contributor Agreement.
# See https://www.python.org/psf/license for licensing details.
"""Transactional delivery for SAX callback handlers

The queue buffers handler callbacks until a document has been parsed
successfully.  It is useful for consumers that update an index while a
document is parsed: an incomplete document or a parser policy exception
must not leave a partially updated index behind.
"""
from __future__ import print_function, absolute_import

from .common import ResourceLimitExceeded


class _LocatorView(object):
    """Keep the location values from the time a callback was buffered."""

    __slots__ = ("_locator", "_line", "_column")

    def __init__(self, locator):
        object.__setattr__(self, "_locator", locator)
        object.__setattr__(self, "_line", _call_or_none(locator, "getLineNumber"))
        object.__setattr__(self, "_column", _call_or_none(locator, "getColumnNumber"))

    def getLineNumber(self):
        return self._line

    def getColumnNumber(self):
        return self._column

    def __getattr__(self, name):
        if name.startswith("_"):
            raise AttributeError(name)
        return getattr(self._locator, name)


def _call_or_none(obj, name):
    method = getattr(obj, name, None)
    if method is None:
        return None
    return method()


class CallbackQueue(object):
    """Buffer SAX handler callbacks and replay them atomically.

    ``handler`` is the real SAX handler.  While the queue is pending, all
    callback methods are recorded instead of forwarded.  Call ``commit()``
    after the parser has accepted the complete document, or ``rollback()``
    when parsing fails.  A queue can also be used as a context manager.

    ``max_callbacks`` bounds the number of queued events.  A negative value
    disables the limit.  Memory used by buffered callback arguments is still
    controlled by the parser itself; the limit only prevents the queue from
    growing without bound.
    """

    def __init__(self, handler, max_callbacks=None):
        if max_callbacks is not None and not isinstance(max_callbacks, int):
            raise TypeError("max_callbacks must be an integer or None")
        self._handler = handler
        self._events = []
        self._max_callbacks = max_callbacks
        self._state = "pending"

    @property
    def handler(self):
        return self._handler

    @property
    def pending(self):
        """Number of callbacks waiting for commit."""
        return len(self._events)

    @property
    def state(self):
        return self._state

    def __len__(self):
        return len(self._events)

    def __getattr__(self, name):
        if name.startswith("_"):
            raise AttributeError(name)
        handler = object.__getattribute__(self, "_handler")
        attr = getattr(handler, name)
        if not callable(attr):
            return attr

        def enqueue(*args, **kwargs):
            return self._enqueue(name, args, kwargs)

        return enqueue

    def _enqueue(self, name, args, kwargs):
        if self._state != "pending":
            raise RuntimeError("callback queue is not accepting callbacks")
        limit = self._max_callbacks
        if limit is not None and limit >= 0 and len(self._events) >= limit:
            raise ResourceLimitExceeded("callbacks", limit)
        if name == "setDocumentLocator" and args and args[0] is not None:
            args = (_LocatorView(args[0],),) + tuple(args[1:])
        self._events.append((name, args, kwargs))

    def commit(self):
        """Replay all buffered callbacks in order.

        Returns the number of replayed callbacks.  If a downstream callback
        raises, later callbacks are not delivered and the exception is
        propagated.  The queue cannot undo changes made by an already
        replayed downstream callback.
        """
        if self._state == "committed":
            return 0
        if self._state != "pending":
            raise RuntimeError("callback queue cannot be committed")
        events = self._events
        self._state = "committing"
        try:
            for name, args, kwargs in events:
                getattr(self._handler, name)(*args, **kwargs)
        except BaseException:
            self._state = "failed"
            del self._events[:]
            raise
        else:
            self._state = "committed"
            count = len(events)
            del self._events[:]
            return count

    def rollback(self):
        """Discard all buffered callbacks."""
        count = len(self._events)
        del self._events[:]
        self._state = "rolled_back"
        return count

    def _reopen(self):
        del self._events[:]
        self._state = "pending"

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        if exc_type is None:
            self.commit()
        else:
            self.rollback()
        return False


TransactionalCallbackQueue = CallbackQueue
TransactionalHandler = CallbackQueue


__all__ = [
    "CallbackQueue",
    "TransactionalCallbackQueue",
    "TransactionalHandler",
]
