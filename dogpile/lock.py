import logging
import time

log = logging.getLogger(__name__)


class NeedRegenerationException(Exception):
    """An exception that when raised in the 'with' block,
    forces the 'has_value' flag to False and incurs a
    regeneration of the value.

    """


NOT_REGENERATED = object()

#: Wait strategy indicating that a caller which finds an expired value
#: should return that stale value immediately when another thread or
#: process is already running the creation function.
WAIT_RETURN_STALE = "return_stale"

#: Wait strategy indicating that a caller which finds an expired value
#: should wait for the in-progress creation function to finish and then
#: return the newly created value.
WAIT_FOR_VALUE = "wait"

_WAIT_STRATEGIES = (WAIT_RETURN_STALE, WAIT_FOR_VALUE)


class WaitCancelled(Exception):
    """Raised when a scheduled wait for the dogpile creation lock
    is cancelled via the given cancel event.

    .. versionadded:: 1.6.0

    """


def polling_wait_scheduler(interval=0.1, sleep_fn=time.sleep):
    """Return a wait scheduler that polls the create mutex until it is
    acquired or the given cancel event is set.

    The returned callable is suitable for the
    :paramref:`.Lock.scheduler` parameter as well as the
    :paramref:`.CacheRegion.wait_scheduler` parameter.

    :param interval: number of seconds to sleep between acquisition
     attempts.
    :param sleep_fn: sleep callable, defaults to ``time.sleep``.  May be
     replaced with a test double to drive the wait loop deterministically.

    .. versionadded:: 1.6.0

    """

    def wait(acquire, cancel_event):
        while True:
            if cancel_event is not None and cancel_event.is_set():
                return False
            if acquire(False):
                return True
            sleep_fn(interval)

    return wait


class Lock:
    """Dogpile lock class.

    Provides an interface around an arbitrary mutex
    that allows one thread/process to be elected as
    the creator of a new value, while other threads/processes
    continue to return the previous version
    of that value.

    :param mutex: A mutex object that provides ``acquire()``
     and ``release()`` methods.
    :param creator: Callable which returns a tuple of the form
     (new_value, creation_time).  "new_value" should be a newly
     generated value representing completed state.  "creation_time"
     should be a floating point time value which is relative
     to Python's ``time.time()`` call, representing the time
     at which the value was created.  This time value should
     be associated with the created value.
    :param value_and_created_fn: Callable which returns
     a tuple of the form (existing_value, creation_time).  This
     basically should return what the last local call to the ``creator()``
     callable has returned, i.e. the value and the creation time,
     which would be assumed here to be from a cache.  If the
     value is not available, the :class:`.NeedRegenerationException`
     exception should be thrown.
    :param expiretime: Expiration time in seconds.  Set to
     ``None`` for never expires.  This timestamp is compared
     to the creation_time result and ``time.time()`` to determine if
     the value returned by value_and_created_fn is "expired".
    :param async_creator: A callable.  If specified, this callable will be
     passed the mutex as an argument and is responsible for releasing the mutex
     after it finishes some asynchronous value creation.  The intent is for
     this to be used to defer invocation of the creator callable until some
     later time.
    :param wait_strategy: string indicating how this caller should behave
     when the value is expired and another thread or process is already
     running the creation function.  The default, ``"return_stale"``,
     returns the existing expired value immediately.  ``"wait"``
     instead waits for the in-progress creation to finish and returns the
     newly created value.  In both cases, only a single creator is
     elected per lock at any given time.

     .. versionadded:: 1.6.0

    :param scheduler: optional callable that is invoked to perform any
     blocking wait upon the create mutex, in place of a direct
     ``mutex.acquire()`` call.  The callable is passed the mutex'
     ``acquire`` method and the given ``cancel_event``, and should
     return True if the mutex was acquired, or False if the wait was
     cancelled, in which case :class:`.WaitCancelled` is raised.  The
     :func:`.polling_wait_scheduler` function produces such a callable.
     If not given, waits are plain blocking ``mutex.acquire()`` calls.

     .. versionadded:: 1.6.0

    :param cancel_event: optional event-like object providing an
     ``is_set()`` method, passed to the ``scheduler`` callable so
     that a wait may be cancelled.

     .. versionadded:: 1.6.0

    :param time_fn: optional callable returning the current time as a
     floating point value, defaults to ``time.time``.  Used to
     determine value expiration, and may be replaced with a test double.

     .. versionadded:: 1.6.0

    """

    def __init__(
        self,
        mutex,
        creator,
        value_and_created_fn,
        expiretime,
        async_creator=None,
        wait_strategy=WAIT_RETURN_STALE,
        scheduler=None,
        cancel_event=None,
        time_fn=None,
    ):
        if wait_strategy not in _WAIT_STRATEGIES:
            raise ValueError(
                "wait_strategy must be one of %s"
                % ", ".join(repr(ws) for ws in _WAIT_STRATEGIES)
            )
        self.mutex = mutex
        self.creator = creator
        self.value_and_created_fn = value_and_created_fn
        self.expiretime = expiretime
        self.async_creator = async_creator
        self.wait_strategy = wait_strategy
        self.scheduler = scheduler
        self.cancel_event = cancel_event
        self.time_fn = time_fn

    def _now(self):
        if self.time_fn is not None:
            return self.time_fn()
        return time.time()

    def _is_expired(self, createdtime):
        """Return true if the expiration time is reached, or no
        value is available."""

        return not self._has_value(createdtime) or (
            self.expiretime is not None
            and self._now() - createdtime > self.expiretime
        )

    def _has_value(self, createdtime):
        """Return true if the creation function has proceeded
        at least once."""
        return createdtime > 0

    def _enter(self):
        value_fn = self.value_and_created_fn

        try:
            value = value_fn()
            value, createdtime = value
        except NeedRegenerationException:
            log.debug("NeedRegenerationException")
            value = NOT_REGENERATED
            createdtime = -1

        generated = self._enter_create(value, createdtime)

        if generated is not NOT_REGENERATED:
            generated, createdtime = generated
            return generated
        elif value is NOT_REGENERATED:
            # we called upon the creator, and it said that it
            # didn't regenerate.  this typically means another
            # thread is running the creation function, and that the
            # cache should still have a value.  However,
            # we don't have a value at all, which is unusual since we just
            # checked for it, so check again (TODO: is this a real codepath?)
            try:
                value, createdtime = value_fn()
                return value
            except NeedRegenerationException:
                raise Exception(
                    "Generation function should "
                    "have just been called by a concurrent "
                    "thread."
                )
        else:
            return value

    def _enter_create(self, value, createdtime):
        if not self._is_expired(createdtime):
            return NOT_REGENERATED

        _async = False

        if self._has_value(createdtime):
            has_value = True
            if self.wait_strategy == WAIT_FOR_VALUE:
                log.debug(
                    "value is expired, waiting for in-progress creation"
                )
                self._wait_for_create_lock()
                # re-check the value now that the create lock is held,
                # as the concurrent creator may have regenerated it.
                has_value = False
            elif not self.mutex.acquire(False):
                log.debug("creation function in progress elsewhere, returning")
                return NOT_REGENERATED
        else:
            has_value = False
            log.debug("no value, waiting for create lock")
            self._wait_for_create_lock()

        try:
            log.debug("value creation lock %r acquired" % self.mutex)

            if not has_value:
                # we entered without a value, or at least with "creationtime ==
                # 0".   Run the "getter" function again, to see if another
                # thread has already generated the value while we waited on the
                # mutex,  or if the caller is otherwise telling us there is a
                # value already which allows us to use async regeneration. (the
                # latter is used by the multi-key routine).
                try:
                    value, createdtime = self.value_and_created_fn()
                except NeedRegenerationException:
                    # nope, nobody created the value, we're it.
                    # we must create it right now
                    pass
                else:
                    has_value = True
                    # caller is telling us there is a value and that we can
                    # use async creation if it is expired.
                    if not self._is_expired(createdtime):
                        # it's not expired, return it
                        log.debug("Concurrent thread created the value")
                        return value, createdtime

                    # otherwise it's expired, call creator again

            if has_value and self.async_creator:
                # we have a value we can return, safe to use async_creator
                log.debug("Passing creation lock to async runner")

                # so...run it!
                self.async_creator(self.mutex)
                _async = True

                # and return the expired value for now
                return value, createdtime

            # it's expired, and it's our turn to create it synchronously, *or*,
            # there's no value at all, and we have to create it synchronously
            log.debug(
                "Calling creation function for %s value",
                "not-yet-present" if not has_value else "previously expired",
            )
            return self.creator()
        finally:
            if not _async:
                self.mutex.release()
                log.debug("Released creation lock")

    def _wait_for_create_lock(self):
        scheduler = self.scheduler
        if scheduler is None:
            self.mutex.acquire()
        elif not scheduler(self.mutex.acquire, self.cancel_event):
            raise WaitCancelled(
                "Wait for the dogpile create lock was cancelled"
            )

    def __enter__(self):
        return self._enter()

    def __exit__(self, type_, value, traceback):
        pass
