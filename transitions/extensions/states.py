"""
    transitions.extensions.states
    -----------------------------

    This module contains mix ins which can be used to extend state functionality.
"""

from collections import Counter
from functools import partial
from threading import Timer
import inspect
import itertools
import logging
import time

from ..core import MachineError, listify, State

_LOGGER = logging.getLogger(__name__)
_LOGGER.addHandler(logging.NullHandler())


class Tags(State):
    """Allows states to be tagged.
        Attributes:
            tags (list): A list of tag strings. `State.is_<tag>` may be used
                to check if <tag> is in the list.
    """
    def __init__(self, *args, **kwargs):
        """
        Args:
            **kwargs: If kwargs contains `tags`, assign them to the attribute.
        """
        self.tags = kwargs.pop('tags', [])
        super(Tags, self).__init__(*args, **kwargs)

    def __getattr__(self, item):
        if item.startswith('is_'):
            return item[3:] in self.tags
        return super(Tags, self).__getattribute__(item)


class Error(Tags):
    """This mix in builds upon tag and should be used INSTEAD of Tags if final states that have
        not been tagged with 'accepted' should throw an `MachineError`.
    """

    def __init__(self, *args, **kwargs):
        """
        Args:
            **kwargs: If kwargs contains the keyword `accepted` add the 'accepted' tag to a tag list
                which will be forwarded to the Tags constructor.
        """
        tags = kwargs.get('tags', [])
        accepted = kwargs.pop('accepted', False)
        if accepted:
            tags.append('accepted')
            kwargs['tags'] = tags
        super(Error, self).__init__(*args, **kwargs)

    def enter(self, event_data):
        """Extends transitions.core.State.enter. Throws a `MachineError` if there is
            no leaving transition from this state and 'accepted' is not in self.tags.
        """
        if not event_data.machine.get_triggers(self.name) and not self.is_accepted:
            raise MachineError("Error state '{0}' reached!".format(self.name))
        super(Error, self).enter(event_data)


class Clock(object):
    """Time source for :class:`Timeout` states.

    Deadlines and remaining countdowns are calculated from the clock while the
    scheduler only receives relative delays. The default clock reads
    :func:`time.monotonic`, which is unaffected by wall-clock adjustments.
    Applications may inject a custom clock -- a :class:`Clock` subclass, an
    object exposing ``now()`` or a plain zero-argument callable -- for
    deterministic tests or custom time handling.
    """

    def now(self):
        """Return the current time in seconds."""
        return time.monotonic()


class ManualClock(Clock):
    """Deterministic clock whose time only changes via :meth:`advance` or :meth:`set`."""

    def __init__(self, start=0.0):
        self._time = float(start)

    def now(self):
        return self._time

    def advance(self, seconds):
        """Advance the clock by ``seconds`` and return the new time."""
        self._time += float(seconds)
        return self._time

    def set(self, value):
        """Set the clock to the absolute ``value`` and return it."""
        self._time = float(value)
        return self._time


class _CallableClock(Clock):
    """Adapter turning a zero-argument time callable into a :class:`Clock`."""

    def __init__(self, now_func):
        self._now_func = now_func

    def now(self):
        return self._now_func()


def coerce_clock(clock):
    """Normalize a clock injection to an object with a ``now()`` method."""
    if clock is None:
        return Clock()
    if isinstance(clock, Clock):
        return clock
    if callable(clock):
        return _CallableClock(clock)
    if callable(getattr(clock, 'now', None)):
        return clock
    raise TypeError("Timeout clock must be a Clock-like object with a now() method or a "
                    "zero-argument callable, got %r" % (clock,))


class TimerHandle(object):
    """Handle for a scheduled timeout job returned by a scheduler.

    :meth:`cancel` performs a best-effort cancellation. A callback that has
    already been dequeued or started may still be delivered; the
    :class:`TimeoutEntry` record check performed by :class:`Timeout` is the
    reliable guard against such stale deliveries.
    """

    def __init__(self, cancel=None, is_alive=None):
        self._cancel = cancel
        self._is_alive = is_alive
        self.cancelled = False

    def cancel(self):
        """Cancel the scheduled job (best effort)."""
        if self.cancelled:
            return
        self.cancelled = True
        if self._cancel is not None:
            self._cancel()

    def is_alive(self):
        """Return whether the underlying job is still pending or running."""
        if self._is_alive is not None:
            return bool(self._is_alive())
        return not self.cancelled


class Scheduler(object):
    """Plans delayed callback execution for :class:`Timeout` states.

    Implementations only need :meth:`schedule`, which receives a delay in
    seconds and a zero-argument callback and returns a handle exposing
    ``cancel()``. The default :class:`ThreadScheduler` preserves the historic
    ``threading.Timer`` behaviour.
    """

    def schedule(self, delay, callback):
        """Schedule ``callback`` to be invoked after ``delay`` seconds."""
        raise NotImplementedError()


class ThreadScheduler(Scheduler):
    """Scheduler running each timeout callback in a daemon ``threading.Timer``."""

    def schedule(self, delay, callback):
        timer = Timer(delay, callback)
        timer.daemon = True
        timer.start()
        return TimerHandle(cancel=timer.cancel, is_alive=timer.is_alive)


class _CallableScheduler(Scheduler):
    """Adapter turning a ``schedule(delay, callback)`` callable into a :class:`Scheduler`."""

    def __init__(self, schedule_func):
        self._schedule_func = schedule_func

    def schedule(self, delay, callback):
        handle = self._schedule_func(delay, callback)
        if handle is None:
            handle = TimerHandle()
        return handle


def coerce_scheduler(scheduler):
    """Normalize a scheduler injection to a :class:`Scheduler`-like object."""
    if scheduler is None:
        return ThreadScheduler()
    if isinstance(scheduler, Scheduler):
        return scheduler
    if callable(getattr(scheduler, 'schedule', None)):
        return scheduler
    if callable(scheduler):
        return _CallableScheduler(scheduler)
    raise TypeError("Timeout scheduler must be a Scheduler-like object with a "
                    "schedule(delay, callback) method or a callable with that signature, "
                    "got %r" % (scheduler,))


class ManualJob(object):
    """A callback queued by a :class:`ManualScheduler`."""

    def __init__(self, scheduler, delay, callback, due=None):
        self.scheduler = scheduler
        self.delay = delay
        self.callback = callback
        self.due = due
        self.cancelled = False
        self.delivered = False

    def cancel(self):
        """Mark the job cancelled so it is skipped by bulk delivery."""
        self.cancelled = True

    def run(self):
        """Deliver the queued callback explicitly.

        This also delivers jobs that were cancelled after being dequeued, which
        mimics an executor handing an already queued callback to the application.
        The timeout state validates the callback's entry record and ignores it
        when it no longer belongs to the current entry.
        """
        self.delivered = True
        self.callback()

    def __repr__(self):
        return "<ManualJob(delay=%s, due=%s, cancelled=%s)>" % (
            self.delay, self.due, self.cancelled)


class ManualScheduler(Scheduler):
    """Deterministic scheduler for sleep-free tests and replayable applications.

    Scheduled callbacks are stored as :class:`ManualJob` instances instead of
    being executed. Delivery is controlled explicitly via :meth:`run_next`,
    :meth:`run_all`, :meth:`run_due` or ``ManualJob.run``. When constructed with
    a :class:`ManualClock`, jobs record their due time and :meth:`run_due`
    delivers jobs whose deadline has been reached on the clock.
    """

    def __init__(self, clock=None):
        self.clock = clock
        self.jobs = []

    def schedule(self, delay, callback):
        due = self.clock.now() + float(delay) if self.clock is not None else None
        job = ManualJob(self, float(delay), callback, due)
        self.jobs.append(job)
        return job

    @property
    def pending_jobs(self):
        """Jobs that are neither cancelled nor delivered yet."""
        return [job for job in self.jobs if not job.cancelled and not job.delivered]

    def run_next(self):
        """Deliver the oldest pending job and return it (``None`` if there is none)."""
        for job in self.jobs:
            if not job.cancelled and not job.delivered:
                job.run()
                return job
        return None

    def run_all(self):
        """Deliver every pending job in scheduling order; return the number delivered."""
        count = 0
        for job in list(self.pending_jobs):
            job.run()
            count += 1
        return count

    def run_due(self, clock=None):
        """Deliver pending jobs whose due time is reached on ``clock``.

        Args:
            clock: Clock to read the current time from. Defaults to the clock
                passed to the constructor. Jobs without a due time are ignored.
        Returns:
            The number of delivered jobs.
        """
        current_clock = clock if clock is not None else self.clock
        now = current_clock.now() if current_clock is not None else None
        count = 0
        for job in list(self.pending_jobs):
            if job.due is not None and now is not None and job.due <= now:
                job.run()
                count += 1
        return count

    def cancel_all(self):
        """Cancel all pending jobs."""
        for job in self.pending_jobs:
            job.cancel()


class TimeoutEntry(object):
    """Record identifying one activation of a model's timeout in a state.

    Every entry into a timeout state creates a new entry record -- including a
    legal re-entry into the same state name that starts a fresh countdown.
    Scheduled callbacks capture the entry and an arming generation; on delivery
    the state verifies that the entry is still the registered active entry for
    the model and that the callback belongs to the latest countdown arm.
    Callbacks from superseded entries or earlier pause/resume arms are thus
    recognized as stale and ignored.
    """

    __slots__ = ('state', 'model_id', 'event_data', 'generation', 'timeout',
                 'deadline', 'remaining', 'handle', 'arm', 'active', 'paused', 'fired')

    def __init__(self, state, event_data, generation):
        self.state = state
        self.model_id = id(event_data.model)
        self.event_data = event_data
        self.generation = generation
        self.timeout = state.timeout
        self.deadline = None
        self.remaining = state.timeout
        self.handle = None
        self.arm = 0
        self.active = True
        self.paused = False
        self.fired = False

    def __repr__(self):
        return "<TimeoutEntry(state=%s, generation=%s, active=%s, paused=%s)>" % (
            self.state.name, self.generation, self.active, self.paused)


class Timeout(State):
    """Adds timeout functionality to a state. Timeouts are handled model-specific.

    Attributes:
        timeout (float): Seconds after which a timeout function should be called.
        on_timeout (list): Functions to call when a timeout is triggered.
        clock: Injectable time source (``Clock``, ``ManualClock``, object with
            ``now()`` or zero-argument callable). Defaults to a monotonic clock.
        scheduler: Injectable planned executor (``Scheduler``, ``ManualScheduler``,
            object with ``schedule(delay, callback)`` or callable with that
            signature). Defaults to a daemon ``threading.Timer`` scheduler.

    The per-model registry ``self.runner`` maps ``id(model)`` to the current
    :class:`TimeoutEntry`. Earlier queued callbacks carry their entry and arm
    identity and are rejected once they no longer match the current entry
    record, which makes pause/resume and same-name re-entry deterministic and
    race-safe without relying on timer cancellation alone.
    """

    dynamic_methods = ['on_timeout']

    def __init__(self, *args, **kwargs):
        """
        Args:
            **kwargs: If kwargs contain 'timeout', assign the float value to self.timeout. If timeout
                is set, 'on_timeout' needs to be passed with kwargs as well or an AttributeError will
                be thrown. If timeout is not passed or equal 0.
            clock: Optional injected clock (aliases: ``time_source``, ``timeout_clock``, ``time``).
            scheduler: Optional injected scheduler/executor (aliases: ``executor``,
                ``timer_factory``, ``timer``, ``timeout_scheduler``).
        """
        self.timeout = kwargs.pop('timeout', 0)
        self._on_timeout = None
        if self.timeout > 0:
            try:
                self.on_timeout = kwargs.pop('on_timeout')
            except KeyError:
                raise AttributeError("Timeout state requires 'on_timeout' when timeout is set.")  # from KeyError
        else:
            self._on_timeout = kwargs.pop('on_timeout', [])

        clock_value = kwargs.pop('clock', None)
        if clock_value is None:
            clock_value = kwargs.pop('time_source', None)
        if clock_value is None:
            clock_value = kwargs.pop('timeout_clock', None)
        if clock_value is None:
            clock_value = kwargs.pop('time', None)
        self._clock_explicit = clock_value is not None
        self._clock = coerce_clock(clock_value)

        scheduler_value = kwargs.pop('scheduler', None)
        if scheduler_value is None:
            scheduler_value = kwargs.pop('executor', None)
        if scheduler_value is None:
            scheduler_value = kwargs.pop('timer_factory', None)
        if scheduler_value is None:
            scheduler_value = kwargs.pop('timer', None)
        if scheduler_value is None:
            scheduler_value = kwargs.pop('timeout_scheduler', None)
        self._scheduler_explicit = scheduler_value is not None
        self._scheduler = coerce_scheduler(scheduler_value)

        self.runner = {}
        self._entry_sequence = itertools.count(1)
        super(Timeout, self).__init__(*args, **kwargs)

    def configure_timeout(self, clock=None, scheduler=None):
        """Inject clock and/or scheduler defaults after construction.

        This is used by machine-level wiring. Injection explicitly passed to
        the state constructor takes precedence over machine-level defaults.
        """
        if clock is not None and not self._clock_explicit:
            self._clock = coerce_clock(clock)
        if scheduler is not None and not self._scheduler_explicit:
            self._scheduler = coerce_scheduler(scheduler)

    @property
    def clock(self):
        """The clock used for deadline and remaining-time calculations."""
        return self._clock

    @property
    def scheduler(self):
        """The scheduler used to plan delayed timeout callbacks."""
        return self._scheduler

    def enter(self, event_data):
        """Extends `transitions.core.State.enter` by starting a timeout timer for the current model
            when the state is entered and self.timeout is larger than 0.
        """
        if self.timeout > 0:
            entry = TimeoutEntry(self, event_data, next(self._entry_sequence))
            self.runner[id(event_data.model)] = entry
            self._arm(entry, self.timeout)
        return super(Timeout, self).enter(event_data)

    def exit(self, event_data):
        """Extends `transitions.core.State.exit` by deactivating and canceling the current timeout."""
        self._deactivate(event_data.model)
        return super(Timeout, self).exit(event_data)

    def get_entry(self, model):
        """Return the current :class:`TimeoutEntry` for ``model`` or ``None``."""
        return self.runner.get(id(model))

    def pause(self, model=None, event_data=None):
        """Pause the countdown for ``model`` and store the remaining seconds.

        The pending job is cancelled best effort. :meth:`resume` re-arms the
        same entry with the remaining delay. Returns the remaining seconds or
        ``None`` when no active pausable timeout exists.
        """
        entry = self._resolve_entry(model, event_data)
        if entry is None or not entry.active or entry.paused:
            return None
        if entry.handle is not None:
            if entry.deadline is not None:
                entry.remaining = max(0.0, entry.deadline - self._clock.now())
            self._disarm(entry)
        entry.deadline = None
        entry.paused = True
        _LOGGER.debug("%sTimeout state %s paused for model %r with %.3fs remaining.",
                      entry.event_data.machine.name, self.name, model, entry.remaining)
        return entry.remaining

    def resume(self, model=None, event_data=None):
        """Resume a paused countdown using the stored remaining time."""
        entry = self._resolve_entry(model, event_data)
        if entry is None or not entry.active or not entry.paused:
            return None
        entry.paused = False
        delay = entry.remaining if entry.remaining and entry.remaining > 0 else self.timeout
        self._arm(entry, delay)
        _LOGGER.debug("%sTimeout state %s resumed for model %r with %.3fs remaining.",
                      entry.event_data.machine.name, self.name, model, delay)
        return delay

    def _resolve_entry(self, model, event_data):
        if event_data is not None:
            return self.runner.get(id(event_data.model))
        if model is not None:
            return self.runner.get(id(model))
        if len(self.runner) == 1:
            return next(iter(self.runner.values()))
        return None

    def _arm(self, entry, delay):
        entry.arm += 1
        arm = entry.arm
        entry.remaining = delay
        entry.deadline = self._clock.now() + delay
        entry.paused = False
        entry.fired = False
        entry.handle = self._scheduler.schedule(
            delay, partial(self._on_timeout_due, entry, arm))
        return entry.handle

    def _disarm(self, entry):
        handle = entry.handle
        entry.handle = None
        if handle is not None:
            try:
                handle.cancel()
            except Exception:  # pragma: no cover - schedulers are expected to be well-behaved
                _LOGGER.exception("Error while cancelling timeout handle for state %s", self.name)

    def _deactivate(self, model):
        entry = self.runner.get(id(model))
        if entry is None:
            return
        entry.active = False
        entry.paused = False
        self._disarm(entry)

    def _on_timeout_due(self, entry, arm):
        current = self.runner.get(entry.model_id)
        if current is not entry or not entry.active or entry.paused or entry.arm != arm:
            _LOGGER.debug(
                "%sTimeout callback for state %s entry generation %s arm %s is stale "
                "(current generation: %s) and will be ignored.",
                entry.event_data.machine.name, self.name, entry.generation, arm,
                current.generation if current is not None else None)
            return
        entry.handle = None
        entry.deadline = None
        entry.fired = True
        self._process_timeout(entry.event_data)

    def _process_timeout(self, event_data):
        _LOGGER.debug("%sTimeout state %s. Processing callbacks...", event_data.machine.name, self.name)
        for callback in self.on_timeout:
            event_data.machine.callback(callback, event_data)
        _LOGGER.info("%sTimeout state %s processed.", event_data.machine.name, self.name)

    @property
    def on_timeout(self):
        """List of strings and callables to be called when the state timeouts."""
        return self._on_timeout

    @on_timeout.setter
    def on_timeout(self, value):
        """Listifies passed values and assigns them to on_timeout."""
        self._on_timeout = listify(value)


class Volatile(State):
    """Adds scopes/temporal variables to the otherwise persistent state objects.
    Attributes:
        volatile_cls (cls): Class of the temporal object to be initiated.
        volatile_hook (str): Model attribute name which will contain the volatile instance.
    """

    def __init__(self, *args, **kwargs):
        """
        Args:
            **kwargs: If kwargs contains `volatile`, always create an instance of the passed class
                whenever the state is entered. The instance is assigned to a model attribute which
                can be passed with the kwargs keyword `hook`. If hook is not passed, the instance will
                be assigned to the 'attribute' scope. If `volatile` is not passed, an empty object will
                be assigned to the model's hook.
        """
        self.volatile_cls = kwargs.pop('volatile', VolatileObject)
        self.volatile_hook = kwargs.pop('hook', 'scope')
        super(Volatile, self).__init__(*args, **kwargs)
        self.initialized = True

    def enter(self, event_data):
        """Extends `transitions.core.State.enter` by creating a volatile object and assign it to
            the current model's hook. """
        setattr(event_data.model, self.volatile_hook, self.volatile_cls())
        super(Volatile, self).enter(event_data)

    def exit(self, event_data):
        """Extends `transitions.core.State.exit` by deleting the temporal object from the model."""
        super(Volatile, self).exit(event_data)
        try:
            delattr(event_data.model, self.volatile_hook)
        except AttributeError:
            pass


class Retry(State):
    """The Retry mix-in sets a limit on the number of times a state may be
        re-entered from itself.

        The first time a state is entered it does not count as a retry. Thus with
        `retries=3` the state can be entered four times before it fails.

        When the retry limit is exceeded, the state is not entered and instead the
        `on_failure` callback is invoked on the model. For example,

            Retry(retries=3, on_failure='to_failed')

        transitions the model directly to the 'failed' state, if the machine has
        automatic transitions enabled (the default).

        Attributes:
            retries (int): Number of retries to allow before failing.
            on_failure (str): Function to invoke on the model when the retry limit
                is exceeded.
    """
    def __init__(self, *args, **kwargs):
        """
        Args:
            **kwargs: If kwargs contains `retries`, then limit the number of times
                the state may be re-entered from itself. The argument `on_failure`,
                which is the function to invoke on the model when the retry limit
                is exceeded, must also be provided.
        """
        self.retries = kwargs.pop('retries', 0)
        self.on_failure = kwargs.pop('on_failure', None)
        self.retry_counts = Counter()
        if self.retries > 0 and self.on_failure is None:
            raise AttributeError("Retry state requires 'on_failure' when "
                                 "'retries' is set.")
        super(Retry, self).__init__(*args, **kwargs)

    def enter(self, event_data):
        k = id(event_data.model)

        # If we are entering from a different state, then this is our first try;
        # reset the retry counter.
        if event_data.transition.source != self.name:
            _LOGGER.debug('%sRetry limit for state %s reset (came from %s)',
                          event_data.machine.name, self.name,
                          event_data.transition.source)
            self.retry_counts[k] = 0

        # If we have tried too many times, invoke our failure callback instead
        if self.retry_counts[k] > self.retries > 0:
            _LOGGER.info('%sRetry count for state %s exceeded limit (%i)',
                         event_data.machine.name, self.name, self.retries)
            event_data.machine.callback(self.on_failure, event_data)
            return

        # Otherwise, increment the retry count and continue per normal
        _LOGGER.debug('%sRetry count for state %s is now %i',
                      event_data.machine.name, self.name, self.retry_counts[k])
        self.retry_counts.update((k,))
        super(Retry, self).enter(event_data)


def add_state_features(*args):
    """State feature decorator. Should be used in conjunction with a custom Machine class."""
    def _class_decorator(cls):

        class CustomState(type('CustomState', args, {}), cls.state_cls):
            """The decorated State. It is based on the State class used by the decorated Machine."""

        method_list = sum([c.dynamic_methods for c in inspect.getmro(CustomState) if hasattr(c, 'dynamic_methods')], [])
        CustomState.dynamic_methods = list(set(method_list))
        cls.state_cls = CustomState
        return cls
    return _class_decorator


class VolatileObject(object):
    """Empty Python object which can be used to assign attributes to."""
