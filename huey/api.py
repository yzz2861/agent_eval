import copy
import datetime
import inspect
import itertools
import logging
import re
import time
import traceback
import uuid
import warnings

from collections import deque
from functools import partial
from functools import wraps

from huey import signals as S
from huey.constants import EmptyData
from huey.consumer import Consumer
from huey.exceptions import CancelExecution
from huey.exceptions import ConfigurationError
from huey.exceptions import RateLimitExceeded
from huey.exceptions import RETRYING_EXCEPTIONS
from huey.exceptions import ResultTimeout
from huey.exceptions import RetryTask
from huey.exceptions import TaskException
from huey.exceptions import TaskLockedException
from huey.exceptions import TaskTimeout
from huey.registry import Registry
from huey.serializer import Serializer
from huey.storage import BlackHoleStorage
from huey.storage import CySqliteStorage
from huey.storage import FileStorage
from huey.storage import MemoryStorage
from huey.storage import PostgresStorage
from huey.storage import PriorityRedisExpireStorage
from huey.storage import PriorityRedisStorage
from huey.storage import RedisExpireStorage
from huey.storage import RedisStorage
from huey.storage import SqliteStorage
from huey.utils import ChordConfig
from huey.utils import Error
from huey.utils import SKIPPED
from huey.utils import noop_context
from huey.utils import normalize_expire_time
from huey.utils import normalize_time
from huey.utils import utcnow


logger = logging.getLogger('huey')
_sentinel = object()


_WINDOW_START_KEYS = ('window_start', 'start_window', 'start_at', 'not_before',
                      'maintenance_window')
_WINDOW_END_KEYS = ('window_end', 'end_window', 'end_at', 'not_after')
_WINDOW_LIST_KEYS = ('windows', 'maintenance_windows')
_DURATION_KEYS = ('duration', 'estimated_duration', 'expected_duration',
                  'window_duration', 'estimated_seconds', 'expected_seconds',
                  'estimated_runtime', 'max_duration')
_NEXT_WINDOW_KEYS = ('next_window', 'next_window_policy', 'window_policy',
                     'on_window_miss', 'defer_policy', 'next_window_fn',
                     'next_window_func', 'next_windows', 'defer_to')
_REASON_KEYS = ('defer_reason', 'deferred_reason', 'delay_reason',
                'retry_reason', 'reason')
_DEFAULT_DEFER_REASONS = (
    'window-not-started', 'window-closed', 'insufficient-window-time',
    'window-exhausted')


def _as_duration(value):
    if isinstance(value, datetime.timedelta):
        return value.total_seconds()
    return value


def _as_window_time(value, utc):
    if value is None:
        return None
    if isinstance(value, datetime.datetime):
        return normalize_time(eta=value, utc=utc)
    if isinstance(value, (int, float)):
        return datetime.datetime.fromtimestamp(value)
    return value


def _unpack_window(value):
    """Return ``(start, end)`` for the common window representations."""
    if value is None:
        return None, None
    if isinstance(value, dict):
        start = value.get('start', value.get('start_window'))
        end = value.get('end', value.get('end_window'))
        return start, end
    if isinstance(value, (tuple, list)):
        if len(value) >= 2:
            return value[0], value[1]
        if len(value) == 1:
            return value[0], None
        return None, None
    for start_attr, end_attr in (('start', 'end'), ('begin', 'finish'),
                                 ('start_time', 'end_time')):
        if hasattr(value, start_attr):
            return (getattr(value, start_attr),
                    getattr(value, end_attr, None))
    # A single datetime denotes the start of a window.
    return value, None


def _window_settings(start=None, end=None, window=None, duration=None,
                     next_window=None, defer_reason=None, utc=None):
    if window is not None:
        if isinstance(window, dict):
            if duration is None:
                duration = window.get('duration')
            if next_window is None:
                next_window = window.get('next_window')
            if defer_reason is None:
                defer_reason = window.get('reason',
                                          window.get('defer_reason'))
        else:
            if duration is None:
                duration = getattr(window, 'duration', None)
            if next_window is None:
                next_window = getattr(window, 'next_window', None)
            if defer_reason is None:
                defer_reason = getattr(window, 'reason',
                                       getattr(window, 'defer_reason', None))
        wstart, wend = _unpack_window(window)
        if start is None:
            start = wstart
        if end is None:
            end = wend
    else:
        start, window_end = _unpack_window(start)
        if end is None:
            end = window_end
    if utc is not None:
        start = _as_window_time(start, utc)
        end = _as_window_time(end, utc)
    return {
        'window_start': start,
        'window_end': end,
        'duration': _as_duration(duration),
        'next_window': next_window,
        'defer_reason': defer_reason}


def _normalize_task_settings(settings, utc=None):
    """Map window/defer aliases to the canonical task attributes."""
    settings = dict(settings)
    found = {}
    for key in _WINDOW_LIST_KEYS:
        if key in settings:
            windows = settings.pop(key)
            if isinstance(windows, (tuple, list)) and windows:
                first = windows[0]
                if isinstance(first, (tuple, list, dict)) or \
                        hasattr(first, 'start'):
                    found['window'] = first
                    found['next_window'] = windows
                else:
                    found['window'] = windows
            break
    for key in _WINDOW_START_KEYS:
        if key in settings:
            found['window'] = settings.pop(key)
            break
    if 'window' in settings:
        found.setdefault('window', settings.pop('window'))
    for key in _WINDOW_END_KEYS:
        if key in settings:
            found['window_end'] = settings.pop(key)
            break
    for key in _DURATION_KEYS:
        if key in settings:
            found['duration'] = settings.pop(key)
            break
    for key in _NEXT_WINDOW_KEYS:
        if key in settings:
            found['next_window'] = settings.pop(key)
            break
    for key in _REASON_KEYS:
        if key in settings:
            found['defer_reason'] = settings.pop(key)
            break
    for key in ('deferred_until', 'window_status', 'defer_count',
                'window_reason'):
        if key in settings:
            found[key] = settings.pop(key)

    if found:
        window = found.pop('window', None)
        start = found.pop('window_start', None)
        end = found.pop('window_end', None)
        duration = found.pop('duration', None)
        next_window = found.pop('next_window', None)
        reason = found.pop('defer_reason', None)
        settings.update(_window_settings(
            start, end, window, duration, next_window, reason, utc))
        settings.update(found)
    return settings


def _pop_task_settings(kwargs, utc=None):
    keys = set(_WINDOW_START_KEYS + _WINDOW_END_KEYS + _DURATION_KEYS +
               _NEXT_WINDOW_KEYS + _REASON_KEYS + _WINDOW_LIST_KEYS +
               ('window', 'deferred_until', 'window_status', 'defer_count',
                'window_reason'))
    found = {}
    for key in list(kwargs):
        if key in keys:
            found[key] = kwargs.pop(key)
    return _normalize_task_settings(found, utc)


class Huey(object):
    """
    Huey executes tasks by exposing function decorators that cause the function
    call to be enqueued for execution by a separate consumer process.

    :param name: a name for the task queue, e.g. your application's name.
    :param bool results: whether to store task results.
    :param bool store_none: whether to store ``None`` in the result store.
    :param bool store_intermediate_errors: when a task fails but has retries
        remaining, store the intermediate exception in the result store and run
        any ``on_error`` handler. When ``False``, the error is withheld until
        the task's retries are exhausted. Defaults to ``True`` for backwards
        compatibility.
    :param bool utc: use UTC internally by converting from local time.
    :param bool immediate: useful for debugging; causes tasks to be executed
        synchronously in the application.
    :param Serializer serializer: serializer implementation for tasks and
        result data. The default implementation uses pickle.
    :param bool compression: compress tasks and result data (gzip by default).
    :param bool use_zlib: use zlib for compression instead of gzip.
    :param bool immediate_use_memory: automatically switch to a local in-memory
        storage backend when immediate-mode is enabled.
    :param storage_kwargs: arbitrary keyword arguments that will be passed to
        the storage backend for additional configuration.

    Example usage::

        from huey import RedisHuey

        # Create a huey instance.
        huey = RedisHuey('my-app')

        @huey.task()
        def add_numbers(a, b):
            return a + b

        @huey.periodic_task(crontab(minute='0', hour='2'))
        def nightly_report():
            generate_nightly_report()
    """
    storage_class = None

    def __init__(self, name='huey', results=True, store_none=False, utc=True,
                 immediate=False, serializer=None, compression=False,
                 use_zlib=False, immediate_use_memory=True, storage_class=None,
                 store_intermediate_errors=True, **storage_kwargs):

        self.name = name
        self.results = results
        self.store_none = store_none
        self.store_intermediate_errors = store_intermediate_errors
        self.utc = utc
        self._immediate = immediate
        self.immediate_use_memory = immediate_use_memory
        if serializer is None:
            serializer = Serializer(compression, use_zlib=use_zlib)
        self.serializer = serializer

        # Initialize storage.
        self.storage_kwargs = storage_kwargs
        if storage_class is not None:
            self.storage_class = storage_class
        self.storage = self.create_storage()

        # Allow overriding the default TaskWrapper implementation.
        self.task_wrapper_class = self.get_task_wrapper_class()

        self._locks = set()
        self._pre_execute = {}
        self._post_execute = {}
        self._startup = {}
        self._shutdown = {}
        self._registry = Registry()
        self._signal = S.Signal()
        self._tasks_in_flight = set()
        self._timeout_handler = None  # This is consumer-specific.

    def get_task_wrapper_class(self):
        return TaskWrapper

    def create_storage(self):
        # When using immediate mode, the default behavior is to use an
        # in-memory broker rather than a live one like Redis or Sqlite, however
        # this can be overridden by specifying "immediate_use_memory=False"
        # when initializing Huey.
        if self._immediate and self.immediate_use_memory:
            return self.get_immediate_storage()

        return self.get_storage(**self.storage_kwargs)

    def get_immediate_storage(self):
        return MemoryStorage(self.name)

    def get_storage(self, **kwargs):
        if self.storage_class is None:
            warnings.warn('storage_class not specified when initializing '
                          'huey, will default to RedisStorage.')
            Storage = RedisStorage
        else:
            Storage = self.storage_class
        return Storage(self.name, **kwargs)

    @property
    def immediate(self):
        return self._immediate

    @immediate.setter
    def immediate(self, value):
        if self._immediate != value:
            self._immediate = value
            # If we are using different storage engines for immediate-mode
            # versus normal mode, we need to recreate the storage engine.
            if self.immediate_use_memory:
                self.storage = self.create_storage()

    def create_consumer(self, **options):
        return Consumer(self, **options)

    def task(self, retries=0, retry_delay=0, retry_backoff=0, priority=None,
             context=False, name=None, expires=None, timeout=None, **kwargs):
        TaskWrapper = self.task_wrapper_class
        def decorator(func):
            return TaskWrapper(
                self,
                func.func if isinstance(func, TaskWrapper) else func,
                context=context,
                name=name,
                default_retries=retries,
                default_retry_delay=retry_delay,
                default_retry_backoff=retry_backoff,
                default_priority=priority,
                default_expires=expires,
                default_timeout=timeout,
                **kwargs)
        return decorator

    def periodic_task(self, validate_datetime, retries=0, retry_delay=0,
                      retry_backoff=0, priority=None, context=False, name=None,
                      expires=None, timeout=None, **kwargs):
        TaskWrapper = self.task_wrapper_class
        def decorator(func):
            def method_validate(self, timestamp):
                return validate_datetime(timestamp)

            return TaskWrapper(
                self,
                func.func if isinstance(func, TaskWrapper) else func,
                context=context,
                name=name,
                default_retries=retries,
                default_retry_delay=retry_delay,
                default_retry_backoff=retry_backoff,
                default_priority=priority,
                default_expires=expires,
                default_timeout=timeout,
                validate_datetime=method_validate,
                task_base=PeriodicTask,
                **kwargs)

        return decorator

    def context_task(self, obj, as_argument=False, **kwargs):
        def context_decorator(fn):
            @wraps(fn)
            def inner(*a, **k):
                with obj as ctx:
                    if as_argument:
                        return fn(ctx, *a, **k)
                    else:
                        return fn(*a, **k)
            return inner
        def task_decorator(func):
            return self.task(**kwargs)(context_decorator(func))
        return task_decorator

    def pre_execute(self, name=None):
        def decorator(fn):
            self._pre_execute[name or fn.__name__] = fn
            return fn
        return decorator

    def unregister_pre_execute(self, name):
        if not isinstance(name, str):
            # Assume we were given the function itself.
            name = name.__name__
        return self._pre_execute.pop(name, None) is not None

    def post_execute(self, name=None):
        def decorator(fn):
            self._post_execute[name or fn.__name__] = fn
            return fn
        return decorator

    def unregister_post_execute(self, name):
        if not isinstance(name, str):
            # Assume we were given the function itself.
            name = name.__name__
        return self._post_execute.pop(name, None) is not None

    def on_startup(self, name=None):
        def decorator(fn):
            self._startup[name or fn.__name__] = fn
            return fn
        return decorator

    def unregister_on_startup(self, name):
        if not isinstance(name, str):
            # Assume we were given the function itself.
            name = name.__name__
        return self._startup.pop(name, None) is not None

    def on_shutdown(self, name=None):
        def decorator(fn):
            self._shutdown[name or fn.__name__] = fn
            return fn
        return decorator

    def unregister_on_shutdown(self, name=None):
        if not isinstance(name, str):
            # Assume we were given the function itself.
            name = name.__name__
        return self._shutdown.pop(name, None) is not None

    def notify_interrupted_tasks(self):
        while self._tasks_in_flight:
            try:
                task = self._tasks_in_flight.pop()
            except KeyError:
                break  # Task might have raced and finished.
            self._emit(S.SIGNAL_INTERRUPTED, task)

    def signal(self, *signals):
        def decorator(fn):
            self._signal.connect(fn, *signals)
            return fn
        return decorator

    def disconnect_signal(self, receiver, *signals):
        self._signal.disconnect(receiver, *signals)

    def _emit(self, signal, task, *args, **kwargs):
        self._signal.send(signal, task, *args, **kwargs)

    def serialize_task(self, task):
        message = self._registry.create_message(task)
        return self.serializer.serialize(message)

    def deserialize_task(self, data):
        message = self.serializer.deserialize(data)
        return self._registry.create_task(message)

    def enqueue(self, task):
        if isinstance(task, group):
            return ResultGroup([self.enqueue(t) for t in task.tasks])
        elif isinstance(task, chord):
            return self._enqueue_chord(task)

        # Resolve the expiration time when the task is enqueued.
        if task.expires:
            task.resolve_expires(self.utc)

        self._emit(S.SIGNAL_ENQUEUED, task)

        if self._immediate:
            self.execute(task)
        else:
            self.storage.enqueue(self.serialize_task(task), task.priority)

        if not self.results:
            return

        results = self._pipeline_results(task)
        return ResultGroup(results) if len(results) > 1 else results[0]

    def _enqueue_chord(self, chord_obj):
        cid = str(uuid.uuid4())
        size = len(chord_obj.tasks)
        results = []
        for i, task in enumerate(chord_obj.tasks):
            if isinstance(task, group):
                raise ValueError('cannot use `group` as a chord member - '
                                 'use .then() to convert to a `chord` first.')

            config = ChordConfig(cid, size, i, chord_obj.callback)
            results.append(self._enqueue_chord_member(task, config))

        if not size:
            callback = copy.copy(chord_obj.callback)
            callback.extend_data(([],))
            self.enqueue(callback)

        pipeline = self._pipeline_results(chord_obj.callback)
        return ChordResult(results, pipeline[0],
                           ResultGroup(pipeline) if len(pipeline) > 1 else None)

    def _enqueue_chord_member(self, task, config):
        if isinstance(task, chord):
            head = task.callback
        else:
            head = task

        tail = head
        while tail.on_complete is not None:
            tail = tail.on_complete
        tail.chord_config = config

        if isinstance(task, chord):
            self._enqueue_chord(task)
        else:
            self.enqueue(head)

        return Result(self, tail)

    def _pipeline_results(self, task):
        results = []
        while task is not None:
            results.append(Result(self, task))
            task = task.on_complete
        return results

    def dequeue(self):
        data = self.storage.dequeue()
        if data is not None:
            return self.deserialize_task(data)

    def put(self, key, data):
        return self.storage.put_data(key, self.serializer.serialize(data))

    def put_result(self, key, data):
        return self.storage.put_data(key, self.serializer.serialize(data),
                                     is_result=True)

    def put_if_empty(self, key, data, ttl=None):
        return self.storage.put_if_empty(key, self.serializer.serialize(data),
                                         ttl)

    def get_raw(self, key, peek=False):
        if peek:
            return self.storage.peek_data(key)
        else:
            return self.storage.pop_data(key)

    def get(self, key, peek=False):
        data = self.get_raw(key, peek)
        if data is not EmptyData:
            return self.serializer.deserialize(data)

    def delete(self, key):
        return self.storage.delete_data(key)

    def _timeout_context(self, task):
        if not task.timeout or self._timeout_handler is None:
            return noop_context()

        return self._timeout_handler(task.timeout)

    def _get_timestamp(self):
        return (utcnow() if self.utc else
                datetime.datetime.now())

    def execute(self, task, timestamp=None):
        if timestamp is None:
            timestamp = self._get_timestamp()

        if not self.ready_to_run(task, timestamp):
            self.add_schedule(task)
        elif self.is_revoked(task, timestamp, False):
            logger.warning('Task %s was revoked, not executing', task)
            self._emit(S.SIGNAL_REVOKED, task)
            self._abort_chord_member(task, SKIPPED)
        elif task.expires_resolved and task.expires_resolved < timestamp:
            logger.info('Task %s expired, not executing.', task)
            task.window_status = 'expired'
            self._emit(S.SIGNAL_EXPIRED, task)
            self._abort_chord_member(task, SKIPPED)
        elif self._window_state(task, timestamp) not in ('none', 'open'):
            self._defer_task(task, timestamp)
        else:
            logger.info('Executing %s', task)
            self._emit(S.SIGNAL_EXECUTING, task)
            return self._execute(task, timestamp)

    def _window_state(self, task, timestamp):
        """Classify the task's start window at ``timestamp``."""
        start, end = task.window_start, task.window_end
        if start is None and end is None:
            return 'none'
        if start is not None and timestamp < start:
            return 'early'
        if end is not None and timestamp >= end:
            return 'closed'
        if end is not None and task.duration is not None:
            if timestamp + datetime.timedelta(seconds=task.duration) > end:
                return 'insufficient'
        return 'open'

    def _call_window_policy(self, policy, task, timestamp, reason):
        start, end = task.window_start, task.window_end
        policy_reason = task.defer_reason
        if not policy_reason or policy_reason in _DEFAULT_DEFER_REASONS:
            policy_reason = reason
        values = {
            'task': task, 'now': timestamp, 'timestamp': timestamp,
            'at': timestamp, 'current': timestamp, 'when': timestamp,
            'window': (start, end), 'current_window': (start, end),
            'start': start, 'window_start': start, 'end': end,
            'window_end': end, 'duration': task.duration,
            'reason': policy_reason, 'defer_reason': policy_reason,
            'old_reason': policy_reason, 'business_reason': task.defer_reason,
            'huey': self}

        try:
            sig = inspect.signature(policy)
        except (TypeError, ValueError):
            return policy(task, timestamp)

        params = list(sig.parameters.values())
        if any(p.kind == p.VAR_POSITIONAL for p in params):
            return policy(task, timestamp)
        if any(p.kind == p.VAR_KEYWORD for p in params):
            return policy(**values)

        kwargs = {}
        unresolved = []
        for p in params:
            if p.kind in (p.POSITIONAL_ONLY, p.POSITIONAL_OR_KEYWORD,
                          p.KEYWORD_ONLY):
                if p.name in values:
                    kwargs[p.name] = values[p.name]
                elif p.default is p.empty:
                    unresolved.append(p)

        if not unresolved:
            return policy(**kwargs)

        # Fall back to positional arguments based on the number of required
        # parameters, with ``now`` being the most common single argument.
        required = [p for p in params if p.default is p.empty and
                    p.kind in (p.POSITIONAL_ONLY, p.POSITIONAL_OR_KEYWORD)]
        if len(required) == 0:
            return policy()
        elif len(required) == 1:
            return policy(timestamp)
        else:
            return policy(task, timestamp)

    def _coerce_next_window(self, task, timestamp, value):
        old_start, old_end = task.window_start, task.window_end
        start = end = reason = None

        if isinstance(value, dict):
            reason = value.get('reason', value.get('defer_reason'))
            duration = value.get('duration')
            if 'window' in value:
                start, end = _unpack_window(value['window'])
            elif 'start' in value or 'window_start' in value:
                start = value.get('start', value.get('window_start'))
                end = value.get('end', value.get('window_end'))
            elif 'eta' in value or 'when' in value or 'at' in value:
                start = value.get('eta', value.get('when', value.get('at')))
            elif 'delay' in value:
                delay = value['delay']
                if isinstance(delay, datetime.timedelta):
                    delay = delay.total_seconds()
                start = timestamp + datetime.timedelta(seconds=delay)
            if duration is not None and start is not None and end is None:
                end = start + datetime.timedelta(
                    seconds=_as_duration(duration))
        elif hasattr(value, 'window'):
            return self._coerce_next_window(task, timestamp, value.window)
        elif hasattr(value, 'start') or hasattr(value, 'window_start'):
            start = getattr(value, 'start', getattr(value, 'window_start', None))
            end = getattr(value, 'end', getattr(value, 'window_end', None))
            reason = getattr(value, 'reason', getattr(value, 'defer_reason', None))
        elif isinstance(value, (tuple, list)):
            if (len(value) == 3 and
                    isinstance(value[0], datetime.datetime) and
                    isinstance(value[1], datetime.datetime) and
                    isinstance(value[2], str)):
                start, end, reason = value
            elif (len(value) == 3 and
                    isinstance(value[0], datetime.datetime) and
                    isinstance(value[1], datetime.datetime)):
                start, end = value[0], value[1]
            else:
                window_like = (len(value) > 2 or
                               (len(value) == 2 and
                                all(isinstance(v, (tuple, list, dict))
                                    for v in value)))
                if window_like:
                    for item in value:
                        candidate_start, candidate_end = _unpack_window(item)
                        candidate_start = _as_window_time(candidate_start, self.utc)
                        candidate_end = _as_window_time(candidate_end, self.utc)
                        if candidate_end is None or candidate_end > timestamp:
                            start, end = candidate_start, candidate_end
                            break
                elif len(value) == 2:
                    a, b = value
                    if isinstance(b, str) and not isinstance(a, str):
                        start, reason = a, b
                    elif isinstance(a, datetime.datetime) and isinstance(
                            b, datetime.datetime):
                        start, end = a, b
                    elif isinstance(a, datetime.datetime) and isinstance(
                            b, (datetime.timedelta, int, float)):
                        duration = _as_duration(b)
                        start = a
                        end = a + datetime.timedelta(seconds=duration)
                    elif isinstance(a, (int, float)) and isinstance(b, (int, float)):
                        start = datetime.datetime.fromtimestamp(a)
                        end = datetime.datetime.fromtimestamp(b)
                    else:
                        start, end = _unpack_window(value)
                else:
                    start, end = _unpack_window(value)
        elif isinstance(value, datetime.datetime):
            start = value
        elif isinstance(value, datetime.timedelta):
            start = timestamp + value
        elif isinstance(value, (int, float)):
            start = timestamp + datetime.timedelta(seconds=value)
        else:
            start, end = _unpack_window(value)

        start = _as_window_time(start, self.utc)
        end = _as_window_time(end, self.utc)

        if start is not None and end is None:
            if old_end is not None and start < old_end:
                end = old_end
            elif old_start is not None and old_end is not None:
                end = start + (old_end - old_start)
            elif task.duration is not None:
                end = start + datetime.timedelta(seconds=task.duration)

        if start is None and end is not None and task.duration is not None:
            start = end - datetime.timedelta(seconds=task.duration)
        if start is None:
            return None
        return {'start': start, 'end': end, 'reason': reason}

    def _candidate_fits(self, task, timestamp, start, end):
        if end is None:
            return True
        effective_start = max(start or timestamp, timestamp)
        if effective_start >= end:
            return False
        if task.duration is None:
            return True
        return (effective_start + datetime.timedelta(seconds=task.duration)
                <= end)

    def _next_window(self, task, timestamp, reason):
        policy = task.next_window
        if policy is None:
            policy = (getattr(self, 'next_window', None) or
                      getattr(self, 'window_policy', None))
        if policy is None:
            return None

        policy_now = timestamp
        candidate = None
        for _ in range(10):
            previous_window = (task.window_start, task.window_end)
            previous_eta = task.eta
            if callable(policy):
                raw = self._call_window_policy(policy, task, policy_now, reason)
            elif isinstance(policy, str):
                raw = None
            else:
                raw = policy
            if raw is None and (task.window_start, task.window_end) != \
                    previous_window:
                raw = (task.window_start, task.window_end)
            elif raw is None and task.eta != previous_eta:
                raw = task.eta
            candidate = self._coerce_next_window(task, policy_now, raw)
            if candidate is None:
                return None
            start, end = candidate['start'], candidate['end']
            if self._candidate_fits(task, timestamp, start, end):
                return candidate
            # Give the policy a chance to move on to the following window.
            next_policy_now = end or start
            if next_policy_now <= policy_now:
                return candidate
            task.window_start, task.window_end = start, end
            policy_now = next_policy_now
        return candidate

    def _defer_task(self, task, timestamp):
        state = self._window_state(task, timestamp)
        if state == 'early':
            start, end = task.window_start, task.window_end
            candidate = {'start': start, 'end': end, 'reason': None}
            reason = 'window-not-started'
        else:
            reason = ('window-closed' if state == 'closed' else
                      'insufficient-window-time')
            candidate = self._next_window(task, timestamp, reason)

        task.window_reason = reason
        task.defer_count += 1

        if candidate is None:
            if task.defer_reason is None or \
                    task.defer_reason in _DEFAULT_DEFER_REASONS:
                task.defer_reason = 'window-exhausted'
            task.window_status = 'expired'
            logger.info('Task %s has no remaining window and expired.', task.id)
            self._emit(S.SIGNAL_EXPIRED, task)
            self._abort_chord_member(task, SKIPPED)
            return

        business_reason = candidate.get('reason')
        if task.defer_reason is None or \
                task.defer_reason in _DEFAULT_DEFER_REASONS:
            task.defer_reason = business_reason or reason

        task.window_start = candidate['start']
        task.window_end = candidate['end']
        eta = candidate['start']
        if eta is None or eta < timestamp:
            eta = timestamp
        task.eta = task.deferred_until = eta
        task.window_status = 'deferred'
        logger.info('Task %s deferred to %s (%s).', task.id, task.eta,
                    task.defer_reason)
        self._emit(S.SIGNAL_DEFERRED, task)
        self.add_schedule(task)

    def deferred(self, limit=None):
        return [task for task in self.scheduled(limit)
                if task.window_status == 'deferred' or task.defer_reason]

    def deferred_count(self):
        return len(self.deferred())

    def deferred_tasks(self, limit=None):
        return self.deferred(limit)

    def deferred_items(self, limit=None):
        return self.deferred(limit)

    def _execute(self, task, timestamp):
        if self._pre_execute:
            try:
                self._run_pre_execute(task)
            except CancelExecution:
                self._emit(S.SIGNAL_CANCELED, task)
                self._abort_chord_member(task, SKIPPED)
                return

        start = time.monotonic()
        exception = None
        retry_eta = None
        task_value = None

        if task.timeout:
            task._deadline = start + task.timeout

        try:
            self._tasks_in_flight.add(task)
            try:
                with self._timeout_context(task):
                    task_value = task.execute()
            finally:
                # notify_interrupted_tasks() may have already popped it.
                self._tasks_in_flight.discard(task)
                duration = time.monotonic() - start
        except TaskTimeout as exc:
            logger.warning('Task %s timed out after %ss.', task.id,
                           task.timeout)
            exception = exc
            self._emit(S.SIGNAL_TIMEOUT, task)
        except RateLimitExceeded as exc:
            delay = task.retry_delay or exc.delay
            if exc.retry or task.retries:
                logger.info('Task %s rate-limited on "%s", retrying in %s',
                            task.id, exc.key, delay)
                retry_eta = normalize_time(None, delay, self.utc)
                if exc.retry:
                    task.retries += 1
            else:
                logger.info('Task %s rate-limited on "%s"', task.id, exc.key)
            exception = exc
            self._emit(S.SIGNAL_RATE_LIMITED, task)
        except TaskLockedException as exc:
            logger.warning('Task %s not run, %s.', task.id, exc)
            exception = exc
            self._emit(S.SIGNAL_LOCKED, task)
        except RetryTask as exc:
            logger.info('Task %s raised RetryTask, retrying.', task.id)
            task.retries += 1
            if task.defer_reason is None or \
                    task.defer_reason in _DEFAULT_DEFER_REASONS:
                reason = getattr(exc, 'reason', None)
                if reason is None and exc.args:
                    reason = exc.args[0]
                if reason:
                    task.defer_reason = str(reason)
            if task.window_reason is None and getattr(exc, 'reason', None):
                task.window_reason = str(exc.reason)
            if exc.eta or exc.delay is not None:
                retry_eta = normalize_time(exc.eta, exc.delay, self.utc)
            exception = exc
        except CancelExecution as exc:
            if exc.retry or (exc.retry is None and task.retries):
                task.retries = max(task.retries, 1)
                msg = '(task will be retried)'
            else:
                task.retries = 0
                msg = '(aborted, will not be retried)'
            logger.warning('Task %s raised CancelExecution %s.', task.id, msg)
            self._emit(S.SIGNAL_CANCELED, task)
            exception = exc
        except KeyboardInterrupt:
            logger.warning('Received exit signal, %s did not finish.', task.id)
            self._emit(S.SIGNAL_INTERRUPTED, task)
            return
        except Exception as exc:
            logger.exception('Unhandled exception in task %s.', task.id)
            exception = exc
            self._emit(S.SIGNAL_ERROR, task, exc)
        else:
            logger.info('%s executed in %0.3fs', task, duration)

        # Clear the flag if this instance of the task was revoked after it
        # began executing. Expiring storages implement pop_data as a peek.
        if not isinstance(task, PeriodicTask):
            self.delete(task.revoke_id)

        store = self.results and not isinstance(task, PeriodicTask)
        if exception is None:
            if store and (task_value is not None or self.store_none):
                self.put_result(task.id, task_value)
            self._run_post_execute(task, task_value, exception)
            self._emit(S.SIGNAL_COMPLETE, task)
            if task.on_complete:
                task.on_complete.extend_data(task_value)
                self.enqueue(task.on_complete)
            if task.chord_config is not None:
                self._check_chord(task.chord_config, task_value)
        else:
            final = not task.retries
            surface = final or (self.store_intermediate_errors and
                                not isinstance(exception, RETRYING_EXCEPTIONS))
            if surface:
                error = Error(self.build_error_result(task, exception))
                next_task = task if store else None
                while next_task is not None:
                    self.put_result(next_task.id, error)
                    next_task = next_task.on_complete if final else None
            self._run_post_execute(task, task_value, exception)
            if surface and task.on_error:
                # Copy, as on_error is shared across retries.
                handler = copy.copy(task.on_error)
                handler.extend_data(exception)
                self.enqueue(handler)
            if final:
                self._abort_chord_member(task, error)
            else:
                self._emit(S.SIGNAL_RETRYING, task)
                self._requeue_task(task, self._get_timestamp(), retry_eta)

        return task_value

    def _abort_chord_member(self, task, value):
        # The rest of the pipeline won't run, so report to its chord here.
        while task is not None:
            if task.chord_config is not None:
                return self._check_chord(task.chord_config, value)
            task = task.on_complete

    def _check_chord(self, cc, value):
        chord_key = 'chord:%s' % cc.cid
        result_key = 'chord:%s:%s' % (cc.cid, cc.idx)
        self.put_result(result_key, value)

        if self.storage.incr(chord_key) == cc.size:
            self.storage.delete_counter(chord_key)

            # Expiring storages implement pop_data as a peek.
            results = []
            for idx in range(cc.size):
                key = 'chord:%s:%s' % (cc.cid, idx)
                results.append(self.get(key, peek=True))
                self.delete(key)

            callback = cc.callback
            callback.extend_data((results,))
            self.enqueue(callback)

    def _requeue_task(self, task, timestamp, retry_eta=None):
        task.retries -= 1
        logger.info('Requeueing %s, %s retries', task.id, task.retries)
        if retry_eta is not None:
            task.eta = retry_eta
            self.add_schedule(task)
        elif task.retry_delay:
            delay = datetime.timedelta(seconds=task.retry_delay)
            task.eta = timestamp + delay
            if task.retry_backoff:
                task.retry_delay *= task.retry_backoff
            self.add_schedule(task)
        else:
            self.enqueue(task)

    def _run_pre_execute(self, task):
        for name, callback in self._pre_execute.items():
            logger.debug('Pre-execute hook %s for %s.', name, task)
            try:
                callback(task)
            except CancelExecution:
                logger.warning('Task %s cancelled by %s (pre-execute).',
                               task, name)
                raise
            except Exception:
                logger.exception('Unhandled exception calling pre-execute '
                                 'hook %s for %s.', name, task)

    def _run_post_execute(self, task, task_value, exception):
        for name, callback in self._post_execute.items():
            logger.debug('Post-execute hook %s for %s.', name, task)
            try:
                callback(task, task_value, exception)
            except Exception:
                logger.exception('Unhandled exception calling post-execute '
                                 'hook %s for %s.', name, task)

    def build_error_result(self, task, exception):
        tb = ''.join(traceback.format_exception(
            type(exception), exception, exception.__traceback__))
        if isinstance(exception, TaskException):
            error = exception.metadata.get('error') or repr(exception)
        else:
            error = repr(exception)

        return {
            'error': error,
            'retries': task.retries,
            'traceback': tb,
            'task_id': task.id,
        }

    def _task_key(self, task_class, key):
        if isinstance(task_class, TaskWrapper):
            task_class = task_class.task_class
        return ':'.join((key, self._registry.task_to_string(task_class)))

    def revoke_all(self, task_class, revoke_until=None, revoke_once=False):
        if revoke_until is not None:
            revoke_until = normalize_time(revoke_until, utc=self.utc)
        self.put(self._task_key(task_class, 'rt'), (revoke_until, revoke_once))

    def restore_all(self, task_class):
        return self.delete(self._task_key(task_class, 'rt'))

    def revoke(self, task, revoke_until=None, revoke_once=False):
        if revoke_until is not None:
            revoke_until = normalize_time(revoke_until, utc=self.utc)
        self.put(task.revoke_id, (revoke_until, revoke_once))

    def restore(self, task):
        # Return value indicates whether the task was in fact revoked.
        return self.delete(task.revoke_id)

    def revoke_by_id(self, id, revoke_until=None, revoke_once=False):
        return self.revoke(Task(id=id), revoke_until, revoke_once)

    def restore_by_id(self, id):
        return self.restore(Task(id=id))

    def _check_revoked(self, data, timestamp=None, peek=True):
        """
        Given raw revocation data, returns a 2-tuple indicating:

        1. Is task revoked?
        2. Should task be restored?
        """
        if data is EmptyData:
            return False, False

        revoke_until, revoke_once = self.serializer.deserialize(data)
        if revoke_until is not None and timestamp is None:
            timestamp = self._get_timestamp()

        if revoke_once:
            # This task *was* revoked for one run, but now it should be
            # restored to normal execution (unless we are just peeking).
            return True, not peek
        elif revoke_until is not None and revoke_until <= timestamp:
            # Task is no longer revoked and can be restored.
            return False, not peek
        else:
            # Task is still revoked. Do not restore.
            return True, False

    def _revoke_keys(self, task):
        if isinstance(task, TaskWrapper) or inspect.isclass(task):
            return [self._task_key(task, 'rt')]
        if isinstance(task, Result):
            task = task.task
        if isinstance(task, Task):
            return [task.revoke_id, self._task_key(type(task), 'rt')]
        return [Task(id=task).revoke_id]

    def is_revoked(self, task, timestamp=None, peek=True):
        keys = self._revoke_keys(task)
        data = self.storage.peek_many(keys)
        for key in keys:
            revoked, restore = self._check_revoked(
                data.get(key, EmptyData), timestamp, peek)
            if restore:
                self.delete(key)
            if revoked:
                return True
        return False

    def add_schedule(self, task):
        data = self.serialize_task(task)
        eta = task.eta or datetime.datetime.fromtimestamp(0)
        self.storage.add_to_schedule(data, eta)
        logger.info('Added task %s to schedule, eta %s', task.id, eta)
        self._emit(S.SIGNAL_SCHEDULED, task)

    def read_schedule(self, timestamp=None):
        if timestamp is None:
            timestamp = self._get_timestamp()
        return self._deserialize_all(self.storage.read_schedule(timestamp))

    def _deserialize_all(self, messages):
        accum = []
        for msg in messages:
            try:
                accum.append(self.deserialize_task(msg))
            except Exception:
                logger.exception('Unable to deserialize task.')
        return accum

    def read_periodic(self, timestamp):
        if timestamp is None:
            timestamp = self._get_timestamp()
        return [task for task in self._registry.periodic_tasks
                if task.validate_datetime(timestamp)]

    def ready_to_run(self, task, timestamp=None):
        if timestamp is None:
            timestamp = self._get_timestamp()
        return task.eta is None or task.eta <= timestamp

    def pending(self, limit=None):
        return self._deserialize_all(self.storage.enqueued_items(limit))

    def pending_count(self):
        return self.storage.queue_size()

    def scheduled(self, limit=None):
        return self._deserialize_all(self.storage.scheduled_items(limit))

    def scheduled_count(self):
        return self.storage.schedule_size()

    def all_results(self):
        return self.storage.result_items()

    def result_count(self):
        return self.storage.result_store_size()

    def __bool__(self):
        return True

    def __len__(self):
        return self.pending_count()

    def flush(self):
        self.storage.flush_all()

    def lock_task(self, lock_name, ttl=None):
        return TaskLock(self, lock_name, ttl)

    def is_locked(self, lock_name):
        return TaskLock(self, lock_name).is_locked()

    def flush_locks(self, *names):
        flushed = set()
        locks = self._locks
        if names:
            lock_template = '%s.lock.%%s' % self.name
            named_locks = (lock_template % name.strip() for name in names)
            locks = itertools.chain(locks, named_locks)

        for lock_key in locks:
            if self.delete(lock_key):
                flushed.add(lock_key.split('.lock.', 1)[-1])

        return flushed

    def rate_limit(self, name, limit, per, retry=True):
        return RateLimit(self, name, limit, per, retry=retry)

    def _result_handle(self, task):
        return Result(self, task)

    def result(self, id, blocking=False, timeout=None, backoff=1.15,
               max_delay=1.0, revoke_on_timeout=False, preserve=False):
        task_result = Result(self, Task(id=id))
        return task_result.get(
            blocking=blocking,
            timeout=timeout,
            backoff=backoff,
            max_delay=max_delay,
            revoke_on_timeout=revoke_on_timeout,
            preserve=preserve)


class Task(object):
    STATUS_DEFERRED = 'deferred'
    STATUS_EXPIRED = 'expired'
    WINDOW_STATUS_DEFERRED = 'deferred'
    WINDOW_STATUS_EXPIRED = 'expired'
    default_expires = None
    default_priority = None
    default_retries = 0
    default_retry_delay = 0
    default_retry_backoff = 0
    default_timeout = None
    default_window_start = None
    default_window_end = None
    default_duration = None
    default_next_window = None
    default_defer_reason = None

    def __init__(self, args=None, kwargs=None, id=None, eta=None, retries=None,
                 retry_delay=None, priority=None, expires=None,
                 on_complete=None, on_error=None, expires_resolved=None,
                 timeout=None, chord_config=None, retry_backoff=None,
                 window_start=None, window_end=None, duration=None,
                 next_window=None, defer_reason=None, deferred_until=None,
                 window_status=None, defer_count=None, window_reason=None,
                 **options):
        if options:
            extra = _normalize_task_settings(options)
        else:
            extra = {}
        window_start = (window_start if window_start is not None else
                        extra.get('window_start'))
        window_end = (window_end if window_end is not None else
                      extra.get('window_end'))
        duration = duration if duration is not None else extra.get('duration')
        next_window = (next_window if next_window is not None else
                       extra.get('next_window'))
        defer_reason = (defer_reason if defer_reason is not None else
                        extra.get('defer_reason'))
        deferred_until = (deferred_until if deferred_until is not None else
                          extra.get('deferred_until'))
        window_status = (window_status if window_status is not None else
                         extra.get('window_status'))
        defer_count = (defer_count if defer_count is not None else
                       extra.get('defer_count'))
        window_reason = (window_reason if window_reason is not None else
                         extra.get('window_reason'))
        if window_start is not None and not isinstance(
                window_start, datetime.datetime):
            wstart, wend = _unpack_window(window_start)
            window_start = wstart
            if window_end is None:
                window_end = wend
        if isinstance(window_start, (int, float)):
            window_start = datetime.datetime.fromtimestamp(window_start)
        if isinstance(window_end, (int, float)):
            window_end = datetime.datetime.fromtimestamp(window_end)

        self.name = type(self).__name__
        self.args = () if args is None else args
        self.kwargs = {} if kwargs is None else kwargs
        self.id = id or self.create_id()
        self.revoke_id = 'r:%s' % self.id
        self.eta = eta
        self.retries = retries if retries is not None else self.default_retries
        self.retry_delay = retry_delay if retry_delay is not None else \
                self.default_retry_delay
        self.retry_backoff = retry_backoff if retry_backoff is not None else \
                self.default_retry_backoff
        self.priority = priority if priority is not None else \
                self.default_priority
        self.expires = expires if expires is not None else self.default_expires
        self.expires_resolved = expires_resolved
        self.timeout = timeout if timeout is not None else self.default_timeout
        self.chord_config = chord_config
        self._deadline = None

        cls = type(self)
        default_start = getattr(cls, 'default_window_start', None)
        if default_start is None:
            default_start = getattr(cls, 'window_start', None)
        default_end = getattr(cls, 'default_window_end', None)
        if default_end is None:
            default_end = getattr(cls, 'window_end', None)
        default_duration = getattr(cls, 'default_duration', None)
        if default_duration is None:
            default_duration = getattr(cls, 'duration', None)
        default_next_window = getattr(cls, 'default_next_window', None)
        if default_next_window is None:
            default_next_window = getattr(cls, 'next_window', None)
        default_reason = getattr(cls, 'default_defer_reason', None)
        if default_reason is None:
            default_reason = getattr(cls, 'defer_reason', None)
        self.window_start = (window_start if window_start is not None else
                             default_start)
        self.window_end = (window_end if window_end is not None else
                           default_end)
        self.duration = _as_duration(
            duration if duration is not None else default_duration)
        self.next_window = (next_window if next_window is not None else
                            default_next_window)
        self.defer_reason = (defer_reason if defer_reason is not None else
                             default_reason)
        self.deferred_until = deferred_until
        self.window_status = window_status
        self.defer_count = defer_count or 0
        self.window_reason = window_reason

        self.on_complete = on_complete
        self.on_error = on_error

    @property
    def window(self):
        if self.window_start is None and self.window_end is None:
            return None
        return (self.window_start, self.window_end)

    @window.setter
    def window(self, value):
        start, end = _unpack_window(value)
        self.window_start = start
        self.window_end = end

    @property
    def start_window(self):
        return self.window

    @start_window.setter
    def start_window(self, value):
        self.window = value

    @property
    def estimated_duration(self):
        return self.duration

    @estimated_duration.setter
    def estimated_duration(self, value):
        self.duration = _as_duration(value)

    @property
    def status(self):
        return self.window_status

    @status.setter
    def status(self, value):
        self.window_status = value

    @property
    def state(self):
        return self.window_status

    @state.setter
    def state(self, value):
        self.window_status = value

    @property
    def defer_status(self):
        return self.window_status

    @defer_status.setter
    def defer_status(self, value):
        self.window_status = value

    @property
    def deferred_reason(self):
        return self.defer_reason

    @deferred_reason.setter
    def deferred_reason(self, value):
        self.defer_reason = value

    @property
    def reason(self):
        return self.defer_reason or self.window_reason

    @reason.setter
    def reason(self, value):
        self.defer_reason = value

    @property
    def deferred(self):
        return self.window_status == 'deferred'

    @deferred.setter
    def deferred(self, value):
        if value:
            self.window_status = 'deferred'
        elif self.window_status == 'deferred':
            self.window_status = None

    @property
    def is_deferred(self):
        return self.window_status == 'deferred'

    @property
    def not_yet_in_window(self):
        return self.window_reason == 'window-not-started'

    @property
    def expired(self):
        return self.window_status == 'expired'

    @expired.setter
    def expired(self, value):
        if value:
            self.window_status = 'expired'
        elif self.window_status == 'expired':
            self.window_status = None

    @property
    def is_expired(self):
        return self.window_status == 'expired'

    @property
    def data(self):
        return (self.args, self.kwargs)

    def __repr__(self):
        rep = '%s.%s: %s' % (self.__module__, self.name, self.id)
        if self.eta:
            rep += ' @%s' % self.eta
        if self.expires:
            if self.expires_resolved and self.expires != self.expires_resolved:
                rep += ' exp=%s (%s)' % (self.expires, self.expires_resolved)
            else:
                rep += ' exp=%s' % self.expires
        if self.priority:
            rep += ' p=%s' % self.priority
        if self.retries:
            rep += ' %s retries' % self.retries
        if self.timeout:
            rep += ' timeout=%s' % self.timeout
        if self.on_complete:
            rep += ' -> %s' % self.on_complete
        if self.on_error:
            rep += ', on error %s' % self.on_error
        if self.chord_config:
            rep += ', chord %s' % self.chord_config.cid
        return rep

    def __hash__(self):
        return hash(self.id)

    def create_id(self):
        return str(uuid.uuid4())

    def resolve_expires(self, utc=True):
        if self.expires:
            self.expires_resolved = normalize_expire_time(self.expires, utc)
        return self.expires_resolved

    @property
    def time_remaining(self):
        if self._deadline:
            return max(0, self._deadline - time.monotonic())
        return float('inf')

    @property
    def is_timed_out(self):
        return self._deadline and time.monotonic() >= self._deadline

    def check_timeout(self):
        if self.is_timed_out:
            raise TaskTimeout('timeout %ss' % self.timeout)

    def extend_data(self, data):
        if data is None or data == ():
            return

        if isinstance(data, tuple):
            self.args += data
        elif isinstance(data, dict):
            # XXX: alternate would be self.kwargs.update(data), but this will
            # stomp on user-provided parameters.
            for key, value in data.items():
                self.kwargs.setdefault(key, value)
        else:
            self.args = self.args + (data,)

    def then(self, task, *args, **kwargs):
        if self.on_complete:
            self.on_complete.then(task, *args, **kwargs)
        else:
            self.on_complete = _signature(task, args, kwargs)
        return self

    def error(self, task, *args, **kwargs):
        if self.on_error:
            self.on_error.error(task, *args, **kwargs)
        else:
            self.on_error = _signature(task, args, kwargs)
        return self

    def execute(self):
        # Implementation provided by subclass, see: TaskWrapper.create_task().
        raise NotImplementedError

    def __eq__(self, rhs):
        if not isinstance(rhs, Task):
            return False

        return (
            self.id == rhs.id and
            self.eta == rhs.eta and
            type(self) == type(rhs))


def _signature(task, args=(), kwargs=None):
    if not isinstance(task, Task):
        return task.s(*args, **(kwargs or {}))
    if args: task.extend_data(args)
    if kwargs: task.extend_data(kwargs)
    return task


class PeriodicTask(Task):
    def validate_datetime(self, timestamp):
        return False


class TaskWrapper(object):
    task_base = Task

    def __init__(self, huey, func, context=False, name=None, task_base=None,
                 **settings):
        self.__doc__ = getattr(func, '__doc__', None)
        self.huey = huey
        self.func = func
        self.context = context
        self.name = name
        self.settings = _normalize_task_settings(settings, self.huey.utc)
        if task_base is not None:
            self.task_base = task_base

        # Dynamically create task class and register with Huey instance.
        self.task_class = self.create_task(
            func, context, name, **self.settings)
        self.huey._registry.register(self.task_class)

    @property
    def retries(self):
        return self.task_class.default_retries

    @property
    def retry_delay(self):
        return self.task_class.default_retry_delay

    def unregister(self):
        return self.huey._registry.unregister(self.task_class)

    def create_task(self, func, context=False, name=None, **settings):
        if inspect.iscoroutinefunction(func):
            raise ConfigurationError(
                'huey does not support async functions. Wrap the coroutine '
                'with asyncio.run() in a regular function.')

        def execute(self):
            args, kwargs = self.data
            if self.context:
                # Copy, so a retry doesn't serialize the task into its kwargs.
                kwargs = dict(kwargs, task=self)
            return func(*args, **kwargs)

        attrs = {
            'context': context,
            'execute': execute,
            '__module__': func.__module__,
            '__doc__': func.__doc__}
        attrs.update(settings)

        if not name:
            name = func.__name__

        return type(name, (self.task_base,), attrs)

    def is_revoked(self, timestamp=None, peek=True):
        return self.huey.is_revoked(self.task_class, timestamp, peek)

    def revoke(self, revoke_until=None, revoke_once=False):
        self.huey.revoke_all(self.task_class, revoke_until, revoke_once)

    def restore(self):
        return self.huey.restore_all(self.task_class)

    def schedule(self, args=None, kwargs=None, eta=None, delay=None,
                 priority=None, retries=None, retry_delay=None,
                 retry_backoff=None, expires=None, timeout=None, id=None,
                 **options):
        if eta is None and delay is None:
            if isinstance(args, (int, float)):
                delay = args
            elif isinstance(args, datetime.timedelta):
                delay = args.total_seconds()
            elif isinstance(args, datetime.datetime):
                eta = args
            else:
                raise ValueError('schedule() missing required eta= or delay=')
            args = None

        if kwargs is not None and not isinstance(kwargs, dict):
            raise ValueError('schedule() kwargs argument must be a dict.')

        eta = normalize_time(eta, delay, self.huey.utc)
        options = _pop_task_settings(options, self.huey.utc)
        task = self.task_class(
            args or (),
            kwargs or {},
            id=id,
            eta=eta,
            retries=retries,
            retry_delay=retry_delay,
            retry_backoff=retry_backoff,
            priority=priority,
            expires=expires,
            timeout=timeout,
            **options)
        return self.huey.enqueue(task)

    def _apply(self, it):
        return [self.s(*(i if isinstance(i, tuple) else (i,))) for i in it]

    def map(self, it):
        results = [self.huey.enqueue(t) for t in self._apply(it)]
        if self.huey.results:
            return ResultGroup(results)

    def __call__(self, *args, **kwargs):
        return self.huey.enqueue(self.s(*args, **kwargs))

    def call_local(self, *args, **kwargs):
        return self.func(*args, **kwargs)

    def s(self, *args, **kwargs):
        eta = kwargs.pop('eta', None)
        delay = kwargs.pop('delay', None)
        task_settings = _pop_task_settings(kwargs, self.huey.utc)
        if delay is not None and isinstance(delay, datetime.timedelta):
            delay = delay.total_seconds()
        if eta is not None or delay is not None:
            eta = normalize_time(eta, delay, self.huey.utc)

        return self.task_class(args, kwargs,
                               id=kwargs.pop('id', None),
                               eta=eta,
                               retries=kwargs.pop('retries', None),
                               retry_delay=kwargs.pop('retry_delay', None),
                               retry_backoff=kwargs.pop('retry_backoff', None),
                               priority=kwargs.pop('priority', None),
                               expires=kwargs.pop('expires', None),
                               timeout=kwargs.pop('timeout', None),
                               **task_settings)


class TaskLock(object):
    """
    Utilize the Storage key/value APIs to implement simple locking. For more
    details see :py:meth:`Huey.lock_task`.
    """
    def __init__(self, huey, name, ttl=None):
        self._huey = huey
        self._name = name
        self._ttl = ttl
        self._key = '%s.lock.%s' % (self._huey.name, self._name)
        self._huey._locks.add(self._key)

    def is_locked(self):
        return self._huey.storage.has_data_for_key(self._key)
    locked = is_locked

    def __call__(self, fn):
        @wraps(fn)
        def inner(*args, **kwargs):
            with self:
                return fn(*args, **kwargs)
        return inner

    def __enter__(self):
        self.acquire()
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        self._huey.delete(self._key)

    def acquire(self):
        if not self._huey.put_if_empty(self._key, '1', self._ttl):
            raise TaskLockedException('unable to acquire lock %s' % self._name)
        return True

    def clear(self):
        return self._huey.delete(self._key)
    release = clear


class RateLimit(object):
    """
    Utilize the Storage API counter to implement fixed window rate-limit.
    """
    def __init__(self, huey, name, limit, per, retry=True):
        self._huey = huey
        self._name = name
        self._limit = limit
        self._per = per
        self._retry = retry
        self._counter_key = '%s.rl.%s' % (self._huey.name, self._name)
        self._window_key = '%s.rl.%s.w' % (self._huey.name, self._name)

    def _current_window(self, now):
        return int(now) // self._per

    def _time_until_reset(self, now):
        window_end = (self._current_window(now) + 1) * self._per
        return window_end - now

    def reset(self):
        self._huey.delete(self._window_key)
        self._huey.storage.delete_counter(self._counter_key)

    def acquire(self):
        now = time.time()
        window = self._current_window(now)

        stored = self._huey.get(self._window_key, peek=True)
        if stored != window:
            self._huey.storage.delete_counter(self._counter_key)
            self._huey.put(self._window_key, window)

        count = self._huey.storage.incr(self._counter_key)
        if count > self._limit:
            ttr = self._time_until_reset(now)
            raise RateLimitExceeded(self._name, ttr, retry=self._retry)

    def current_usage(self):
        return self._huey.storage.incr(self._counter_key, 0)

    def __call__(self, fn):
        @wraps(fn)
        def inner(*args, **kwargs):
            with self:
                return fn(*args, **kwargs)
        return inner

    def __enter__(self):
        self.acquire()

    def __exit__(self, exc_type, exc_val, exc_tb):
        pass


class group(object):
    def __init__(self, tasks):
        self.tasks = tasks

    def then(self, task, *args, **kwargs):
        return chord(self.tasks, _signature(task, args, kwargs))

    def error(self, *args, **kwargs):
        for task in self.tasks:
            task.error(*args, **kwargs)
        return self


class chord(object):
    def __init__(self, tasks, callback):
        self.tasks = tasks
        self.callback = _signature(callback)

    def then(self, task, *args, **kwargs):
        self.callback.then(task, *args, **kwargs)
        return self

    def error(self, task, *args, **kwargs):
        self.callback.error(task, *args, **kwargs)
        return self


class Result(object):
    """
    Wrapper around task result data. When a task is executed, an instance of
    ``Result`` is returned to provide access to the return value.

    To retrieve the task's result value, you can simply call the wrapper::

        @huey.task()
        def my_task(a, b):
            return a + b

        result = my_task(1, 2)

        # After a moment, when the consumer has executed the task and put
        # the result in the result storage, we can retrieve the value.
        print result()  # Prints 3

        # If you want to block until the result is ready, you can pass
        # blocking=True. We'll also specify a 4 second timeout so we don't
        # block forever if the consumer goes down:
        result2 = my_task(2, 3)
        print(result(blocking=True, timeout=4))
    """
    def __init__(self, huey, task):
        self.huey = huey
        self.task = task
        self.revoke_id = task.revoke_id
        self._result = EmptyData

    def __repr__(self):
        return '<Result: task %s>' % self.id

    @property
    def id(self):
        return self.task.id

    def __call__(self, *args, **kwargs):
        return self.get(*args, **kwargs)

    def is_ready(self):
        return self._get() is not EmptyData

    def _get(self, preserve=False):
        task_id = self.id
        if self._result is EmptyData:
            res = self.huey.get_raw(task_id, peek=preserve)

            if res is not EmptyData:
                self._result = self.huey.serializer.deserialize(res)
                return self._result
            else:
                return res
        else:
            return self._result

    def get_raw_result(self, blocking=False, timeout=None, backoff=1.15,
                       max_delay=1.0, revoke_on_timeout=False, preserve=False):
        res = self._get(preserve)
        if res is not EmptyData:
            return res
        elif not blocking:
            return

        if self.huey.storage.wait_result(self.id, timeout, backoff, max_delay):
            res = self._get(preserve)
            if res is not EmptyData:
                return res

        if revoke_on_timeout:
            self.revoke()
        raise ResultTimeout('timed out waiting for result')

    def get(self, blocking=False, timeout=None, backoff=1.15, max_delay=1.0,
            revoke_on_timeout=False, preserve=False):
        result = self.get_raw_result(blocking, timeout, backoff, max_delay,
                                     revoke_on_timeout, preserve)
        if result is not None and isinstance(result, Error):
            raise TaskException(result.metadata)
        return result

    def is_revoked(self):
        return self.huey.is_revoked(self.task, peek=True)

    def revoke(self, revoke_once=True):
        self.huey.revoke(self.task, revoke_once=revoke_once)

    def restore(self):
        return self.huey.restore(self.task)

    def reschedule(self, eta=None, delay=None, expires=None, priority=None,
                   preserve_pipeline=True):
        # Rescheduling works by revoking the currently-scheduled task (nothing
        # is done to check if the task has already run, however). Then the
        # original task's data is used to enqueue a new task with a new task ID
        # and execution_time.
        self.revoke()
        if eta is not None or delay is not None:
            eta = normalize_time(eta, delay, self.huey.utc)
        if preserve_pipeline:
            on_complete = self.task.on_complete
            on_error = self.task.on_error
        else:
            on_complete = on_error = None

        task = type(self.task)(
            self.task.args,
            self.task.kwargs,
            eta=eta,
            retries=self.task.retries,
            retry_delay=self.task.retry_delay,
            retry_backoff=self.task.retry_backoff,
            priority=priority if priority is not None else self.task.priority,
            expires=expires if expires is not None else self.task.expires,
            timeout=self.task.timeout,
            chord_config=self.task.chord_config,
            on_complete=on_complete,
            on_error=on_error,
            window_start=self.task.window_start,
            window_end=self.task.window_end,
            duration=self.task.duration,
            next_window=self.task.next_window,
            defer_reason=self.task.defer_reason,
            deferred_until=self.task.deferred_until,
            window_status=self.task.window_status,
            defer_count=self.task.defer_count,
            window_reason=self.task.window_reason)
        return self.huey.enqueue(task)

    def reset(self):
        self._result = EmptyData


class ResultGroup(object):
    def __init__(self, results):
        self._results = results

    def get(self, *args, **kwargs):
        return [result.get(*args, **kwargs) for result in self._results]
    __call__ = get

    def __getitem__(self, idx):
        return self._results[idx].get(True)
    def __iter__(self):
        return iter(self._results)
    def __len__(self):
        return len(self._results)
    def as_completed(self, backoff=1.15, max_delay=1.0):
        res = deque(self._results)
        delay = {r.id: 0. for r in res}
        while res:
            r = res.popleft()
            if delay[r.id]:
                time.sleep(delay[r.id])
            if r._get() is EmptyData:
                res.append(r)
                delay[r.id] = min((delay[r.id] or 0.1) * backoff, max_delay)
            else:
                yield r.get()


class ChordResult(object):
    def __init__(self, results, callback_result, pipeline=None):
        self.results = ResultGroup(results)
        self.callback = callback_result
        self.pipeline_results = pipeline

    def get(self, *args, **kwargs):
        return self.callback.get(*args, **kwargs)
    __call__ = get

    def reset(self):
        self.callback.reset()


dash_re = re.compile(r'(\d+)-(\d+)(?:/(\d+))?')
every_re = re.compile(r'\*\/(\d+)')


def crontab(minute='*', hour='*', day='*', month='*', day_of_week='*', strict=False):
    """
    Convert a "crontab"-style set of parameters into a test function that will
    return True when the given datetime matches the parameters set forth in
    the crontab.

    For day-of-week, 0=Sunday and 6=Saturday.

    Acceptable inputs:
    * = every distinct value
    */n = run every "n" times, i.e. hours='*/4' == 0, 4, 8, 12, 16, 20
    m-n = run every time m..n
    m,n = run on m and n

    The strict parameter will cause crontab to raise a ValueError if an input
    does not match a supported crontab input format. This provides backwards
    compatibility.
    """
    validation = (
        ('m', month, range(1, 13)),
        ('d', day, range(1, 32)),
        ('w', day_of_week, range(8)), # 0-6, but also 7 for Sunday.
        ('H', hour, range(24)),
        ('M', minute, range(60))
    )
    cron_settings = []

    for (date_str, value, acceptable) in validation:
        settings = set([])

        if isinstance(value, int):
            value = str(value)

        for piece in value.split(','):
            if piece == '*':
                settings.update(acceptable)
                continue

            if piece.isdigit():
                piece = int(piece)
                if piece not in acceptable:
                    raise ValueError('%d is not a valid input' % piece)
                elif date_str == 'w':
                    piece %= 7
                settings.add(piece)
                continue

            dash_match = dash_re.fullmatch(piece)
            if dash_match:
                lhs, rhs, step = dash_match.groups()
                lhs, rhs, step = int(lhs), int(rhs), int(step or 1)
                if lhs not in acceptable or rhs not in acceptable:
                    raise ValueError('%s is not a valid input' % piece)
                if lhs <= rhs:
                    values = list(range(lhs, rhs + 1))
                else:
                    hi = 6 if date_str == 'w' else acceptable[-1]
                    values = (list(range(lhs, hi + 1)) +
                              list(range(acceptable[0], rhs + 1)))
                values = values[::step]
                if date_str == 'w':
                    values = [v % 7 for v in values]
                settings.update(values)
                continue

            # Handle stuff like */3, */6.
            every_match = every_re.fullmatch(piece)
            if every_match:
                if date_str == 'w':
                    raise ValueError('Cannot perform this kind of matching'
                                     ' on day-of-week.')
                interval = int(every_match.groups()[0])
                settings.update(acceptable[::interval])
                continue

            # Older versions of Huey would, at this point, ignore the unmatched piece.
            if strict:
                raise ValueError('%s is not a valid input' % piece)

        if not settings:
            raise ValueError('%s matches no values' % value)
        cron_settings.append(sorted(list(settings)))

    def validate_date(timestamp):
        _, m, d, H, M, _, w, _, _ = timestamp.timetuple()

        # fix the weekday to be sunday=0
        w = (w + 1) % 7

        for (date_piece, selection) in zip((m, d, w, H, M), cron_settings):
            if date_piece not in selection:
                return False

        return True

    return validate_date


# Convenience helpers.
crontab.hourly = partial(crontab, minute='0')
crontab.daily = partial(crontab, minute='0', hour='0')


# Convenience wrappers for the various storage implementations.
class BlackHoleHuey(Huey):
    storage_class = BlackHoleStorage

class MemoryHuey(Huey):
    storage_class = MemoryStorage

class SqliteHuey(Huey):
    storage_class = SqliteStorage

class CySqliteHuey(Huey):
    storage_class = CySqliteStorage

class PostgresHuey(Huey):
    storage_class = PostgresStorage

class RedisHuey(Huey):
    storage_class = RedisStorage

class RedisExpireHuey(RedisHuey):
    storage_class = RedisExpireStorage

class PriorityRedisHuey(RedisHuey):
    storage_class = PriorityRedisStorage

class PriorityRedisExpireHuey(RedisHuey):
    storage_class = PriorityRedisExpireStorage

class FileHuey(Huey):
    storage_class = FileStorage
