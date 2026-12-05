import copy
import datetime
import inspect
import itertools
import logging
import re
import threading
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


class ActionState(object):
    """Durable state names for two-phase device actions.

    ``PREPARED`` means an intent was recorded but the command has not been
    dispatched. ``PENDING_RECONCILIATION`` means the command may have reached
    the device, but no receipt has been recorded yet. ``CONFIRMED`` means the
    receipt is durable and the action must not be sent again.
    """
    PREPARED = 'prepared'
    PENDING_RECONCILIATION = 'pending_reconciliation'
    CONFIRMED = 'confirmed'

    # Convenience aliases for callers that use different domain vocabulary.
    PENDING = PENDING_RECONCILIATION
    NEEDS_RECONCILIATION = PENDING_RECONCILIATION
    PENDING_RECONCILE = PENDING_RECONCILIATION
    PENDING_VERIFICATION = PENDING_RECONCILIATION
    PENDING_REVIEW = PENDING_RECONCILIATION
    RECONCILING = PENDING_RECONCILIATION
    PREPARE = PREPARED
    EXECUTION_CONFIRMED = CONFIRMED
    ACKNOWLEDGED = CONFIRMED
    CONFIRM = CONFIRMED

    ALL = (PREPARED, PENDING_RECONCILIATION, CONFIRMED)


ActionStatus = ActionState
TaskState = ActionState


class ActionRecord(object):
    """Serializable record for a durable, non-idempotent device action."""
    def __init__(self, action_id, task_id=None, state=ActionState.PREPARED,
                 prepared_at=None, dispatched_at=None, confirmed_at=None,
                 updated_at=None, attempts=0, receipt=None, reason=None,
                 schedule=None, task_payload=None, recovered_at=None,
                 recovery_count=0, settled=False, settled_at=None,
                 metadata=None):
        self.action_id = str(action_id) if action_id is not None else None
        self.task_id = task_id
        self.state = state
        self.prepared_at = prepared_at
        self.dispatched_at = dispatched_at
        self.confirmed_at = confirmed_at
        self.updated_at = updated_at
        self.attempts = attempts
        self.receipt = receipt
        self.reason = reason
        self.schedule = dict(schedule or {})
        self.task_payload = task_payload
        self.recovered_at = recovered_at
        self.recovery_count = recovery_count
        self.settled = settled
        self.settled_at = settled_at
        self.metadata = dict(metadata or {})

    @property
    def policy(self):
        """The persisted follow-up scheduling policy for this action."""
        return self.schedule

    @property
    def status(self):
        return self.state

    @property
    def next_check_at(self):
        return self.schedule.get('next_eta')

    @property
    def needs_reconciliation(self):
        return self.state == ActionState.PENDING_RECONCILIATION

    needs_device_query = needs_reconciliation
    should_query_device = needs_reconciliation
    awaiting_receipt = needs_reconciliation
    pending_reconciliation = needs_reconciliation

    @property
    def can_dispatch(self):
        """True only when the device action has not been handed off yet."""
        return self.state == ActionState.PREPARED

    @property
    def must_not_repeat(self):
        return self.state in (ActionState.PENDING_RECONCILIATION,
                              ActionState.CONFIRMED)

    @property
    def is_confirmed(self):
        return self.state == ActionState.CONFIRMED

    @property
    def is_prepared(self):
        return self.state == ActionState.PREPARED

    def to_dict(self):
        return {
            'action_id': self.action_id,
            'task_id': self.task_id,
            'state': self.state,
            'prepared_at': self.prepared_at,
            'dispatched_at': self.dispatched_at,
            'confirmed_at': self.confirmed_at,
            'updated_at': self.updated_at,
            'attempts': self.attempts,
            'receipt': self.receipt,
            'reason': self.reason,
            'schedule': self.schedule,
            'task_payload': self.task_payload,
            'recovered_at': self.recovered_at,
            'recovery_count': self.recovery_count,
            'settled': self.settled,
            'settled_at': self.settled_at,
            'metadata': self.metadata,
        }

    as_dict = to_dict

    @classmethod
    def from_dict(cls, data):
        schedule = data.get('schedule') or data.get('policy') or {}
        state = data.get('state') or ActionState.PREPARED
        state = {
            'pending': ActionState.PENDING_RECONCILIATION,
            'needs_reconciliation': ActionState.PENDING_RECONCILIATION,
            'pending_verification': ActionState.PENDING_RECONCILIATION,
            'pending_review': ActionState.PENDING_RECONCILIATION,
            'execution_confirmed': ActionState.CONFIRMED,
            'acknowledged': ActionState.CONFIRMED,
        }.get(state, state)
        return cls(
            data.get('action_id'),
            task_id=data.get('task_id'),
            state=state,
            prepared_at=data.get('prepared_at'),
            dispatched_at=data.get('dispatched_at'),
            confirmed_at=data.get('confirmed_at'),
            updated_at=data.get('updated_at'),
            attempts=data.get('attempts') or 0,
            receipt=data.get('receipt'),
            reason=data.get('reason'),
            schedule=schedule,
            task_payload=data.get('task_payload'),
            recovered_at=data.get('recovered_at'),
            recovery_count=data.get('recovery_count') or 0,
            settled=bool(data.get('settled')),
            settled_at=data.get('settled_at'),
            metadata=data.get('metadata'))

    def __repr__(self):
        return '<ActionRecord %s: %s task=%s>' % (
            self.action_id, self.state, self.task_id)


class ActionCheckpoint(object):
    """Small convenience wrapper around the durable action API.

    The checkpoint does not call the device itself. It makes the ordering
    explicit: ``prepare()`` before dispatch, ``begin()`` before the device
    call, and ``confirm()`` when the receipt arrives.
    """
    def __init__(self, huey, action_id=None, task=None, **options):
        self.huey = huey
        if action_id is None and task is not None:
            action_id = getattr(task, 'action_id', None) or task.id
        self.action_id = huey._action_id_from_task(action_id, task)
        self.task = task
        self.options = options

    def get(self):
        return self.huey.get_action(self.action_id)

    def prepare(self):
        return self.huey.prepare_action(
            self.action_id, self.task, **self.options)

    def begin(self, reason=None):
        options = dict(self.options)
        return self.huey.begin_action(
            self.action_id, self.task, reason=reason, **options)

    dispatch = begin

    def confirm(self, receipt=None, metadata=None):
        options = dict(self.options)
        return self.huey.confirm_action(
            self.action_id, self.task, receipt=receipt, metadata=metadata,
            **options)

    def pending(self, reason=None):
        return self.begin(reason=reason)

    @property
    def state(self):
        record = self.get()
        return record.state if record is not None else None

    def __enter__(self):
        self.prepare()
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        return False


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
        self._local = threading.local()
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

    def _action_now(self):
        return self._get_timestamp()

    def _serialize_action(self, record):
        return self.serializer.serialize(record.to_dict())

    def _deserialize_action(self, action_id, data):
        value = self.serializer.deserialize(data)
        if isinstance(value, ActionRecord):
            return value
        if isinstance(value, dict):
            record = ActionRecord.from_dict(value)
            record.action_id = str(record.action_id or action_id)
            return record
        raise ValueError('invalid action record for %s' % action_id)

    def _load_action(self, action_id):
        data = self.storage.peek_action(action_id)
        if data is EmptyData:
            return
        try:
            return self._deserialize_action(action_id, data)
        except Exception:
            logger.exception('Unable to deserialize action %s.', action_id)

    def _save_action(self, record):
        record.updated_at = self._action_now()
        self.storage.put_action(record.action_id, self._serialize_action(record))
        return record

    @staticmethod
    def _action_id_from_task(action_id, task):
        if action_id is None and task is not None:
            action_id = getattr(task, 'action_id', None) or task.id
        if action_id is None:
            raise ValueError('action_id is required')
        if isinstance(action_id, bytes):
            action_id = action_id.decode('utf8')
        return str(action_id)

    @staticmethod
    def _merge_action_policy(policy, retry_delay=None, retry_backoff=None,
                             priority=None, max_retries=None,
                             max_delay=None):
        policy = dict(policy or {})
        values = (('retry_delay', retry_delay),
                  ('retry_backoff', retry_backoff),
                  ('priority', priority),
                  ('max_retries', max_retries),
                  ('max_delay', max_delay))
        for key, value in values:
            if value is not None:
                policy[key] = value
            else:
                policy.setdefault(key, None)
        return policy

    def _current_task(self):
        return getattr(self._local, 'task', None)

    def prepare_action(self, action_id=None, task=None, schedule=None,
                       retry_delay=None, retry_backoff=None, priority=None,
                       max_retries=None, max_delay=None, receipt=None,
                       metadata=None):
        """Record the intent to perform a non-idempotent device action.

        This must be called *before* handing the command to the device. The
        record is visible to all workers using the same queue. If a record
        already exists it is returned unchanged (except for a missing task
        payload), so retries can inspect the state without re-preparing.
        """
        if task is None:
            task = self._current_task()
        action_id = self._action_id_from_task(action_id, task)
        schedule_explicit = schedule is not None or any(
            value is not None for value in (retry_delay, retry_backoff,
                                            priority, max_retries, max_delay))
        if retry_delay is None and task is not None:
            retry_delay = getattr(task, 'retry_delay', None)
        if retry_backoff is None and task is not None:
            retry_backoff = getattr(task, 'retry_backoff', None)
        if priority is None and task is not None:
            priority = getattr(task, 'priority', None)
        policy = self._merge_action_policy(
            schedule, retry_delay, retry_backoff, priority, max_retries,
            max_delay)

        task_payload = None
        task_id = None
        if task is not None:
            task_id = task.id
            task.action_id = action_id
            task.action_state = ActionState.PREPARED
            task_payload = self.serialize_task(task)

        now = self._action_now()
        record = ActionRecord(
            action_id, task_id=task_id, state=ActionState.PREPARED,
            prepared_at=now, updated_at=now, receipt=receipt,
            schedule=policy, task_payload=task_payload, metadata=metadata)
        if self.storage.put_action_if_empty(
                action_id, self._serialize_action(record)):
            return record

        existing = self._load_action(action_id)
        if existing is None:
            # Storage implementation cannot atomically create the key; fall
            # back to a normal write. This also covers custom stores whose
            # put_if_empty() is a no-op.
            return self._save_action(record)

        changed = False
        if task_id and not existing.task_id:
            existing.task_id = task_id
            changed = True
        if task is not None:
            task.action_state = existing.state
            if existing.task_payload is None:
                existing.task_payload = self.serialize_task(task)
                changed = True
        if metadata:
            existing.metadata.update(metadata)
            changed = True
        if schedule_explicit:
            existing.schedule.update(policy)
            changed = True
        if changed:
            return self._save_action(existing)
        return existing

    def begin_action(self, action_id=None, task=None, reason=None, **kwargs):
        """Mark an action as handed off, *before* sending it to the device.

        Moving to ``PENDING_RECONCILIATION`` before the device call closes the
        crash window where the device may have started but no receipt is
        available. On retry this state tells the handler to query the device
        instead of sending the command again.
        """
        record = self.prepare_action(action_id, task, **kwargs)
        if record.state != ActionState.PREPARED:
            if task is not None:
                task.action_state = record.state
            return record

        now = self._action_now()
        record.state = ActionState.PENDING_RECONCILIATION
        record.attempts += 1
        record.dispatched_at = now
        if reason is not None:
            record.reason = reason
        policy = record.schedule
        delay = policy.get('retry_delay') or 0
        backoff = policy.get('retry_backoff') or 0
        if delay and backoff and record.attempts > 1:
            delay = delay * (backoff ** min(record.attempts - 1, 10))
        max_delay = policy.get('max_delay')
        if max_delay is not None and delay > max_delay:
            delay = max_delay
        policy['next_delay'] = delay
        policy['next_eta'] = (now + datetime.timedelta(seconds=delay)
                              if delay else None)
        if task is not None:
            task.action_state = record.state
            record.task_payload = self.serialize_task(task)
        return self._save_action(record)

    def mark_action_dispatched(self, action_id=None, task=None, reason=None,
                               **kwargs):
        return self.begin_action(action_id, task, reason=reason, **kwargs)

    def mark_action_pending(self, action_id=None, task=None, reason=None,
                            **kwargs):
        return self.begin_action(action_id, task, reason=reason, **kwargs)

    def confirm_action(self, action_id=None, task=None, receipt=None,
                       metadata=None, **kwargs):
        """Persist the device receipt and make the action non-repeatable."""
        if task is not None and receipt is None and not isinstance(task, Task):
            # Allow confirm_action(action_id, receipt) shorthand.
            task, receipt = None, task
        if task is None:
            task = self._current_task()
        if action_id is None and task is not None:
            action_id = getattr(task, 'action_id', None) or task.id
        action_id = self._action_id_from_task(action_id, task)
        record = self._load_action(action_id)
        if record is None:
            record = self.prepare_action(action_id, task, receipt=receipt,
                                         **kwargs)

        now = self._action_now()
        changed = False
        if record.state != ActionState.CONFIRMED:
            record.state = ActionState.CONFIRMED
            record.confirmed_at = now
            changed = True
        if receipt is not None and record.receipt != receipt:
            record.receipt = receipt
            changed = True
        record.schedule['next_delay'] = 0
        record.schedule['next_eta'] = None
        if metadata:
            record.metadata.update(metadata)
            changed = True
        if task is not None:
            task.action_id = action_id
            task.action_state = ActionState.CONFIRMED
            payload = self.serialize_task(task)
            if payload != record.task_payload:
                record.task_payload = payload
                changed = True
        if changed or record.confirmed_at is None:
            return self._save_action(record)
        return record

    ack_action = confirm_action
    mark_action_confirmed = confirm_action

    def get_action(self, action_id, peek=True):
        if not peek:
            data = self.storage.pop_action(action_id)
            if data is EmptyData:
                return
            return self._deserialize_action(action_id, data)
        return self._load_action(action_id)

    def action_state(self, action_id):
        record = self.get_action(action_id)
        return record.state if record is not None else None

    action_status = action_state

    def needs_reconciliation(self, action_id):
        record = self.get_action(action_id)
        return bool(record and record.needs_reconciliation)

    should_query_device = needs_reconciliation

    def settle_action(self, action_id, result=None, metadata=None):
        record = self._load_action(action_id)
        if record is None:
            return
        record.settled = True
        record.settled_at = self._action_now()
        if result is not None:
            record.metadata['result'] = result
        if metadata:
            record.metadata.update(metadata)
        return self._save_action(record)

    complete_action = settle_action

    def _settle_task_action(self, task):
        action_id = getattr(task, 'action_id', None)
        if action_id:
            self.settle_action(action_id)

    def actions(self, state=None, include_settled=False, limit=None):
        states = None
        if state is not None:
            states = (state,) if isinstance(state, str) else tuple(state)
        records = []
        for action_id, data in self.storage.action_items(limit=None):
            try:
                record = self._deserialize_action(action_id, data)
            except Exception:
                logger.exception('Unable to deserialize action %s.', action_id)
                continue
            if states is not None and record.state not in states:
                continue
            if not include_settled and record.settled:
                continue
            records.append(record)
        records.sort(key=lambda r: (r.updated_at or r.prepared_at or '',
                                    r.action_id))
        if limit:
            records = records[:limit]
        return records

    action_records = actions
    action_items = actions

    def pending_actions(self, include_prepared=True, limit=None):
        states = [ActionState.PENDING_RECONCILIATION]
        if include_prepared:
            states.append(ActionState.PREPARED)
        return self.actions(state=states, limit=limit)

    def confirmed_actions(self, limit=None):
        return self.actions(state=ActionState.CONFIRMED, limit=limit)

    def delete_action(self, action_id):
        return self.storage.delete_action(action_id)

    def flush_actions(self):
        return self.storage.flush_actions()

    def _existing_task_ids(self):
        task_ids = set()
        for task in self.pending():
            task_ids.add(task.id)
        for task in self.scheduled():
            task_ids.add(task.id)
        return task_ids

    def _action_recovery_delay(self, record):
        if record.state != ActionState.PENDING_RECONCILIATION:
            return 0
        next_eta = record.next_check_at
        if next_eta is not None:
            now = self._action_now()
            delay = (next_eta - now).total_seconds()
            return max(delay, 0)
        return 0

    def recover_actions(self, requeue=True, states=None, force=False):
        """Recover durable action records after a consumer restart.

        Records written before dispatch (``PREPARED``), records written after
        dispatch but before receipt (``PENDING_RECONCILIATION``), and records
        written after receipt (``CONFIRMED``) are all returned. When the
        original task payload was stored, it is re-enqueued (or scheduled
        according to the persisted policy) and marked as recovered so another
        worker can finish the business step without repeating the device action.
        """
        if states is not None:
            states = (states,) if isinstance(states, str) else tuple(states)
        records = [r for r in self.actions()
                   if states is None or r.state in states]
        if not requeue:
            return records

        existing_ids = self._existing_task_ids()
        for record in records:
            if record.settled or not record.task_payload:
                continue
            if record.recovered_at is not None and not force:
                continue
            try:
                task = self.deserialize_task(record.task_payload)
            except Exception:
                logger.exception('Unable to deserialize task for action %s.',
                                 record.action_id)
                continue

            task.action_id = record.action_id
            task.action_state = record.state
            policy = record.schedule
            if task.priority is None and policy.get('priority') is not None:
                task.priority = policy['priority']
            if policy.get('retry_delay') is not None:
                task.retry_delay = policy['retry_delay']
            if policy.get('retry_backoff') is not None:
                task.retry_backoff = policy['retry_backoff']
            if task.retries == 0 and policy.get('max_retries'):
                task.retries = policy['max_retries']
            if task.id in existing_ids:
                record.recovered_at = self._action_now()
                record.recovery_count += 1
            else:
                delay = self._action_recovery_delay(record)
                if delay:
                    task.eta = self._action_now() + datetime.timedelta(
                        seconds=delay)
                    self.add_schedule(task)
                else:
                    self.enqueue(task)
                existing_ids.add(task.id)
                record.recovered_at = self._action_now()
                record.recovery_count += 1
            self._save_action(record)
        return records

    def action(self, action_id=None, task=None, **options):
        return ActionCheckpoint(self, action_id, task, **options)

    action_checkpoint = action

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
            self._emit(S.SIGNAL_EXPIRED, task)
            self._abort_chord_member(task, SKIPPED)
        else:
            logger.info('Executing %s', task)
            self._emit(S.SIGNAL_EXECUTING, task)
            return self._execute(task, timestamp)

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
            previous_task = getattr(self._local, 'task', None)
            self._local.task = task
            try:
                with self._timeout_context(task):
                    task_value = task.execute()
            finally:
                self._local.task = previous_task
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
            self._settle_task_action(task)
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
        prefix = self.storage.action_prefix
        return {key: value for key, value in self.storage.result_items().items()
                if not key.startswith(prefix)}

    def result_count(self):
        return max(0, self.storage.result_store_size() -
                   len(self.storage.action_items()))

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
    default_expires = None
    default_priority = None
    default_retries = 0
    default_retry_delay = 0
    default_retry_backoff = 0
    default_timeout = None

    def __init__(self, args=None, kwargs=None, id=None, eta=None, retries=None,
                 retry_delay=None, priority=None, expires=None,
                 on_complete=None, on_error=None, expires_resolved=None,
                 timeout=None, chord_config=None, retry_backoff=None,
                 action_id=None, action_state=None):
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
        self.action_id = action_id
        self.action_state = action_state
        self._deadline = None

        self.on_complete = on_complete
        self.on_error = on_error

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
        if self.action_id:
            rep += ' action=%s (%s)' % (self.action_id, self.action_state)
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
        self.settings = settings
        if task_base is not None:
            self.task_base = task_base

        # Dynamically create task class and register with Huey instance.
        self.task_class = self.create_task(func, context, name, **settings)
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
                 retry_backoff=None, expires=None, timeout=None, id=None):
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
            timeout=timeout)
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
                               timeout=kwargs.pop('timeout', None))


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
            action_id=self.task.action_id,
            action_state=self.task.action_state)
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
