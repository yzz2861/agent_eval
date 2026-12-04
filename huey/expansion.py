"""
Persistent expansion plans for periodic tasks.

A periodic task frequently fans out into one derived job per element of a
mutable collection -- for instance a daily task that generates one work order
for every park/campus in a configuration list.  The collection can change while
the fan-out is in progress, and the scheduler may re-trigger the same slot after
a restart.  Recomputing the expansion from the live collection therefore makes
the number of derived tasks drift and can duplicate or omit entries.

An :class:`ExpansionPlan` makes one trigger's expansion explicit and durable.
For each trigger (identified by the periodic task name and a schedule slot such
as the firing day) it persists:

* the configuration identity (``config_id`` supplied by the caller, plus a
  deterministic fingerprint of the frozen expansion input);
* the frozen set of expansion items, in dispatch order; and
* the ownership of every derived task (item key -> task id and confirmation
  timestamp).

Dispatch walks the frozen set only.  Items with a confirmed ownership record
are reported as duplicates and are never enqueued twice; missing items are
enqueued and their ownership is persisted before the loop proceeds, so a crash
after the first confirmation can be followed by a resume/redispatch that only
补发 (re-dispatches) the still-missing frozen items.

The plan state is stored through the configured Huey storage using the regular
key/value API, so it works with Memory, Sqlite, File and Redis backends.
"""

import datetime
import hashlib
import json
import logging
import pickle

from collections import namedtuple

from huey.exceptions import ConfigurationError
from huey.exceptions import ExpansionPlanNotFound
from huey.utils import utcnow


logger = logging.getLogger('huey')

SCHEMA_VERSION = 1

# Plan lifecycle status.
STATUS_PENDING = 'pending'      # Frozen, but not every item is confirmed.
STATUS_COMPLETE = 'complete'    # Every frozen item has a confirmed task.

# Per-item ownership status.
ITEM_DISPATCHED = 'dispatched'

# Audit event types recorded on the plan.
EVENT_FROZEN = 'frozen'
EVENT_DISPATCHED = 'dispatched'
EVENT_DUPLICATE = 'duplicate'
EVENT_RESUMED = 'resumed'
EVENT_CONFIG_CHANGED = 'config_changed'
EVENT_SUMMARY = 'dispatch_summary'
EVENT_ERROR = 'dispatch_error'

# The audit trail is kept bounded; membership itself is authoritative.
MAX_EVENTS = 200

PLAN_KEY_TEMPLATE = 'expansion-plan:%(huey_name)s:%(plan_name)s:%(trigger)s'
TASK_ID_TEMPLATE = 'ep:%(plan_name)s:%(trigger)s:%(item_key)s'


DispatchedItem = namedtuple('DispatchedItem', ('key', 'task_id', 'task'))
DuplicateItem = namedtuple('DuplicateItem', ('key', 'task_id'))
DispatchError = namedtuple('DispatchError', ('key', 'error'))
ExpansionItem = namedtuple('ExpansionItem', ('key', 'data'))


def now_iso():
    return utcnow().isoformat(timespec='seconds') + 'Z'


def trigger_key_for(timestamp=None, period='day'):
    """
    Build the stable trigger identity for a periodic firing.

    ``period`` selects the schedule slot granularity: ``'day'`` (default,
    suitable for daily tasks), ``'hour'``, ``'minute'`` or ``'second'``.  A
    ``datetime`` is formatted in UTC (Huey's default clock).  Strings are
    returned verbatim so callers can supply their own business key.
    """
    if timestamp is None:
        timestamp = utcnow()
    if isinstance(timestamp, str):
        return timestamp
    formats = {
        'day': '%Y-%m-%d',
        'hour': '%Y-%m-%d-%H',
        'minute': '%Y-%m-%d-%H-%M',
        'second': '%Y-%m-%d-%H-%M-%S',
    }
    fmt = formats.get(period)
    if fmt is None:
        return timestamp.isoformat()
    return timestamp.strftime(fmt)


def plan_storage_key(huey_name, plan_name, trigger):
    return PLAN_KEY_TEMPLATE % {
        'huey_name': str(huey_name),
        'plan_name': str(plan_name),
        'trigger': str(trigger),
    }


def fingerprint_payload(payload):
    """Return a stable ``sha256:`` fingerprint for a JSON/pickle-able value."""
    try:
        blob = json.dumps(payload, sort_keys=True, ensure_ascii=False,
                          default=_json_default).encode('utf-8')
    except (TypeError, ValueError):
        blob = pickle.dumps(payload)
    return 'sha256:%s' % hashlib.sha256(blob).hexdigest()


def _json_default(value):
    if isinstance(value, (datetime.datetime, datetime.date, datetime.time)):
        return value.isoformat()
    if isinstance(value, bytes):
        return value.hex()
    return str(value)


class ExpansionDispatchResult(object):
    """
    Outcome of an :meth:`ExpansionPlan.dispatch` / :meth:`ExpansionPlan.resume`
    call.  The three lists make the duplicate determination explicit:

    * ``dispatched`` -- items for which a new derived task was enqueued;
    * ``duplicates`` -- frozen items already confirmed by a previous run;
    * ``errors`` -- items whose task could not be built or enqueued.
    """
    def __init__(self, plan):
        self.plan = plan
        self.dispatched = []
        self.duplicates = []
        self.errors = []

    def add_dispatched(self, key, task_id, task):
        self.dispatched.append(DispatchedItem(key, task_id, task))

    def add_duplicate(self, key, task_id):
        self.duplicates.append(DuplicateItem(key, task_id))

    def add_error(self, key, error):
        self.errors.append(DispatchError(key, error))

    @property
    def dispatched_keys(self):
        return [item.key for item in self.dispatched]

    @property
    def duplicate_keys(self):
        return [item.key for item in self.duplicates]

    @property
    def error_keys(self):
        return [item.key for item in self.errors]

    @property
    def all_confirmed(self):
        """True when every frozen item is now owned by a confirmed task."""
        return (not self.errors and
                len(self.dispatched) + len(self.duplicates) ==
                len(self.plan.items))

    def as_dict(self):
        return {
            'plan': self.plan.name,
            'trigger': self.plan.trigger,
            'dispatched': self.dispatched_keys,
            'duplicates': [{'key': d.key, 'task_id': d.task_id}
                            for d in self.duplicates],
            'errors': [{'key': e.key, 'error': repr(e.error)}
                       for e in self.errors],
        }

    def __repr__(self):
        return ('<ExpansionDispatchResult %s/%s dispatched=%s duplicates=%s '
                'errors=%s>' % (
                    self.plan.name, self.plan.trigger,
                    self.dispatched_keys, self.duplicate_keys,
                    self.error_keys))


class ExpansionPlan(object):
    """
    A durable, idempotent expansion plan for one periodic trigger.

    Create a plan for the current firing with the live collection; the
    collection is frozen immediately.  Later opens of the same ``name`` and
    ``trigger`` (after a restart or for an explicit 补发) load the frozen
    snapshot and never re-freeze from the current configuration.

    :param huey: the :class:`~huey.api.Huey` instance whose storage and task
        registry will be used.
    :param str name: stable plan name, conventionally the periodic task name.
    :param trigger: trigger identity (schedule slot).  Defaults to the current
        UTC day when ``period='day'``.
    :param items: the expansion collection for the first creation.  Each
        element is a dict, an :class:`ExpansionItem`, a scalar, or any object
        carrying a stable key.  Ignored (with a drift note) when the trigger
        already has a persisted plan.
    :param config_id: identity of the configuration used for this trigger
        (version number, config path/hash, etc.).
    :param item_key: optional callable ``(item) -> str`` returning the stable
        ownership key for an item.  When omitted, common key fields are
        detected (``key``/``id``/``park_id``/``name``) and the positional
        index is used as a fallback.
    :param task: a :class:`~huey.api.TaskWrapper` (``@huey.task()`` decorated
        function) used to build one derived task per item via ``task.s(item)``.
    :param build_task: optional callable ``(item, plan) -> Task`` giving full
        control over derived-task arguments and ids.
    :param bool deterministic_ids: assign derived tasks stable ids derived
        from ``(name, trigger, item key)``.  Defaults to ``True`` so ownership
        and duplicate decisions are traceable.  Pass ``False`` to keep
        Huey's random task ids.
    :param str period: granularity used when deriving ``trigger`` from the
        current time.
    """

    result_class = ExpansionDispatchResult

    def __init__(self, huey, name, trigger=None, items=None, config_id=None,
                 item_key=None, task=None, build_task=None,
                 deterministic_ids=True, period='day'):
        self.huey = huey
        self.name = str(name)
        self.period = period
        self.trigger = (str(trigger) if trigger is not None
                        else trigger_key_for(period=period))
        self.key = plan_storage_key(huey.name, self.name, self.trigger)
        self.item_key_fn = item_key
        self.task = task
        self.build_task_fn = build_task
        self.deterministic_ids = deterministic_ids

        # Set when a persisted plan was found and the caller supplied a
        # config_id that differs from the frozen identity.
        self.config_changed = False
        # True when this instance loaded an existing persisted plan.
        self.existed = False

        record = huey.get(self.key, peek=True)
        if record is not None:
            self.existed = True
            self.record = self._normalize_record(record)
            if items is not None and config_id is not None and \
                    self.record.get('config_id') not in (None, config_id):
                self.config_changed = True
                self._add_event(EVENT_CONFIG_CHANGED,
                                requested_config_id=config_id,
                                frozen_config_id=self.record.get('config_id'))
                self._save()
        elif items is None:
            raise ExpansionPlanNotFound(
                'No expansion plan %r for trigger %r (key %s)' % (
                    self.name, self.trigger, self.key))
        else:
            self.record = self._build_record(items, config_id)
            # Atomically claim the trigger.  A losing creator loads the
            # winner's frozen snapshot instead of overwriting it.
            claimed = huey.put_if_empty(self.key, self.record)
            if not claimed:
                existing = huey.get(self.key, peek=True)
                if existing is not None:
                    self.record = self._normalize_record(existing)
                    self.existed = True
                    if config_id is not None and \
                            self.record.get('config_id') not in (None, config_id):
                        self.config_changed = True

    # -- construction / persistence -------------------------------------

    @classmethod
    def create(cls, huey, name, items, trigger=None, config_id=None,
               item_key=None, task=None, build_task=None,
               deterministic_ids=True, period='day'):
        """Create (or reopen) the plan for ``name``/``trigger`` and freeze
        ``items`` on first creation."""
        return cls(huey, name, trigger=trigger, items=items,
                   config_id=config_id, item_key=item_key, task=task,
                   build_task=build_task,
                   deterministic_ids=deterministic_ids, period=period)

    @classmethod
    def load(cls, huey, name, trigger=None, period='day', task=None,
             build_task=None, item_key=None, deterministic_ids=True):
        """Load an existing plan, or return ``None`` when no plan exists."""
        try:
            return cls(huey, name, trigger=trigger, items=None,
                       item_key=item_key, task=task, build_task=build_task,
                       deterministic_ids=deterministic_ids, period=period)
        except ExpansionPlanNotFound:
            return None

    def _normalize_record(self, record):
        if not isinstance(record, dict):
            raise ConfigurationError(
                'Expansion plan record at %s is not a mapping: %r' %
                (self.key, type(record)))
        record.setdefault('version', SCHEMA_VERSION)
        record.setdefault('name', self.name)
        record.setdefault('trigger', self.trigger)
        record.setdefault('config_id', None)
        record.setdefault('config_fingerprint', None)
        record.setdefault('status', STATUS_PENDING)
        record.setdefault('items', [])
        record.setdefault('members', {})
        record.setdefault('events', [])
        return record

    def _build_record(self, items, config_id):
        entries = []
        seen = set()
        for index, raw_item in enumerate(items):
            key = self._resolve_item_key(raw_item, index)
            if key in seen:
                raise ConfigurationError(
                    'Duplicate expansion item key %r in plan %r/%s' %
                    (key, self.name, self.trigger))
            seen.add(key)
            data = raw_item.data if isinstance(raw_item, ExpansionItem) \
                else raw_item
            entries.append({'key': key, 'data': data})

        fingerprint = fingerprint_payload({
            'config_id': config_id,
            'items': [entry['data'] for entry in entries],
        })
        timestamp = now_iso()
        record = {
            'version': SCHEMA_VERSION,
            'name': self.name,
            'trigger': self.trigger,
            'config_id': config_id,
            'config_fingerprint': fingerprint,
            'created_at': timestamp,
            'updated_at': timestamp,
            'status': STATUS_PENDING,
            'items': entries,
            'members': {},
            'events': [self._event(EVENT_FROZEN,
                                   item_count=len(entries),
                                   config_id=config_id,
                                   config_fingerprint=fingerprint)],
        }
        return record

    def _save(self):
        self.record['updated_at'] = now_iso()
        self.huey.put(self.key, self.record)

    def _event(self, event_type, key=None, **fields):
        event = {'at': now_iso(), 'event': event_type}
        if key is not None:
            event['key'] = key
        event.update(fields)
        return event

    def _add_event(self, event_type, key=None, **fields):
        events = self.record.setdefault('events', [])
        events.append(self._event(event_type, key=key, **fields))
        if len(events) > MAX_EVENTS:
            del events[:len(events) - MAX_EVENTS]

    # -- introspection --------------------------------------------------

    @property
    def config_id(self):
        """Configuration identity frozen for this trigger."""
        return self.record.get('config_id')

    @property
    def config_fingerprint(self):
        """Fingerprint of the frozen configuration/items snapshot."""
        return self.record.get('config_fingerprint')

    @property
    def status(self):
        return self.record.get('status', STATUS_PENDING)

    @property
    def items(self):
        """The frozen expansion items as ``({'key': ..., 'data': ...}, ...)``."""
        return tuple(self.record.get('items', ()))

    @property
    def frozen_items(self):
        return self.items

    @property
    def item_keys(self):
        return [entry['key'] for entry in self.record.get('items', [])]

    @property
    def members(self):
        """Mapping of frozen item key -> ownership record."""
        return self.record.get('members', {})

    @property
    def events(self):
        return tuple(self.record.get('events', ()))

    def ownership(self, key):
        """Return the persisted ownership record for ``key`` or ``None``."""
        return self.members.get(str(key))

    def duplicate_member(self, key):
        """Return the confirmed ownership record when ``key`` is a duplicate."""
        member = self.ownership(key)
        if member is not None and member.get('status') == ITEM_DISPATCHED \
                and member.get('task_id'):
            return member
        return None

    def is_duplicate(self, key):
        """Explicit duplicate determination for a frozen item key."""
        return self.duplicate_member(key) is not None

    def idempotency_key_for(self, key):
        return '%s:%s:%s' % (self.name, self.trigger, str(key))

    def task_id_for(self, key):
        return TASK_ID_TEMPLATE % {
            'plan_name': self.name,
            'trigger': self.trigger,
            'item_key': str(key),
        }

    def as_dict(self):
        """Return a copy of the persisted plan record."""
        return json.loads(json.dumps(self.record, default=str,
                                     ensure_ascii=False))

    # -- dispatch / 补发 ------------------------------------------------

    def _resolve_item_key(self, item, index):
        if self.item_key_fn is not None:
            return str(self.item_key_fn(item))
        if isinstance(item, ExpansionItem):
            return str(item.key)
        if isinstance(item, dict):
            for field in ('key', 'id', 'park_id', 'campus_id', 'name'):
                if field in item and item[field] is not None:
                    return str(item[field])
            return str(index)
        if isinstance(item, (str, int, float, bool)) or item is None:
            return str(item)
        for attr in ('key', 'id', 'park_id', 'campus_id'):
            value = getattr(item, attr, None)
            if value is not None:
                return str(value)
        return str(index)

    def _build_task(self, entry):
        item = entry['data']
        key = entry['key']
        if self.build_task_fn is not None:
            task = self.build_task_fn(item, self)
        elif self.task is not None:
            task = self.task.s(item)
        else:
            raise ConfigurationError(
                'ExpansionPlan %r requires ``task`` (a TaskWrapper) or '
                '``build_task`` callable.' % self.name)

        # Imported lazily to avoid an import cycle with huey.api.
        from huey.api import Task
        if not isinstance(task, Task):
            raise ConfigurationError(
                'ExpansionPlan task builder for item %r must return a Huey '
                'Task instance (use ``task_wrapper.s(...)``), got %r' %
                (key, type(task)))

        if self.deterministic_ids:
            task.id = self.task_id_for(key)
            task.revoke_id = 'r:%s' % task.id
        return task

    @staticmethod
    def _is_confirmed(member):
        return bool(member and member.get('status') == ITEM_DISPATCHED
                    and member.get('task_id'))

    def dispatch(self, only=None, stop_after=None, on_confirmed=None,
                 raise_on_error=True):
        """
        Dispatch every not-yet-confirmed item in the **frozen** set.

        Already-confirmed items are counted as duplicates and skipped.  After
        each successful enqueue the ownership record is persisted, so an
        interruption (or an ``on_confirmed`` failure) leaves a precise recovery
        point.

        :param only: optional iterable of item keys to dispatch (others are
            ignored).
        :param stop_after: stop after dispatching this many new items; useful
            to model/interrupt a fault right after the Nth confirmation.
        :param on_confirmed: optional ``callable(plan, key, member, task)``
            invoked after an item's ownership is durable.  Exceptions propagate
            after the confirmation has been saved.
        :param bool raise_on_error: when ``False``, enqueue/build errors are
            collected on the result instead of propagated.
        :returns: :class:`ExpansionDispatchResult`.
        """
        result = self.result_class(self)
        only_keys = None if only is None else {str(key) for key in only}
        new_dispatches = 0

        for entry in self.record['items']:
            key = entry['key']
            if only_keys is not None and key not in only_keys:
                continue

            member = self.record['members'].get(key)
            if self._is_confirmed(member):
                result.add_duplicate(key, member['task_id'])
                logger.info('Expansion plan %s/%s: item %s already '
                            'dispatched as %s; skipping duplicate.',
                            self.name, self.trigger, key, member['task_id'])
                continue

            try:
                task = self._build_task(entry)
                self.huey.enqueue(task)
            except Exception as exc:
                logger.exception('Expansion plan %s/%s: failed to dispatch '
                                 'item %s.', self.name, self.trigger, key)
                result.add_error(key, exc)
                self._add_event(EVENT_ERROR, key=key, error=repr(exc))
                self._save()
                if raise_on_error:
                    raise
                continue

            member = {
                'task_id': task.id,
                'status': ITEM_DISPATCHED,
                'dispatched_at': now_iso(),
                'attempts': int(member.get('attempts', 0)) + 1
                             if member else 1,
            }
            self.record['members'][key] = member
            self._add_event(EVENT_DISPATCHED, key=key, task_id=task.id)
            # Confirmation is durable before any further item is processed.
            self._save()
            result.add_dispatched(key, task.id, task)
            new_dispatches += 1
            logger.info('Expansion plan %s/%s: dispatched item %s -> task %s',
                        self.name, self.trigger, key, task.id)

            if on_confirmed is not None:
                on_confirmed(self, key, member, task)

            if stop_after is not None and new_dispatches >= stop_after:
                break

        all_confirmed = all(
            self._is_confirmed(self.record['members'].get(entry['key']))
            for entry in self.record['items'])
        self.record['status'] = STATUS_COMPLETE if all_confirmed \
            else STATUS_PENDING
        self._add_event(EVENT_SUMMARY,
                        dispatched=result.dispatched_keys,
                        duplicates=result.duplicate_keys,
                        errors=result.error_keys)
        self._save()
        return result

    # ``resume`` and ``redispatch`` are the explicit 补发 entry points;
    # both continue from the persisted frozen plan with duplicate detection.
    def resume(self, **dispatch_kwargs):
        """Continue a interrupted plan, dispatching only missing items."""
        self._add_event(EVENT_RESUMED)
        self._save()
        return self.dispatch(**dispatch_kwargs)

    def redispatch(self, **dispatch_kwargs):
        """Re-run dispatch against the frozen plan (idempotent 补发)."""
        return self.dispatch(**dispatch_kwargs)

    def __repr__(self):
        return ('<ExpansionPlan %s trigger=%s status=%s items=%d '
                'confirmed=%d>' % (
                    self.name, self.trigger, self.status,
                    len(self.record.get('items', [])),
                    len(self.members)))


# Descriptive alias for callers that prefer the feature's full name.
PeriodicExpansionPlan = ExpansionPlan


def resume_expansion(huey, name, trigger=None, period='day',
                     task=None, build_task=None, item_key=None,
                     deterministic_ids=True, **dispatch_kwargs):
    """
    Load the persisted plan for ``name``/``trigger`` and dispatch its missing
    frozen items.  Raises :class:`ExpansionPlanNotFound` when no plan exists.
    ``task``/``build_task`` (the registered derived-task wrapper or a builder)
    must be supplied on recovery, as task code is not persisted in the plan.
    """
    plan = ExpansionPlan.load(
        huey, name, trigger=trigger, period=period, task=task,
        build_task=build_task, item_key=item_key,
        deterministic_ids=deterministic_ids)
    if plan is None:
        raise ExpansionPlanNotFound(
            'Cannot resume expansion plan %r for trigger %r: no persisted '
            'plan found.' % (name, trigger))
    return plan.resume(**dispatch_kwargs)


def redispatch_expansion(huey, name, trigger=None, period='day',
                         task=None, build_task=None, item_key=None,
                         deterministic_ids=True, **dispatch_kwargs):
    """Alias for :func:`resume_expansion` with 补发 wording."""
    return resume_expansion(huey, name, trigger=trigger, period=period,
                           task=task, build_task=build_task,
                           item_key=item_key,
                           deterministic_ids=deterministic_ids,
                           **dispatch_kwargs)
