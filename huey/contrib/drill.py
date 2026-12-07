"""
Live-drill ("现场演练") support for Huey.

This module lets an operator reconstruct an independent, read-only view of a
Huey queue from the most recent batch of storage changes, in order to decide
which messages may be safely re-dispatched after an incident.

It provides:

* ``DrillJournal`` -- an ordered log of storage events (enqueue, schedule,
  dequeue and result-received), each associated with the task it affects.
* ``DrillStorage`` -- a storage proxy that records those events into a
  journal while delegating all operations to a real storage backend.
* ``DrillRecorder`` -- bundles the proxy and journal and captures snapshots
  of the underlying storage.
* ``DrillView`` -- a read-only reconstruction of queue state, built purely
  from a snapshot. Tasks that were dequeued but never settled are reported
  as "in-flight" (execution status unknown); they are never automatically
  declared "not executed". Items found in storage that pre-date the journal
  are flagged explicitly as history gaps.
"""

import time
from collections import namedtuple

from huey.serializer import Serializer


# Recorded storage event types.
ENQUEUE = 'enqueue'
SCHEDULE = 'schedule'
DEQUEUE = 'dequeue'
RESULT = 'result'

EVENT_TYPES = frozenset((ENQUEUE, SCHEDULE, DEQUEUE, RESULT))

# Task states derived by the drill view.
STATE_PENDING = 'pending'          # Enqueued and still sitting in the queue.
STATE_SCHEDULED = 'scheduled'      # Waiting in the schedule for its ETA.
STATE_IN_FLIGHT = 'in-flight'      # Dequeued but never settled.
STATE_SETTLED = 'settled'          # A result was stored for the task.
STATE_LOST = 'lost'                # Enqueued (per journal) but no longer in
                                   # storage and never dequeued.
STATE_HISTORY_GAP = 'history-gap'  # Present in storage but the journal has
                                   # no events for it (pre-snapshot history).


class StorageEvent(namedtuple('_StorageEvent', (
        'seq', 'timestamp', 'event', 'task_id', 'detail'))):
    """
    A single recorded storage event.

    * ``seq`` -- monotonically increasing sequence number, defines ordering.
    * ``timestamp`` -- wall-clock time the event was recorded.
    * ``event`` -- one of ``enqueue``, ``schedule``, ``dequeue``, ``result``.
    * ``task_id`` -- the task the event belongs to (may be ``None`` if the
      message could not be deserialized).
    * ``detail`` -- optional extra information (e.g. the schedule ETA).
    """
    __slots__ = ()


class DrillJournal(object):
    """
    Ordered record of storage events and their task associations.

    The journal only ever appends; snapshots of it are immutable tuples.
    """

    def __init__(self):
        self._events = []
        self._seq = 0

    def record(self, event, task_id=None, detail=None):
        if event not in EVENT_TYPES:
            raise ValueError('unknown event type: %r' % (event,))
        self._seq += 1
        entry = StorageEvent(self._seq, time.time(), event, task_id, detail)
        self._events.append(entry)
        return entry

    @property
    def events(self):
        return tuple(self._events)

    def __len__(self):
        return len(self._events)


def default_task_id_extractor(serializer=None):
    """
    Build an extractor mapping a serialized Huey message to its task id.
    Returns ``None`` for payloads that are not deserializable messages.
    """
    serializer = serializer or Serializer()

    def extract(data):
        try:
            message = serializer.deserialize(data)
        except Exception:
            return None
        return getattr(message, 'id', None)

    return extract


class DrillStorage(object):
    """
    Storage proxy that journals storage mutations while delegating every
    operation to a wrapped storage backend.

    Recorded events:

    * ``enqueue`` -- a message was added to the queue.
    * ``schedule`` -- a message was added to the schedule.
    * ``dequeue`` -- a message was taken off the queue by a consumer.
    * ``result`` -- a task result was stored (task settled).
    """

    def __init__(self, storage, journal, task_id_extractor=None):
        self._storage = storage
        self._journal = journal
        self._extract = task_id_extractor or default_task_id_extractor()
        self.name = storage.name

    def __getattr__(self, name):
        # Delegate everything not explicitly overridden to the wrapped
        # storage (including BaseStorage convenience methods). Only called
        # when normal attribute lookup fails, so the intercepted methods
        # below always take precedence.
        return getattr(self._storage, name)

    @property
    def wrapped(self):
        return self._storage

    def enqueue(self, data, priority=None):
        self._storage.enqueue(data, priority)
        self._journal.record(ENQUEUE, self._extract(data))

    def dequeue(self):
        data = self._storage.dequeue()
        if data is not None:
            self._journal.record(DEQUEUE, self._extract(data))
        return data

    def add_to_schedule(self, data, ts):
        self._storage.add_to_schedule(data, ts)
        self._journal.record(SCHEDULE, self._extract(data), detail=ts)

    def put_data(self, key, value, is_result=False):
        self._storage.put_data(key, value, is_result)
        if is_result:
            # Result keys are task ids unless the application customized
            # its Result objects; the association is recorded as-is.
            self._journal.record(RESULT, key)


class DrillSnapshot(namedtuple('_DrillSnapshot', (
        'taken_at', 'events', 'enqueued', 'scheduled', 'results'))):
    """
    Immutable capture of the journal plus storage contents at a point in
    time.

    * ``taken_at`` -- wall-clock time of the snapshot.
    * ``events`` -- tuple of ``StorageEvent`` recorded so far.
    * ``enqueued`` -- tuple of task ids currently in the queue.
    * ``scheduled`` -- tuple of task ids currently in the schedule.
    * ``results`` -- tuple of task ids currently in the result store.
    """
    __slots__ = ()


class DrillRecorder(object):
    """
    Bundles a journaling storage proxy with snapshot/view construction.

    Usage::

        recorder = DrillRecorder(huey.storage)
        huey.storage = recorder.storage
        # ... run producers / consumers ...
        view = recorder.drill_view()
        print(view.render())
    """

    def __init__(self, storage, serializer=None):
        extractor = default_task_id_extractor(serializer)
        self.journal = DrillJournal()
        self.storage = DrillStorage(storage, self.journal, extractor)
        self._extract = extractor

    def snapshot(self):
        storage = self.storage.wrapped
        enqueued = tuple(self._extract(data)
                         for data in storage.enqueued_items())
        scheduled = tuple(self._extract(data)
                          for data in storage.scheduled_items())
        results = tuple(storage.result_items().keys())
        return DrillSnapshot(time.time(), self.journal.events, enqueued,
                             scheduled, results)

    def drill_view(self):
        return DrillView(self.snapshot())


class DrillEntry(namedtuple('_DrillEntry', (
        'task_id', 'state', 'safe_to_redispatch', 'last_event', 'last_seq',
        'event_count', 'note'))):
    """
    Read-only per-task row of the drill view.

    * ``safe_to_redispatch`` -- True only when the journal proves the
      message was enqueued but never dequeued and is no longer stored,
      i.e. it was lost before any consumer could have run it.
    * ``last_event`` / ``last_seq`` -- last recorded event for the task
      (``None`` for history gaps).
    * ``note`` -- human-readable explanation for the operator.
    """
    __slots__ = ()


class DrillView(object):
    """
    Read-only reconstruction of queue state from a ``DrillSnapshot``.

    The view holds only immutable snapshot data; it never touches live
    storage and exposes no mutating operations.
    """

    def __init__(self, snapshot):
        self._snapshot = snapshot
        entries = []
        task_ids = set()
        events_by_task = {}
        for event in snapshot.events:
            if event.task_id is None:
                continue
            task_ids.add(event.task_id)
            events_by_task.setdefault(event.task_id, []).append(event)

        enqueued = set(snapshot.enqueued) - set((None,))
        scheduled = set(snapshot.scheduled) - set((None,))
        results = set(snapshot.results)
        task_ids |= enqueued | scheduled | results

        for task_id in task_ids:
            entries.append(self._derive(task_id,
                                        events_by_task.get(task_id, ()),
                                        enqueued, scheduled, results))

        entries.sort(key=lambda e: (e.last_seq is None, e.last_seq or 0,
                                    e.task_id))
        self._entries = tuple(entries)
        self._by_task = dict((e.task_id, e) for e in self._entries)

    def _derive(self, task_id, events, enqueued, scheduled, results):
        last = events[-1] if events else None
        last_event = last.event if last else None
        last_seq = last.seq if last else None
        event_count = len(events)

        if not events:
            # No journal events: this item pre-dates the recorded window.
            # Its history is genuinely unknown and must be shown as a gap.
            state = STATE_HISTORY_GAP
            safe = False
            note = ('present in storage but no recorded events; history '
                    'before the snapshot is unknown (gap)')
        elif task_id in results:
            state = STATE_SETTLED
            safe = False
            note = 'result stored; task settled'
        elif task_id in enqueued:
            state = STATE_PENDING
            safe = False
            note = 'still in the queue; no re-dispatch needed'
        elif task_id in scheduled:
            state = STATE_SCHEDULED
            safe = False
            note = 'waiting in the schedule; no re-dispatch needed'
        elif last_event == DEQUEUE:
            # Dequeued but no result was ever stored. The task may or may
            # not have executed -- do NOT assume it did not run.
            state = STATE_IN_FLIGHT
            safe = False
            note = ('dequeued but never settled; execution status unknown '
                    '(may already have run) -- requires manual review, not '
                    'safe to auto-redispatch')
        else:
            # Journal shows the message was enqueued/scheduled, but it is
            # gone from storage and was never dequeued: it was lost before
            # any consumer could have seen it.
            state = STATE_LOST
            safe = True
            note = ('recorded as enqueued but absent from storage and '
                    'never dequeued; safe to re-dispatch')

        return DrillEntry(task_id, state, safe, last_event, last_seq,
                          event_count, note)

    @property
    def snapshot(self):
        return self._snapshot

    def entries(self):
        return self._entries

    def get(self, task_id):
        return self._by_task.get(task_id)

    def redispatch_candidates(self):
        """Entries proven safe to re-dispatch (lost before dequeue)."""
        return tuple(e for e in self._entries if e.safe_to_redispatch)

    def needs_review(self):
        """Entries an operator must review: in-flight or history gaps."""
        return tuple(e for e in self._entries
                     if e.state in (STATE_IN_FLIGHT, STATE_HISTORY_GAP))

    def render(self):
        lines = ['Huey drill view (read-only) -- snapshot at %.3f'
                 % self._snapshot.taken_at,
                 'recorded events: %d' % len(self._snapshot.events)]
        for event in self._snapshot.events:
            lines.append('  #%d %-8s task=%s%s' % (
                event.seq, event.event, event.task_id,
                ' (%s)' % event.detail if event.detail is not None else ''))
        lines.append('tasks:')
        for entry in self._entries:
            lines.append('  [%s] %s%s' % (
                entry.state, entry.task_id,
                ' -- SAFE TO RE-DISPATCH' if entry.safe_to_redispatch else ''))
            lines.append('    %s' % entry.note)
        return '\n'.join(lines)
