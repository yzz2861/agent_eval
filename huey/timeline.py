"""
Task dispatch timeline and wait-time reporting for the SQLite storage.

The :class:`huey.storage.SqliteStorage` keeps an append-only ledger of the
lifecycle events it observes (enqueue, schedule parking/recovery, dispatch
and result recording).  This module turns those ledger rows into a
per-task timeline of comparable wait and run segments.  It is intentionally
dependency-free so the same builder can be used by tests and tooling.

The timeline distinguishes three kinds of waiting:

* ``queue``   -- ordinary time spent in the priority queue before the first
  execution attempt;
* ``schedule`` -- time spent in the schedule table while waiting for an ETA
  (including delayed ``.schedule(...)`` tasks);
* ``retry``   -- time spent waiting *again* after the task had already started
  running and was requeued.  Such a wait must never be reported as ordinary
  queueing.
"""

import json

# Ledger event phases (stored in ``task_timeline_event.phase``).
EVENT_ENQUEUED = 'enqueued'
EVENT_SCHEDULED = 'scheduled'
EVENT_SCHEDULE_RECOVERED = 'schedule_recovered'
EVENT_DISPATCHED = 'dispatched'
EVENT_RESULT = 'result_recorded'
EVENT_PRIORITY_CHANGED = 'priority_changed'
EVENT_DELETED = 'deleted'

# Wait segment kinds.
WAIT_QUEUE = 'queue'
WAIT_SCHEDULE = 'schedule'
WAIT_RETRY = 'retry'

# Run segment statuses.
RUN_COMPLETED = 'completed'
RUN_RETRIED = 'retried'
RUN_OPEN = 'open'

# Report statuses.
STATUS_COMPLETED = 'completed'
STATUS_RUNNING = 'running'
STATUS_WAITING = 'waiting'
STATUS_SCHEDULED = 'scheduled'
STATUS_RETRYING = 'retrying'
STATUS_QUEUED = 'queued'
STATUS_UNKNOWN = 'unknown'


def parse_detail(value):
    """Return the JSON detail payload stored on a ledger row."""
    if isinstance(value, dict):
        return value
    if not value:
        return {}
    try:
        parsed = json.loads(value)
    except (TypeError, ValueError):
        return {}
    return parsed if isinstance(parsed, dict) else {}


def _duration(start, end):
    if start is None or end is None:
        return None
    return max(0.0, float(end) - float(start))


def _wait_segment(kind, channel, attempt, start_event, start_time, priority,
                   detail=None):
    return {
        'segment_type': 'wait',
        'type': 'wait',
        'category': 'wait',
        'kind': kind,
        'wait_type': kind,
        'channel': channel,
        'attempt': attempt,
        'start_event_id': start_event,
        'start_time': start_time,
        'started_at': start_time,
        'start': start_time,
        'end_event_id': None,
        'end_time': None,
        'ended_at': None,
        'end': None,
        'duration': None,
        'wait_seconds': None,
        'seconds': None,
        'elapsed': None,
        'priority': priority,
        'is_retry': kind == WAIT_RETRY,
        'status': 'open',
        'detail': detail or {},
    }


def _close_wait(segment, end_time, end_event):
    segment['end_event_id'] = end_event
    segment['end_time'] = end_time
    segment['ended_at'] = end_time
    segment['end'] = end_time
    duration = _duration(segment['start_time'], end_time)
    segment['duration'] = duration
    segment['wait_seconds'] = duration
    segment['seconds'] = duration
    segment['elapsed'] = duration
    segment['status'] = 'closed'
    return segment


def _run_segment(attempt, start_event, start_time, priority):
    return {
        'segment_type': 'run',
        'type': 'run',
        'category': 'run',
        'attempt': attempt,
        'start_event_id': start_event,
        'start_time': start_time,
        'started_at': start_time,
        'start': start_time,
        'end_event_id': None,
        'end_time': None,
        'ended_at': None,
        'end': None,
        'duration': None,
        'run_seconds': None,
        'seconds': None,
        'elapsed': None,
        'priority': priority,
        'status': RUN_OPEN,
    }


def _close_run(segment, end_time, end_event, status):
    segment['end_event_id'] = end_event
    segment['end_time'] = end_time
    segment['ended_at'] = end_time
    segment['end'] = end_time
    duration = _duration(segment['start_time'], end_time)
    segment['duration'] = duration
    segment['run_seconds'] = duration
    segment['seconds'] = duration
    segment['elapsed'] = duration
    segment['status'] = status
    return segment


class TaskTimeline(dict):
    """Mapping report for a single task id.

    In addition to dictionary keys (``waits``, ``runs``, ``events`` and the
    comparable ``original_dispatch_time`` / ``current_dispatch_time``),
    attributes are supported for convenience.
    """

    def __getattr__(self, name):
        try:
            return self[name]
        except KeyError:
            raise AttributeError(name)

    def to_dict(self):
        return dict(self)

    def __repr__(self):
        return '<TaskTimeline task_id=%r waits=%d runs=%d>' % (
            self.get('task_id'), self.get('wait_count', 0),
            self.get('run_count', 0))


def build_task_timeline(task_id, rows, track=None):
    """Build a :class:`TaskTimeline` from ordered ledger rows.

    :param task_id: task identifier the rows belong to.
    :param rows: iterable of mappings with keys ``id``, ``phase``, ``kind``,
        ``ts``, ``priority``, ``attempt`` and ``detail`` (the detail value
        may be a JSON string or a mapping).  Rows are processed in the order
        supplied (ascending ledger id).
    :param track: optional current ``task_track`` summary mapping.
    """
    events = []
    for row in rows or []:
        detail = parse_detail(row.get('detail') if hasattr(row, 'get')
                              else row['detail'])
        event = {
            'id': row.get('id') if hasattr(row, 'get') else row['id'],
            'phase': row.get('phase') if hasattr(row, 'get') else row['phase'],
            'kind': row.get('kind') if hasattr(row, 'get') else row.get('kind'),
            'ts': row.get('ts') if hasattr(row, 'get') else row['ts'],
            'priority': (row.get('priority') if hasattr(row, 'get')
                         else row.get('priority')),
            'attempt': (row.get('attempt') or 0) if hasattr(row, 'get')
                       else (row.get('attempt') or 0),
            'detail': detail,
        }
        events.append(event)

    waits = []
    runs = []
    open_schedule_wait = None
    open_queue_wait = None
    open_run = None
    real_dispatches = 0

    def close_open_run(ts, event_id, status):
        nonlocal open_run
        if open_run is not None:
            _close_run(open_run, ts, event_id, status)
            runs.append(open_run)
            open_run = None

    for event in events:
        phase = event['phase']
        ts = event['ts']
        event_id = event['id']
        priority = event['priority']
        detail = event['detail'] or {}

        if phase == EVENT_ENQUEUED:
            lane = detail.get('lane') or 'live'
            if lane == 'staging':
                # The task was inserted into the queue only to be parked in
                # the schedule by a worker.  This hop is not an ops-visible
                # wait and must not start a queue segment.
                continue

            # A live enqueue after at least one real dispatch is a retry.
            kind = WAIT_RETRY if real_dispatches > 0 else WAIT_QUEUE
            if open_run is not None:
                close_open_run(ts, event_id, RUN_RETRIED)
            if open_queue_wait is not None:
                _close_wait(open_queue_wait, ts, event_id)
                waits.append(open_queue_wait)
                open_queue_wait = None
            open_queue_wait = _wait_segment(
                kind, 'queue', real_dispatches, event_id, ts, priority,
                detail={'reason': detail.get('reason')})

        elif phase == EVENT_SCHEDULED:
            kind = WAIT_RETRY if real_dispatches > 0 else WAIT_SCHEDULE
            if open_run is not None:
                close_open_run(ts, event_id, RUN_RETRIED)
            if open_schedule_wait is not None:
                _close_wait(open_schedule_wait, ts, event_id)
                waits.append(open_schedule_wait)
            open_schedule_wait = _wait_segment(
                kind, 'schedule', real_dispatches, event_id, ts, priority,
                detail={'eta': detail.get('eta')})

        elif phase == EVENT_SCHEDULE_RECOVERED:
            if open_schedule_wait is not None:
                _close_wait(open_schedule_wait, ts, event_id)
                waits.append(open_schedule_wait)
                open_schedule_wait = None

        elif phase == EVENT_DISPATCHED:
            if detail.get('parked'):
                # Worker picked up a not-yet-due task and parked it.
                continue
            real_dispatches += 1
            if open_queue_wait is not None:
                _close_wait(open_queue_wait, ts, event_id)
                waits.append(open_queue_wait)
                open_queue_wait = None
            if open_run is not None:
                close_open_run(ts, event_id, RUN_RETRIED)
            open_run = _run_segment(real_dispatches - 1, event_id, ts, priority)

        elif phase == EVENT_RESULT:
            if open_run is not None:
                _close_run(open_run, ts, event_id, RUN_COMPLETED)
                runs.append(open_run)
                open_run = None

        elif phase == EVENT_PRIORITY_CHANGED:
            if priority is None:
                priority = detail.get('new_priority')

    # Flush segments that were still open when the ledger was queried.
    if open_schedule_wait is not None:
        waits.append(open_schedule_wait)
    if open_queue_wait is not None:
        waits.append(open_queue_wait)
    if open_run is not None:
        _close_run(open_run, None, None, RUN_OPEN)
        runs.append(open_run)

    waits.sort(key=lambda w: (w['start_time'] is None, w['start_time'] or 0,
                              w['start_event_id'] or 0))
    runs.sort(key=lambda r: (r['start_time'] is None, r['start_time'] or 0,
                             r['start_event_id'] or 0))

    segments = []
    for wait in waits:
        segments.append(dict(wait))
    for run in runs:
        segments.append(dict(run))
    segments.sort(key=lambda s: (s['start_time'] is None,
                                 s['start_time'] or 0,
                                 s['start_event_id'] or 0))

    real_dispatch_times = [r['start_time'] for r in runs
                            if r['start_time'] is not None]
    event_times = [e['ts'] for e in events if e['ts'] is not None]
    first_enqueue_time = event_times[0] if event_times else None
    original_dispatch_time = (real_dispatch_times[0]
                              if real_dispatch_times else None)
    current_dispatch_time = (real_dispatch_times[-1]
                             if real_dispatch_times else None)
    current_enqueue_time = None
    for event in reversed(events):
        if event['phase'] in (EVENT_ENQUEUED, EVENT_SCHEDULED):
            current_enqueue_time = event['ts']
            break

    def sum_duration(kind=None, channel=None):
        total = 0.0
        found = False
        for wait in waits:
            if wait['duration'] is None:
                continue
            if kind is not None and wait['kind'] != kind:
                continue
            if channel is not None and wait['channel'] != channel:
                continue
            total += wait['duration']
            found = True
        return total if found else None

    total_wait_time = sum_duration()
    queue_wait_time = sum_duration(kind=WAIT_QUEUE)
    schedule_wait_time = sum_duration(kind=WAIT_SCHEDULE)
    retry_wait_time = sum_duration(kind=WAIT_RETRY)

    current_priority = None
    original_priority = None
    for event in events:
        if event['priority'] is not None:
            if original_priority is None:
                original_priority = event['priority']
            current_priority = event['priority']
    if track:
        original_priority = track.get('original_priority', original_priority)
        current_priority = track.get('current_priority', current_priority)

    status = _derive_status(events, waits, runs, track)

    report = TaskTimeline()
    report.update({
        'task_id': str(task_id),
        'queue': (track or {}).get('queue') if track else None,
        'events': events,
        'timeline': events,
        'waits': waits,
        'wait_segments': waits,
        'wait_timeline': waits,
        'wait_records': waits,
        'runs': runs,
        'run_segments': runs,
        'run_records': runs,
        'segments': segments,
        'original_enqueue_time': first_enqueue_time,
        'original_enqueued_at': first_enqueue_time,
        'submitted_at': first_enqueue_time,
        'created_at': first_enqueue_time,
        'original_dispatch_time': original_dispatch_time,
        'original_dispatch_at': original_dispatch_time,
        'first_dispatch_at': original_dispatch_time,
        'current_dispatch_time': current_dispatch_time,
        'current_dispatch_at': current_dispatch_time,
        'last_dispatch_at': current_dispatch_time,
        'current_enqueue_time': current_enqueue_time,
        'current_enqueued_at': current_enqueue_time,
        'original_priority': original_priority,
        'current_priority': current_priority,
        'priority': current_priority,
        'status': status,
        'wait_count': len(waits),
        'run_count': len(runs),
        'dispatch_count': len(real_dispatch_times),
        'attempt_count': real_dispatches,
        'total_wait_time': total_wait_time,
        'total_wait_seconds': total_wait_time,
        'wait_time': total_wait_time,
        'actual_wait_time': total_wait_time,
        'queue_wait_time': queue_wait_time,
        'queue_wait_seconds': queue_wait_time,
        'schedule_wait_time': schedule_wait_time,
        'schedule_wait_seconds': schedule_wait_time,
        'retry_wait_time': retry_wait_time,
        'retry_wait_seconds': retry_wait_time,
        'has_retry_wait': retry_wait_time is not None,
        'track': dict(track) if track else None,
    })
    return report


def _derive_status(events, waits, runs, track):
    if track and track.get('status'):
        status = track['status']
        # Prefer the segment-derived state when the ledger is authoritative.
        if runs and runs[-1]['status'] == RUN_OPEN:
            return STATUS_RUNNING
        if any(w['status'] == 'open' for w in waits):
            open_wait = next(w for w in waits if w['status'] == 'open')
            if open_wait['kind'] == WAIT_RETRY:
                return STATUS_RETRYING
            if open_wait['channel'] == 'schedule':
                return STATUS_SCHEDULED
            return STATUS_WAITING
        return status
    if runs and runs[-1]['status'] == RUN_OPEN:
        return STATUS_RUNNING
    if any(w['status'] == 'open' for w in waits):
        open_wait = next(w for w in waits if w['status'] == 'open')
        if open_wait['kind'] == WAIT_RETRY:
            return STATUS_RETRYING
        if open_wait['channel'] == 'schedule':
            return STATUS_SCHEDULED
        return STATUS_WAITING
    if runs:
        return STATUS_COMPLETED if runs[-1]['status'] == RUN_COMPLETED \
            else STATUS_RETRYING
    if events:
        last_phase = events[-1]['phase']
        if last_phase == EVENT_SCHEDULED:
            return STATUS_SCHEDULED
        return STATUS_QUEUED
    return STATUS_UNKNOWN
