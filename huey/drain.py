"""
Optional drain handshake for consumers that share a queue storage.

When a Huey consumer is taken offline (for example during a deploy), the
drain handshake gives operations a consistent view of the work the consumer
is responsible for and a safe way to hand the transferable work back to the
shared queue so that another consumer can pick it up.

The handshake distinguishes the three positions a task can occupy while a
consumer is draining:

* ``claimed`` - the message has been dequeued from the shared queue (the
  SQLite ``task`` row has been removed) but the worker has not started
  executing the task yet.  These tasks are returned to the shared queue
  exactly once.  Returning is idempotent and deduplicated by task id, so
  repeating the handshake can never produce a duplicate queue entry.
* ``running`` - the task is currently executing in a worker thread/greenlet
  /process.  Running tasks are never returned (that would risk executing the
  same task twice); the handshake can optionally wait for them to finish.
* ``scheduled`` - tasks and delayed retries persisted in the storage schedule
  table.  The schedule is shared by every consumer using the same queue, so
  the taking-over consumer's scheduler promotes these when their ETA is due.

The feature is opt-in: pass ``drain_handshake=True`` to
:class:`~huey.consumer.Consumer` (or pass a configured
:class:`DrainHandshake` instance), or instantiate :class:`DrainHandshake`
directly against a :class:`~huey.api.Huey` instance.
"""

import logging
import threading
import time


logger = logging.getLogger('huey.drain')


class DrainState(object):
    """Lifecycle states tracked by a drain handshake."""

    CLAIMED = 'claimed'      # Dequeued, execution has not started.
    RUNNING = 'running'      # Currently executing in a worker.
    RETURNED = 'returned'    # Handed back to the shared queue.
    DONE = 'done'            # Execution finished normally.


# Report bucket names.
BUCKET_CLAIMED = 'claimed'
BUCKET_RUNNING = 'running'
BUCKET_SCHEDULED = 'scheduled'
BUCKET_RETURNED = 'returned'
BUCKET_DUPLICATE = 'duplicate'


class ClaimHandedOff(Exception):
    """Internal control signal raised when a claimed task is returned by the
    drain handshake before its worker started executing it.  The worker loop
    catches this and skips execution rather than running a task that has
    already been transferred to another consumer.
    """

    def __init__(self, task_id):
        self.task_id = task_id
        super(ClaimHandedOff, self).__init__(
            'task %s handed off to the shared queue during drain' % task_id)


class DrainItem(object):
    """A single task observed in one of the drain positions."""

    def __init__(self, task_id, state=None, name=None, eta=None, due=None,
                 priority=None, retries=None, retry_delay=None, source=None):
        self.id = task_id
        self.state = state
        self.name = name
        self.eta = eta
        # ``due`` is True/False when an ETA could be compared to the snapshot
        # timestamp, otherwise None.
        self.due = due
        self.priority = priority
        self.retries = retries
        self.retry_delay = retry_delay
        # Where the observation came from: ``consumer`` tracker, the
        # ``inflight`` set, or the shared ``schedule`` table.
        self.source = source

    @classmethod
    def from_task(cls, task, state=None, source=None, now=None):
        eta = getattr(task, 'eta', None)
        due = None
        if eta is not None and now is not None:
            try:
                due = bool(eta <= now)
            except TypeError:
                due = None
        task_class = type(task)
        return cls(
            getattr(task, 'id', None),
            state=state,
            name=getattr(task_class, '__name__', None),
            eta=eta,
            due=due,
            priority=getattr(task, 'priority', None),
            retries=getattr(task, 'retries', None),
            retry_delay=getattr(task, 'retry_delay', None),
            source=source)

    def as_dict(self):
        eta = self.eta
        if hasattr(eta, 'isoformat'):
            eta = eta.isoformat()
        return {
            'id': self.id,
            'state': self.state,
            'name': self.name,
            'eta': eta,
            'due': self.due,
            'priority': self.priority,
            'retries': self.retries,
            'retry_delay': self.retry_delay,
            'source': self.source,
        }

    def __repr__(self):
        return '<DrainItem %s state=%s>' % (self.id, self.state)


class ClaimRecord(object):
    """Bookkeeping for one task claimed by the instrumented consumer."""

    def __init__(self, task):
        self.task = task
        self.task_id = task.id
        self.state = DrainState.CLAIMED
        self.claimed_at = time.monotonic()
        self.started_at = None
        self.finished_at = None
        # Set by the worker once it has observed a transfer and abandoned the
        # claim (so the handshake knows the worker will not execute it).
        self.ack = threading.Event()


class ClaimHold(object):
    """Per-task gate that parks a claim at the claimed-not-running boundary."""

    def __init__(self):
        self.event = threading.Event()
        self.transferred = False


class DrainReport(object):
    """Classification of the three drain positions plus handover outcome."""

    def __init__(self, queue=None, consumer=None, generated_at=None):
        self.queue = queue
        self.consumer = consumer
        self.generated_at = generated_at if generated_at is not None \
            else time.time()
        self.claimed = []      # Claimed but not yet running.
        self.running = []      # Currently executing.
        self.scheduled = []    # In the shared schedule (eta / retries).
        self.returned = []     # Returned to the shared queue by handshake.
        self.duplicates = []   # Return attempts suppressed as already queued.
        self.errors = []

    @property
    def claimed_ids(self):
        return [item.id for item in self.claimed]

    @property
    def running_ids(self):
        return [item.id for item in self.running]

    @property
    def scheduled_ids(self):
        return [item.id for item in self.scheduled]

    @property
    def returned_ids(self):
        return [item.id for item in self.returned]

    @property
    def duplicate_ids(self):
        return [item.id for item in self.duplicates]

    def counts(self):
        return {
            BUCKET_CLAIMED: len(self.claimed),
            BUCKET_RUNNING: len(self.running),
            BUCKET_SCHEDULED: len(self.scheduled),
            BUCKET_RETURNED: len(self.returned),
            BUCKET_DUPLICATE: len(self.duplicates),
            'errors': len(self.errors),
        }

    def as_dict(self):
        return {
            'queue': self.queue,
            'consumer': self.consumer,
            'generated_at': self.generated_at,
            'counts': self.counts(),
            'claimed': [item.as_dict() for item in self.claimed],
            'running': [item.as_dict() for item in self.running],
            'scheduled': [item.as_dict() for item in self.scheduled],
            'returned': [item.as_dict() for item in self.returned],
            'duplicates': [item.as_dict() for item in self.duplicates],
            'errors': list(self.errors),
        }

    def summary(self):
        counts = self.counts()
        return ('drain report for queue %r: %d claimed-not-running, '
                '%d running, %d scheduled; returned %d (%d duplicate, '
                '%d error)' % (
                    self.queue, counts[BUCKET_CLAIMED], counts[BUCKET_RUNNING],
                    counts[BUCKET_SCHEDULED], counts[BUCKET_RETURNED],
                    counts[BUCKET_DUPLICATE], counts['errors']))

    def __repr__(self):
        return '<DrainReport %s>' % self.summary()


class DrainHandshake(object):
    """Coordinate a safe, deduplicated handover for one draining consumer.

    :param huey: The :class:`~huey.api.Huey` instance owned by the draining
        consumer.  Its storage is shared with the taking-over consumer(s).
    :param consumer: Optional :class:`~huey.consumer.Consumer` that runs the
        worker threads.  When provided, the poll gate is also released by
        the consumer stop flag so shutdown cannot block on a paused gate.
    """

    def __init__(self, huey, consumer=None):
        self.huey = huey
        self.consumer = consumer
        self._lock = threading.RLock()
        # task id -> ClaimRecord
        self._records = {}
        # task id -> ClaimHold (per-task claimed boundary gate)
        self._holds = {}
        # Coordinator-side idempotency for returns performed by this handshake.
        self._returned_ids = set()
        # Poll gate: set means workers may dequeue; cleared pauses polling.
        self._poll_open = threading.Event()
        self._poll_open.set()
        self._draining = False

    # ----------------------------------------------------------- poll gate
    def pause_polling(self):
        """Close the dequeue boundary so worker loops claim no new tasks.

        Tasks already claimed are tracked separately and are not affected.
        Idempotent.
        """
        with self._lock:
            self._draining = True
            self._poll_open.clear()

    def resume_polling(self):
        """Re-open the dequeue boundary (undo :meth:`pause_polling`)."""
        with self._lock:
            self._draining = False
            self._poll_open.set()

    @property
    def paused(self):
        return not self._poll_open.is_set()

    def before_poll(self, timeout=0.05):
        """Worker hook invoked immediately before ``huey.dequeue()``.

        Blocks while polling is paused.  Returns ``False`` when the consumer
        is stopping, signalling the worker loop to exit without dequeueing.
        """
        if self._poll_open.is_set():
            return True
        stop_flag = getattr(self.consumer, 'stop_flag', None)
        while not self._poll_open.is_set():
            if stop_flag is not None and stop_flag.is_set():
                return False
            self._poll_open.wait(timeout)
        return True

    # ------------------------------------------------------- claim hold gate
    def hold_claim(self, task_id):
        """Park the next claim of ``task_id`` at the not-running boundary.

        The worker that dequeues the task registers it as claimed and blocks
        inside :meth:`before_execute` until :meth:`release_claim` is called.
        This is the mechanism used by a pausable consumer to hold a task in
        the claimed-but-not-running position for inspection or handover.
        """
        with self._lock:
            hold = self._holds.get(task_id)
            if hold is None:
                hold = ClaimHold()
                self._holds[task_id] = hold
            return hold

    def release_claim(self, task_id, transferred=False):
        hold = self._holds.get(task_id)
        if hold is None:
            return False
        hold.transferred = bool(transferred)
        hold.event.set()
        return True

    def claim_acknowledged(self, task_id):
        record = self._records.get(task_id)
        return bool(record is not None and record.ack.is_set())

    # ------------------------------------------------------- worker lifecycle
    def on_claim(self, task):
        """Register a task that was dequeued but has not started executing."""
        with self._lock:
            record = self._records.get(task.id)
            if record is None:
                record = ClaimRecord(task)
                self._records[task.id] = record
            else:
                record.task = task
                record.ack.clear()
            record.state = DrainState.CLAIMED
            record.claimed_at = time.monotonic()
            record.started_at = None
            record.finished_at = None
            return record

    def before_execute(self, task):
        """Worker hook: register the claim, honour a hold, mark running.

        Raises :class:`ClaimHandedOff` when the claim was transferred to the
        shared queue by a drain handshake; the worker must skip execution.
        """
        record = self.on_claim(task)
        hold = self._holds.get(task.id)
        if hold is not None:
            hold.event.wait(30)
            if hold.transferred:
                record.state = DrainState.RETURNED
                record.ack.set()
                raise ClaimHandedOff(task.id)
        with self._lock:
            if record.state == DrainState.RETURNED:
                # The handshake returned this claim concurrently (there was no
                # parked hold); the worker must not execute a transferred task.
                record.ack.set()
                raise ClaimHandedOff(task.id)
            record.state = DrainState.RUNNING
            record.started_at = time.monotonic()
        return task

    def after_execute(self, task):
        """Worker hook: mark a tracked running task as finished."""
        with self._lock:
            record = self._records.get(task.id)
            if record is not None and record.state == DrainState.RUNNING:
                record.state = DrainState.DONE
                record.finished_at = time.monotonic()

    @property
    def claimed_ids(self):
        with self._lock:
            return [record.task_id for record in self._records.values()
                    if record.state == DrainState.CLAIMED]

    @property
    def running_ids(self):
        with self._lock:
            return [record.task_id for record in self._records.values()
                    if record.state == DrainState.RUNNING]

    # ------------------------------------------------------------- snapshot
    def _current_timestamp(self):
        try:
            return self.huey._get_timestamp()
        except Exception:
            return None

    def _consumer_label(self):
        if self.consumer is None:
            return None
        return (getattr(self.consumer, 'name', None)
                or type(self.consumer).__name__)

    def snapshot(self, now=None):
        """Return a :class:`DrainReport` classifying the three positions.

        Claimed-not-running and running tasks come from the instrumented
        consumer's tracker (supplemented by ``huey._tasks_in_flight``);
        scheduled tasks and delayed retries come from the shared schedule
        table.
        """
        if now is None:
            now = self._current_timestamp()
        report = DrainReport(
            queue=getattr(self.huey, 'name', None),
            consumer=self._consumer_label())

        with self._lock:
            records = list(self._records.values())

        for record in records:
            item = DrainItem.from_task(record.task, state=record.state,
                                       source='consumer')
            if record.state == DrainState.CLAIMED:
                report.claimed.append(item)
            elif record.state == DrainState.RUNNING:
                report.running.append(item)

        # Include tasks executing through a path that did not pass through
        # the tracker hooks (e.g. a handshake attached after consumer start).
        tracked_running = set(report.running_ids)
        tracked_claimed = set(report.claimed_ids)
        for task in list(getattr(self.huey, '_tasks_in_flight', set()) or ()):
            task_id = getattr(task, 'id', None)
            if task_id in tracked_running or task_id in tracked_claimed:
                continue
            report.running.append(DrainItem.from_task(
                task, state=DrainState.RUNNING, source='inflight', now=now))

        try:
            scheduled_tasks = self.huey.scheduled()
        except Exception as exc:
            logger.exception('Unable to read the schedule for drain report.')
            report.errors.append('scheduled: %r' % (exc,))
            scheduled_tasks = []
        for task in scheduled_tasks:
            report.scheduled.append(DrainItem.from_task(
                task, state=BUCKET_SCHEDULED, source='schedule', now=now))

        return report

    def wait_for_running(self, timeout=None, poll_interval=0.05):
        """Wait until no tracked task (and no in-flight task) is running.

        Returns ``True`` when drained, ``False`` if ``timeout`` elapsed.
        """
        deadline = None if timeout is None else time.monotonic() + timeout
        while True:
            with self._lock:
                running = [record for record in self._records.values()
                           if record.state == DrainState.RUNNING]
            inflight = getattr(self.huey, '_tasks_in_flight', None)
            if not running and not inflight:
                return True
            if deadline is not None and time.monotonic() >= deadline:
                return False
            time.sleep(poll_interval)

    # ------------------------------------------------------------ handover
    def return_claimed(self, report=None):
        """Return every currently-claimed task to the shared queue once.

        Coordinator bookkeeping plus storage-level deduplication keyed by
        task id ensure each returned task appears exactly once in the shared
        queue, even if the handshake is invoked repeatedly.
        """
        if report is None:
            report = self.snapshot()

        with self._lock:
            claimed_records = [record for record in self._records.values()
                               if record.state == DrainState.CLAIMED]

        for record in claimed_records:
            self._return_record(record, report)
        return report

    def _return_record(self, record, report):
        task = record.task
        task_id = task.id
        item = DrainItem.from_task(task, state=DrainState.RETURNED,
                                    source='drain')

        if task_id in self._returned_ids:
            report.duplicates.append(item)
            record.state = DrainState.RETURNED
            self._release_hold(task_id, transferred=True)
            return

        try:
            inserted = self.huey.return_task(task)
        except Exception as exc:
            logger.exception('Failed to return claimed task %s.', task_id)
            report.errors.append('return %s: %r' % (task_id, exc))
            return

        self._returned_ids.add(task_id)
        record.state = DrainState.RETURNED

        if inserted:
            report.returned.append(item)
            logger.info('Drain handshake returned task %s to queue %s.',
                        task_id, getattr(self.huey, 'name', None))
        else:
            # The task id is already present in the shared queue.  The
            # idempotent return leaves exactly one queue entry.
            report.duplicates.append(item)
            logger.info('Drain handshake: task %s already queued; suppressed '
                        'duplicate return.', task_id)

        hold = self._holds.get(task_id)
        self._release_hold(task_id, transferred=True)
        if hold is not None:
            # A worker was parked at the claim gate; wait for it to observe
            # the transfer and abandon the claim before continuing.
            record.ack.wait(timeout=5)

    def _release_hold(self, task_id, transferred):
        hold = self._holds.get(task_id)
        if hold is not None:
            hold.transferred = bool(transferred)
            hold.event.set()

    def promote_due_schedule(self, now=None):
        """Promote due scheduled/retried tasks into the ready queue.

        This is the same operation the consumer scheduler performs.  It is
        optional during a handshake because the taking-over consumer's own
        scheduler promotes shared schedule rows.  Exposed for operators who
        want the handover to flush due retries immediately.  Returns the
        number of tasks promoted.
        """
        if now is None:
            now = self._current_timestamp()
        tasks = self.huey.read_schedule(now)
        count = 0
        for task in tasks:
            self.huey.enqueue(task)
            count += 1
        return count

    def handshake(self, now=None, return_claimed=True,
                  wait_running=False, running_timeout=None,
                  promote_scheduled=False):
        """Run the optional drain handshake.

        1. Pause this consumer's claim boundary so it stops taking new work.
        2. Snapshot and classify claimed-not-running, running and scheduled.
        3. Return claimed-not-running tasks to the shared queue exactly once
           (idempotent by task id) and release parked workers so they abandon
           the claim instead of executing the transferred task.
        4. Optionally wait for running tasks to finish and/or promote due
           schedule entries.

        Returns the :class:`DrainReport` with the classification and the
        handover outcome.
        """
        self.pause_polling()
        report = self.snapshot(now=now)
        if return_claimed:
            self.return_claimed(report)
        if promote_scheduled:
            try:
                self.promote_due_schedule(now=now)
            except Exception as exc:
                logger.exception('Unable to promote scheduled tasks.')
                report.errors.append('promote_scheduled: %r' % (exc,))
        if wait_running:
            self.wait_for_running(timeout=running_timeout)
        logger.info('Drain handshake complete: %s', report.summary())
        return report
