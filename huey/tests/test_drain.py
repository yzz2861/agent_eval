"""Acceptance coverage for the optional drain handshake.

Two Huey consumers share one SQLite queue file.  The consumer going offline
is driven by a pausable drain handshake so one task occupies each of the
three positions: claimed-but-not-running, currently running, and a scheduled
retry.  The handshake returns the claimed task to the shared queue exactly
once (idempotent, deduplicated by task id), after which the taking-over
consumer can only take the two tasks allowed to run.
"""

import datetime
import os
import shutil
import tempfile
import threading
import time
import types
import unittest

from huey import SqliteHuey
from huey.consumer import Consumer
from huey.consumer import PausableConsumer
from huey.consumer import Scheduler
from huey.drain import ClaimHandedOff
from huey.drain import DrainHandshake
from huey.exceptions import RetryTask
from huey.tests.base import BaseTestCase


QUEUE_NAME = 'drain-shared-queue'
CLAIMED_ID = 'drain-claimed-not-running'
RUNNING_ID = 'drain-running-now'
SCHEDULED_ID = 'drain-scheduled-retry'

# Shared scenario state.  Module-level task functions keep stable registry
# identities, so both Huey instances can deserialize the same messages.
_executed = []
_exec_lock = threading.Lock()
_running_started = threading.Event()
_running_release = threading.Event()
_running_done = threading.Event()
_retry_attempts = 0
_retry_lock = threading.Lock()


def drain_claimed_task(marker):
    """Claimed by consumer A, frozen before execution, returned to B."""
    with _exec_lock:
        _executed.append(('claimed', marker))
    return 'claimed-result:%s' % marker


def drain_running_task(marker):
    """Held inside execution so it occupies the running position."""
    _running_started.set()
    _running_release.wait(15)
    with _exec_lock:
        _executed.append(('running', marker))
    _running_done.set()
    return 'running-result:%s' % marker


def drain_retry_task(marker):
    """First attempt raises RetryTask(delay=0) and parks in the schedule;
    the taking-over consumer promotes and runs the second attempt."""
    global _retry_attempts
    with _retry_lock:
        _retry_attempts += 1
        attempt = _retry_attempts
    if attempt == 1:
        raise RetryTask(delay=0)
    with _exec_lock:
        _executed.append(('retry', marker))
    return 'retry-result:%s' % marker


def wait_until(predicate, timeout=10.0, interval=0.01):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(interval)
    return predicate()


def make_db_dir():
    return tempfile.mkdtemp(prefix='huey-drain-',
                            dir=os.environ.get('TMPDIR') or None)


class _NoopScheduler(Scheduler):
    """Scheduler that never promotes schedule rows, freezing position 3."""

    def loop(self, now=None):
        self.stop_flag.wait(0.05)


class PausableDrainConsumer(PausableConsumer):
    """The retiring consumer; the shipped PausableConsumer enables the drain
    handshake and its gates, and this subclass neutralizes the scheduler so
    the scheduled-retry position stays frozen until handover."""

    scheduler_class = _NoopScheduler


class TestDrainHandshakeScenario(BaseTestCase):
    def setUp(self):
        super(TestDrainHandshakeScenario, self).setUp()
        with _exec_lock:
            _executed.clear()
        _running_started.clear()
        _running_release.clear()
        _running_done.clear()
        global _retry_attempts
        with _retry_lock:
            _retry_attempts = 0

    def test_three_positions_and_exclusive_takeover(self):
        db_dir = make_db_dir()
        db_path = os.path.join(db_dir, 'shared-sqlite-queue.db')
        self.addCleanup(shutil.rmtree, db_dir, True)

        huey_a = SqliteHuey(name=QUEUE_NAME, filename=db_path,
                            utc=False, timeout=10)
        huey_b = SqliteHuey(name=QUEUE_NAME, filename=db_path,
                            utc=False, timeout=10)
        self.addCleanup(huey_a.storage.close)
        self.addCleanup(huey_b.storage.close)

        # Register the same task code on both Huey instances.  The registry
        # key is "<module>.<function name>", which matches across instances.
        claimed_wrapper = huey_a.task()(drain_claimed_task)
        huey_b.task()(drain_claimed_task)
        running_wrapper = huey_a.task()(drain_running_task)
        huey_b.task()(drain_running_task)
        retry_wrapper = huey_a.task()(drain_retry_task)
        huey_b.task()(drain_retry_task)

        consumer_a = PausableDrainConsumer(
            huey_a, workers=3, initial_delay=0.001, max_delay=0.01,
            scheduler_interval=1, periodic=False,
            check_worker_health=False, drain_handshake=True,
            shutdown_timeout=15)
        drain_a = consumer_a.drain
        self.assertIsInstance(drain_a, DrainHandshake)
        # Arm the per-claim gate before enqueueing so the claimed task parks
        # exactly at the claimed-but-not-running boundary.
        drain_a.hold_claim(CLAIMED_ID)

        consumer_b = None
        try:
            consumer_a.start()

            # One item per position in the shared SQLite queue domain.
            huey_a.enqueue(claimed_wrapper.s('c1', id=CLAIMED_ID))
            huey_a.enqueue(running_wrapper.s('c2', id=RUNNING_ID))
            huey_a.enqueue(retry_wrapper.s('c3', id=SCHEDULED_ID))

            # Position 1: dequeued from the task table, frozen pre-execution.
            self.assertTrue(
                wait_until(lambda: CLAIMED_ID in drain_a.claimed_ids, 5),
                'claimed task never reached the claimed-not-running position')
            # Position 2: executing inside the task function.
            self.assertTrue(_running_started.wait(5),
                            'running task never started')
            self.assertTrue(
                wait_until(lambda: RUNNING_ID in drain_a.running_ids, 5),
                'running task was not tracked')
            # Position 3: the first retry attempt parked the task in schedule.
            self.assertTrue(
                wait_until(lambda: huey_a.scheduled_count() == 1, 5),
                'scheduled retry never reached the schedule table')

            scheduled = huey_a.scheduled()
            self.assertEqual([task.id for task in scheduled], [SCHEDULED_ID])
            self.assertEqual(huey_a.pending_count(), 0)
            # Consumer B's separate connection sees the same shared state.
            self.assertEqual(huey_b.pending_count(), 0)
            self.assertEqual(huey_b.scheduled_count(), 1)

            # The handshake must distinguish the three positions.
            report = drain_a.snapshot()
            self.assertEqual(report.claimed_ids, [CLAIMED_ID])
            self.assertEqual(report.running_ids, [RUNNING_ID])
            self.assertEqual(report.scheduled_ids, [SCHEDULED_ID])
            self.assertEqual(report.counts()['claimed'], 1)
            self.assertEqual(report.counts()['running'], 1)
            self.assertEqual(report.counts()['scheduled'], 1)
            self.assertIn('claimed', report.as_dict())

            # Run the optional drain handshake: pause A's claim boundary and
            # return the claimed task to the shared queue exactly once.
            handover = drain_a.handshake()
            self.assertEqual(handover.claimed_ids, [CLAIMED_ID])
            self.assertEqual(handover.running_ids, [RUNNING_ID])
            self.assertEqual(handover.scheduled_ids, [SCHEDULED_ID])
            self.assertEqual(handover.returned_ids, [CLAIMED_ID])
            self.assertEqual(handover.duplicate_ids, [])
            self.assertEqual(handover.errors, [])
            # The parked worker observed the transfer and abandoned execution.
            self.assertTrue(
                wait_until(lambda: drain_a.claim_acknowledged(CLAIMED_ID), 5),
                'parked claimed worker did not acknowledge the handoff')

            # The shared ready queue contains exactly the returned claim, with
            # exactly one row for its task identity.
            pending = huey_b.pending()
            self.assertEqual([task.id for task in pending], [CLAIMED_ID])
            grouped = huey_a.storage.sql(
                'select task_id, count(*) from task where queue = ? '
                'group by task_id', (QUEUE_NAME,), results=True)
            self.assertIn((CLAIMED_ID, 1), grouped)
            self.assertFalse(any(count > 1 for _, count in grouped))

            # Repeating the return (coordinator + storage dedup) must not
            # create a second copy of the returned task.
            self.assertFalse(huey_a.return_task(
                claimed_wrapper.s('c1', id=CLAIMED_ID)))
            repeated = drain_a.return_claimed()
            self.assertEqual(repeated.returned_ids, [])
            self.assertEqual(huey_b.pending_count(), 1)
            self.assertEqual(
                [task.id for task in huey_b.pending()], [CLAIMED_ID])

            # Bring up the taking-over consumer B against the same queue.
            consumer_b = Consumer(
                huey_b, workers=2, initial_delay=0.001, max_delay=0.01,
                scheduler_interval=1, periodic=False,
                check_worker_health=False)
            consumer_b.start()

            # B's scheduler promotes the due scheduled retry; B's workers take
            # the returned claim and the promoted retry.
            self.assertTrue(
                wait_until(
                    lambda: {'c1', 'c3'}.issubset(
                        {marker for _, marker in _executed}), 15),
                'consumer B did not take the two allowed handover tasks')

            taken_by_b = {marker for _, marker in _executed}
            # The running task (c2) is still owned by A and blocked; B can
            # only take the two tasks that are allowed to run.
            self.assertEqual(taken_by_b, {'c1', 'c3'})
            self.assertNotIn('c2', taken_by_b)
            self.assertEqual(
                sum(1 for _, marker in _executed if marker == 'c1'), 1)
            self.assertEqual(
                sum(1 for _, marker in _executed if marker == 'c3'), 1)
            self.assertTrue(wait_until(lambda: huey_b.pending_count() == 0, 5))
            self.assertEqual(huey_b.scheduled_count(), 0)

            # Let A's in-flight running task finish; it completes on A and
            # is never taken by B.
            _running_release.set()
            self.assertTrue(_running_done.wait(5),
                            'running task did not finish after release')
            self.assertTrue(
                wait_until(lambda: RUNNING_ID not in drain_a.running_ids, 5))

            final_markers = [marker for _, marker in _executed]
            self.assertEqual(sorted(final_markers), ['c1', 'c2', 'c3'])
            for marker in ('c1', 'c2', 'c3'):
                self.assertEqual(final_markers.count(marker), 1,
                                 'task %s executed more than once' % marker)
        finally:
            _running_release.set()
            if consumer_b is not None:
                consumer_b.stop(graceful=True)
            consumer_a.stop(graceful=True)


class TestDrainReturnStorage(BaseTestCase):
    def test_sqlite_return_task_is_idempotent(self):
        db_dir = make_db_dir()
        db_path = os.path.join(db_dir, 'return-dedup.db')
        huey = SqliteHuey(name=QUEUE_NAME, filename=db_path, utc=False)
        try:
            storage = huey.storage
            self.assertTrue(storage.return_task(b'payload-1', task_id='t1'))
            # Repeating the same return is suppressed by the unique task id.
            self.assertFalse(storage.return_task(b'payload-1', task_id='t1'))
            self.assertTrue(storage.return_task(b'payload-2', task_id='t2'))
            # Returns without an explicit id behave like ordinary enqueues.
            self.assertTrue(storage.return_task(b'payload-3'))

            self.assertEqual(storage.queue_size(), 3)
            rows = storage.sql(
                'select task_id, count(*) from task where queue = ? '
                'group by task_id order by task_id',
                (QUEUE_NAME,), results=True)
            self.assertEqual(rows, [(None, 1), ('t1', 1), ('t2', 1)])
            duplicates = storage.sql(
                'select task_id from task where queue = ? group by '
                'task_id having count(*) > 1', (QUEUE_NAME,), results=True)
            self.assertEqual(duplicates, [])

            # Returned payloads remain consumable in FIFO order.
            self.assertEqual(storage.dequeue(), b'payload-1')
            self.assertEqual(storage.dequeue(), b'payload-2')
            self.assertEqual(storage.dequeue(), b'payload-3')
            self.assertIsNone(storage.dequeue())
        finally:
            huey.storage.close()
            shutil.rmtree(db_dir, True)


class _FakeHuey(object):
    name = 'fake-queue'

    def __init__(self):
        self._tasks_in_flight = set()
        self.returned = []

    def _get_timestamp(self):
        return datetime.datetime(2026, 1, 1, 0, 0, 0)

    def scheduled(self):
        return []

    def return_task(self, task):
        self.returned.append(task.id)
        return True


def _stub_task(task_id):
    return types.SimpleNamespace(id=task_id, eta=None, priority=0,
                                retries=0, retry_delay=0)


class TestDrainHandshakeUnit(unittest.TestCase):
    def test_handshake_classifies_and_returns_once(self):
        huey = _FakeHuey()
        drain = DrainHandshake(huey)
        task = _stub_task('t-claimed')

        drain.on_claim(task)
        self.assertEqual(drain.claimed_ids, ['t-claimed'])

        report = drain.handshake()
        self.assertEqual(report.claimed_ids, ['t-claimed'])
        self.assertEqual(report.running_ids, [])
        self.assertEqual(report.scheduled_ids, [])
        self.assertEqual(report.returned_ids, ['t-claimed'])
        self.assertEqual(huey.returned, ['t-claimed'])

        # A second handshake has no new claims and returns nothing.
        second = drain.handshake()
        self.assertEqual(second.claimed_ids, [])
        self.assertEqual(second.returned_ids, [])
        self.assertEqual(huey.returned, ['t-claimed'])

    def test_poll_gate_blocks_and_respects_stop(self):
        stop_flag = threading.Event()
        consumer = types.SimpleNamespace(stop_flag=stop_flag)
        drain = DrainHandshake(_FakeHuey(), consumer=consumer)

        self.assertTrue(drain.before_poll())
        drain.pause_polling()
        self.assertTrue(drain.paused)

        outcome = []
        worker = threading.Thread(
            target=lambda: outcome.append(drain.before_poll()))
        worker.start()
        time.sleep(0.1)
        self.assertTrue(worker.is_alive())

        stop_flag.set()
        worker.join(2)
        self.assertFalse(worker.is_alive())
        self.assertEqual(outcome, [False])

    def test_held_claim_is_transferred_and_worker_skips_execution(self):
        huey = _FakeHuey()
        drain = DrainHandshake(huey)
        drain.hold_claim('t-held')
        task = _stub_task('t-held')
        outcome = {}

        def worker():
            try:
                drain.before_execute(task)
                outcome['executed'] = True
            except ClaimHandedOff:
                outcome['handed_off'] = True

        thread = threading.Thread(target=worker)
        thread.start()
        self.assertTrue(wait_until(
            lambda: 't-held' in drain.claimed_ids, 5))

        report = drain.handshake()
        thread.join(2)
        self.assertFalse(thread.is_alive())
        self.assertEqual(outcome, {'handed_off': True})
        self.assertEqual(report.returned_ids, ['t-held'])
        self.assertTrue(drain.claim_acknowledged('t-held'))


if __name__ == '__main__':
    unittest.main()
