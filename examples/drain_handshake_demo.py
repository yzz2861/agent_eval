#!/usr/bin/env python
"""Runnable demonstration of the optional Huey drain handshake.

Two consumers share one SQLite queue.  The retiring consumer (A) is made
pausable so that one task sits in each of the three positions:

    1. claimed-but-not-running  (dequeued, parked before execution)
    2. running                  (blocked inside its task function)
    3. scheduled retry          (parked in the schedule table)

The drain handshake returns the claimed task to the shared queue exactly
once.  The taking-over consumer (B) then takes exactly the two tasks that
are allowed to run (the returned claim and the due scheduled retry), while
the running task completes on A.

Run with the repository virtualenv (or any Python with the local huey
package on sys.path):

    python examples/drain_handshake_demo.py
"""

import os
import shutil
import sys
import tempfile
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from huey import SqliteHuey
from huey.consumer import Consumer
from huey.consumer import PausableConsumer
from huey.consumer import Scheduler
from huey.exceptions import RetryTask


QUEUE = 'drain-demo'
CLAIMED = 'demo-claimed-not-running'
RUNNING = 'demo-running'
SCHEDULED = 'demo-scheduled-retry'

executed = []
exec_lock = threading.Lock()
running_started = threading.Event()
running_release = threading.Event()
running_done = threading.Event()
retry_attempts = 0
retry_lock = threading.Lock()


def claimed_task(marker):
    with exec_lock:
        executed.append(('claimed', marker))
    return marker


def running_task(marker):
    running_started.set()
    running_release.wait(15)
    with exec_lock:
        executed.append(('running', marker))
    running_done.set()
    return marker


def retry_task(marker):
    global retry_attempts
    with retry_lock:
        retry_attempts += 1
        attempt = retry_attempts
    if attempt == 1:
        raise RetryTask(delay=0)  # Park in the schedule as a due retry.
    with exec_lock:
        executed.append(('retry', marker))
    return marker


def wait_until(predicate, timeout=15.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.01)
    return predicate()


def check(condition, message):
    if not condition:
        raise AssertionError(message)
    print('  PASS:', message)


class NoopScheduler(Scheduler):
    def loop(self, now=None):
        self.stop_flag.wait(0.05)


class DemoPausableConsumer(PausableConsumer):
    # Neutralize schedule promotion so the scheduled-retry position stays
    # frozen until the handshake; the drain gates come from PausableConsumer.
    scheduler_class = NoopScheduler


def main():
    db_dir = tempfile.mkdtemp(prefix='huey-drain-demo-',
                             dir=os.environ.get('TMPDIR') or None)
    db_path = os.path.join(db_dir, 'shared.db')
    print('Shared SQLite queue:', db_path)

    huey_a = SqliteHuey(name=QUEUE, filename=db_path, utc=False, timeout=10)
    huey_b = SqliteHuey(name=QUEUE, filename=db_path, utc=False, timeout=10)

    claimed_a = huey_a.task()(claimed_task)
    huey_b.task()(claimed_task)
    running_a = huey_a.task()(running_task)
    huey_b.task()(running_task)
    retry_a = huey_a.task()(retry_task)
    huey_b.task()(retry_task)

    consumer_a = DemoPausableConsumer(
        huey_a, workers=3, initial_delay=0.001, max_delay=0.01,
        scheduler_interval=1, periodic=False, check_worker_health=False,
        drain_handshake=True, shutdown_timeout=15)
    drain = consumer_a.drain
    drain.hold_claim(CLAIMED)
    consumer_b = None

    try:
        consumer_a.start()
        huey_a.enqueue(claimed_a.s('c1', id=CLAIMED))
        huey_a.enqueue(running_a.s('c2', id=RUNNING))
        huey_a.enqueue(retry_a.s('c3', id=SCHEDULED))

        print()
        print('[1] Placing one task in each drain position...')
        check(wait_until(lambda: CLAIMED in drain.claimed_ids),
              'c1 is claimed-but-not-running on consumer A')
        check(running_started.wait(5), 'c2 is running on consumer A')
        check(wait_until(lambda: RUNNING in drain.running_ids),
              'c2 is tracked as running')
        check(wait_until(lambda: huey_a.scheduled_count() == 1),
              'c3 is parked as a scheduled retry')

        snapshot = drain.snapshot()
        print('   ', snapshot.summary())
        check(snapshot.claimed_ids == [CLAIMED], 'snapshot classifies claimed')
        check(snapshot.running_ids == [RUNNING], 'snapshot classifies running')
        check(snapshot.scheduled_ids == [SCHEDULED],
              'snapshot classifies scheduled retry')

        print()
        print('[2] Running the optional drain handshake on A...')
        report = drain.handshake()
        print('   ', report.summary())
        check(report.returned_ids == [CLAIMED], 'claimed task returned once')
        check(report.errors == [], 'handshake reported no errors')
        check(wait_until(lambda: drain.claim_acknowledged(CLAIMED)),
              'A parked worker abandoned the returned claim')

        pending_ids = [task.id for task in huey_b.pending()]
        check(pending_ids == [CLAIMED],
              'shared queue holds exactly the returned task: %r' % pending_ids)
        check(not huey_a.return_task(claimed_a.s('c1', id=CLAIMED)),
              'repeating the return is deduplicated (False)')
        check([task.id for task in huey_b.pending()] == [CLAIMED],
              'returned task still appears exactly once after repeat')

        print()
        print('[3] Starting the taking-over consumer B...')
        consumer_b = Consumer(
            huey_b, workers=2, initial_delay=0.001, max_delay=0.01,
            scheduler_interval=1, periodic=False, check_worker_health=False)
        consumer_b.start()

        check(wait_until(lambda: {'c1', 'c3'}.issubset(
            {marker for _, marker in executed})),
            'consumer B took the returned claim (c1) and the due retry (c3)')
        taken = {marker for _, marker in executed}
        check(taken == {'c1', 'c3'},
              'B can only take the two allowed tasks, got %r' % sorted(taken))
        check(huey_b.scheduled_count() == 0 and huey_b.pending_count() == 0,
              'B drained the shared queue and schedule')

        print()
        print('[4] Releasing A in-flight running task c2...')
        running_release.set()
        check(running_done.wait(5), 'A finished its running task c2')
        check(wait_until(lambda: RUNNING not in drain.running_ids),
              'A reports no remaining running tasks')

        markers = [marker for _, marker in executed]
        check(sorted(markers) == ['c1', 'c2', 'c3'],
              'each of the three tasks executed exactly once overall')
        for marker in ('c1', 'c2', 'c3'):
            check(markers.count(marker) == 1, 'task %s ran once' % marker)

        print()
        print('CONFIRMED: A handed off c1 (claimed) and c3 (scheduled')
        print('retry) to B; c2 stayed and completed on A; no task was')
        print('duplicated.')
        return 0
    finally:
        running_release.set()
        if consumer_b is not None:
            consumer_b.stop(graceful=True)
        consumer_a.stop(graceful=True)
        huey_a.storage.close()
        huey_b.storage.close()
        shutil.rmtree(db_dir, ignore_errors=True)


if __name__ == '__main__':
    sys.exit(main())
