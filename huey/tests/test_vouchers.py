import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest

from huey.api import crontab
from huey.vouchers import (
    RULE_CONSUME,
    VoucherHuey,
    VoucherPool,
    VoucherWait,
)
from huey.tests.base import BaseTestCase


REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))


def temp_db(prefix='huey-voucher-'):
    directory = tempfile.mkdtemp(prefix=prefix)
    return os.path.join(directory, 'vouchers.db')


class TestVoucherPoolPrimitives(unittest.TestCase):
    def setUp(self):
        self.path = temp_db()
        self.pool = VoucherPool(self.path, name='night')
        self.pool.configure('night', quota=2, retry_wait=0.01)

    def tearDown(self):
        self.pool.close()

    def test_configure_issues_exactly_n_vouchers(self):
        status = self.pool.status('night')
        self.assertEqual(status['tickets_total'], 2)
        self.assertEqual(status['available'], 2)
        # Re-configuring (e.g. process restart) is idempotent.
        self.pool.configure('night', quota=2)
        self.assertEqual(self.pool.status('night')['available'], 2)

    def test_exactly_n_candidates_are_released(self):
        outcomes = [self.pool.claim('night', task_id='c%d' % i)
                    for i in range(5)]
        granted = [r for r in outcomes if r.granted]
        blocked = [r for r in outcomes if not r.granted]
        self.assertEqual(len(granted), 2)
        self.assertEqual(len(blocked), 3)
        for result in blocked:
            self.assertTrue(result.waiting)
            self.assertEqual(result.reason, 'exhausted')
            self.assertGreaterEqual(result.retry_after, 0)
        status = self.pool.status('night')
        self.assertEqual(status['available'], 0)
        self.assertEqual(status['granted'], 2)

    def test_acquire_raises_retry_wait(self):
        self.pool.acquire('night', task_id='a')
        self.pool.acquire('night', task_id='b')
        with self.assertRaises(VoucherWait) as cm:
            self.pool.acquire('night', task_id='c')
        self.assertEqual(cm.exception.group, 'night')
        self.assertEqual(cm.exception.reason, 'exhausted')

    def test_unknown_group_is_open(self):
        result = self.pool.claim('unknown', task_id='x')
        self.assertTrue(result.granted)
        self.assertTrue(result.open_group)
        self.assertEqual(result.reason, 'unconfigured')

    def test_freeze_window_gates_only_inside_window(self):
        path = temp_db()
        pool = VoucherPool(path, name='freeze')
        try:
            pool.configure('day', quota=1, freeze_end=time.time() - 10)
            result = pool.claim('day', task_id='t')
            self.assertTrue(result.granted)
            self.assertEqual(result.reason, 'outside_freeze')

            pool.configure('night', quota=1, freeze_start=time.time() + 60)
            result = pool.claim('night', task_id='t')
            self.assertTrue(result.granted)
            self.assertEqual(result.reason, 'outside_freeze')
        finally:
            pool.close()

    def test_retry_rule_reuse_binds_voucher_to_task(self):
        first = self.pool.claim('night', task_id='order-1')
        self.assertTrue(first.granted)
        self.pool.on_executing('order-1')
        self.pool.on_failed('order-1', error=RuntimeError('boom'))
        self.pool.on_retrying('order-1')

        retry = self.pool.claim('night', task_id='order-1')
        self.assertTrue(retry.granted)
        self.assertTrue(retry.reused)
        self.assertEqual(retry.voucher.id, first.voucher.id)
        self.assertEqual(retry.attempt, 1)

        self.pool.on_executing('order-1')
        self.pool.on_succeeded('order-1')
        status = self.pool.status('night')
        self.assertEqual(status['used'], 1)
        self.assertEqual(status['available'], 1)
        self.assertEqual(status['real_executions'], 2)

    def test_retry_rule_consume_burns_a_voucher_per_attempt(self):
        path = temp_db()
        pool = VoucherPool(path, name='consume')
        try:
            pool.configure('night', quota=2, retry_rule=RULE_CONSUME,
                          retry_wait=0.01)
            first = pool.claim('night', task_id='order-2')
            pool.on_executing('order-2')
            pool.on_failed('order-2', error=RuntimeError('boom'))
            pool.on_retrying('order-2')
            retry = pool.claim('night', task_id='order-2')
            self.assertTrue(retry.granted)
            self.assertFalse(retry.reused)
            self.assertNotEqual(retry.voucher.id, first.voucher.id)
            pool.on_executing('order-2')
            pool.on_succeeded('order-2')
            status = pool.status('night')
            self.assertEqual(status['used'], 2)
            self.assertEqual(status['available'], 0)
        finally:
            pool.close()

    def test_wait_for_voucher_blocks_until_released(self):
        self.pool.configure('wait', quota=1, retry_wait=0.01)
        held = self.pool.claim('wait', task_id='holder')
        self.assertTrue(held.granted)

        def release_soon():
            time.sleep(0.15)
            self.pool.on_executing('holder')
            self.pool.on_succeeded('holder')

            self.pool.configure('wait', quota=2)

        thread = threading.Thread(target=release_soon)
        thread.start()
        result = self.pool.wait_for_voucher('wait', task_id='waiter',
                                           timeout=3, poll=0.01)
        thread.join()
        self.assertTrue(result.granted)
        self.assertEqual(result.task_id, 'waiter')

    def test_concurrent_claims_never_exceed_quota(self):
        path = temp_db()
        quota = 4
        pool = VoucherPool(path, name='race')
        pool.configure('race', quota=quota, retry_wait=0.01)
        pool.close()

        barrier = threading.Barrier(8)
        results = []
        results_lock = threading.Lock()

        def worker(index):
            local = VoucherPool(path, name='race', create=False)
            try:
                barrier.wait()
                outcome = local.claim('race', task_id='t%d' % index)
                with results_lock:
                    results.append(outcome.granted)
            finally:
                local.close()

        threads = [threading.Thread(target=worker, args=(i,))
                   for i in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(15)
        self.assertEqual(len(results), 8)
        self.assertEqual(sum(1 for granted in results if granted), quota)

        checker = VoucherPool(path, name='race')
        try:
            status = checker.status('race')
            self.assertEqual(status['available'], 0)
            self.assertEqual(status['granted'] + status['used'], quota)
        finally:
            checker.close()

    def test_last_voucher_race_third_operation_waits(self):
        path = temp_db()
        pool = VoucherPool(path, name='last')
        pool.configure('last', quota=1, retry_wait=0.02)
        pool.close()

        barrier = threading.Barrier(2)
        winners = []
        losers = []
        lock = threading.Lock()

        def contender(index):
            local = VoucherPool(path, name='last', create=False)
            try:
                barrier.wait()
                outcome = local.claim('last', task_id='race-%d' % index)
                with lock:
                    if outcome.granted:
                        winners.append(index)
                    else:
                        losers.append(outcome)
            finally:
                local.close()

        threads = [threading.Thread(target=contender, args=(i,))
                   for i in range(2)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(15)

        self.assertEqual(len(winners), 1)
        self.assertEqual(len(losers), 1)
        waiting = losers[0]
        self.assertTrue(waiting.waiting)
        self.assertEqual(waiting.reason, 'exhausted')

        third = VoucherPool(path, name='last')
        try:
            outcome = third.claim('last', task_id='third')
            self.assertFalse(outcome.granted)
            self.assertTrue(outcome.waiting)
            with self.assertRaises(VoucherWait):
                third.acquire('last', task_id='third-2')
        finally:
            third.close()

    def test_restart_persistence_and_reconcile(self):
        self.pool.claim('night', task_id='a')
        self.pool.on_executing('a')
        self.pool.on_succeeded('a')
        self.pool.claim('night', task_id='b')
        self.pool.on_executing('b')
        self.pool.on_succeeded('b')
        self.pool.claim('night', task_id='c')  # blocked, wait row written
        self.pool.close()

        reopened = VoucherPool(self.path, name='night')
        try:
            report = reopened.reconcile()
            account = report.groups['night']
            self.assertEqual(account.real_executions, 2)
            self.assertEqual(account.succeeded, 2)
            self.assertEqual(account.used, 2)
            self.assertEqual(account.available, 0)
            self.assertEqual(reopened.status('night')['waiting_events'], 1)
            self.assertEqual(account.issues, [])
        finally:
            reopened.close()

    def test_reconcile_repairs_orphan_grant(self):
        result = self.pool.claim('night', task_id='ghost')
        self.assertTrue(result.granted)
        # Simulate a process killed after claim but before any real run.
        self.pool.close()

        reopened = VoucherPool(self.path, name='night')
        try:
            report = reopened.reconcile()
            account = report.groups['night']
            self.assertEqual(account.orphan_vouchers, 1)
            self.assertTrue(any('without a real execution' in issue
                               for issue in account.issues))

            repaired = reopened.reconcile(repair=True)
            repaired_account = repaired.groups['night']
            self.assertEqual(repaired_account.orphan_vouchers, 0)
            self.assertEqual(repaired_account.available, 2)
            self.assertEqual(repaired_account.granted, 0)
            # The refunded voucher can be claimed by a real candidate.
            next_claim = reopened.claim('night', task_id='real')
            self.assertTrue(next_claim.granted)
        finally:
            reopened.close()


class TestVoucherHueyIntegration(BaseTestCase):
    def get_huey(self):
        self.db_path = temp_db(prefix='huey-voucher-huey-')
        return VoucherHuey(
            name='night', filename=self.db_path, utc=False,
            voucher_groups={'night': {'quota': 2, 'retry_wait': 0.02}})

    def tearDown(self):
        try:
            self.huey.storage.close()
        finally:
            super(TestVoucherHueyIntegration, self).tearDown()

    def test_exactly_two_tasks_released_and_others_wait(self):
        ran = []
        ran_lock = threading.Lock()

        @self.huey.task(voucher_group='night')
        def night_job(order_id):
            with ran_lock:
                ran.append(order_id)
            return order_id * 10

        results = [night_job(i) for i in range(3)]
        self.assertEqual(self.huey.pending_count(), 3)

        task1 = self.huey.dequeue()
        self.assertIsNotNone(task1)
        self.assertEqual(self.huey.execute(task1), 0)
        task2 = self.huey.dequeue()
        self.assertIsNotNone(task2)
        self.assertEqual(self.huey.execute(task2), 10)

        # Third contender: no voucher -> retry-wait outcome at storage level.
        blocked = self.huey.dequeue()
        self.assertIsNone(blocked)
        self.assertEqual(self.huey.pending_count(), 1)
        wait_events = self.huey.storage.wait_events('night')
        self.assertGreaterEqual(len(wait_events), 1)

        # One more poll keeps the candidate queued and records another wait.
        self.assertIsNone(self.huey.dequeue())
        self.assertEqual(self.huey.pending_count(), 1)

        status = self.huey.voucher_status('night')
        self.assertEqual(status['used'], 2)
        self.assertEqual(status['real_executions'], 2)
        self.assertEqual(status['available'], 0)
        self.assertEqual(sorted(ran), [0, 1])
        self.assertEqual([r.get() for r in results[:2]], [0, 10])

    def test_threaded_storage_dequeue_race_releases_exact_quota(self):
        race_path = temp_db(prefix='huey-voucher-thread-')
        race_huey = VoucherHuey(
            name='raceq', filename=race_path, utc=False,
            voucher_groups={'raceq': {'quota': 3, 'retry_wait': 0.01}})
        try:
            @race_huey.task(voucher_group='raceq', name='thread_race_job')
            def race_job(order_id):
                return order_id

            for order_id in range(6):
                race_job(order_id)

            barrier = threading.Barrier(6)
            outcomes = []
            outcomes_lock = threading.Lock()

            def consume():
                barrier.wait()
                task = race_huey.dequeue()
                with outcomes_lock:
                    outcomes.append(task)

            threads = [threading.Thread(target=consume) for _ in range(6)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(20)
            self.assertFalse(any(thread.is_alive() for thread in threads))

            released = [task for task in outcomes if task is not None]
            waiting = [task for task in outcomes if task is None]
            self.assertEqual(len(released), 3)
            self.assertEqual(len(waiting), 3)
            self.assertEqual(len({task.id for task in released}), 3)
            self.assertEqual(race_huey.pending_count(), 3)
            self.assertGreaterEqual(
                len(race_huey.storage.wait_events('raceq')), 3)
            status = race_huey.voucher_status('raceq')
            self.assertEqual(status['available'], 0)
            self.assertEqual(status['granted'], 3)
        finally:
            race_huey.storage.close()

    def test_park_deferred_moves_waiting_candidate_to_schedule(self):

        import datetime
        park_path = temp_db(prefix='huey-voucher-park-')
        park_huey = VoucherHuey(
            name='park', filename=park_path, utc=False, park_deferred=True,
            voucher_groups={'park': {'quota': 1, 'retry_wait': 0.02}})
        try:
            @park_huey.task(voucher_group='park', name='parked_job')
            def parked_job(order_id):
                return order_id

            parked_job(1)
            parked_job(2)
            first = park_huey.dequeue()
            self.assertIsNotNone(first)
            park_huey.execute(first)

            second = park_huey.dequeue()
            self.assertIsNone(second)
            self.assertEqual(park_huey.pending_count(), 0)
            self.assertEqual(park_huey.scheduled_count(), 1)

            scheduled = park_huey.scheduled()
            self.assertEqual(len(scheduled), 1)
            self.assertEqual(scheduled[0].args, (2,))

            future = park_huey._get_timestamp() + datetime.timedelta(seconds=10)
            due = park_huey.read_schedule(future)
            self.assertEqual(len(due), 1)
            self.assertEqual(due[0].id, scheduled[0].id)
        finally:
            park_huey.storage.close()

    def test_schedule_and_periodic_plans_keep_writing_while_frozen(self):
        @self.huey.task(voucher_group='night')
        def plain_job():
            return 'ok'

        @self.huey.periodic_task(crontab(minute='*'),
                                 voucher_group='night', name='night_tick')
        def night_tick():
            return 'tick'

        # Explicit future plan records continue to be written/read.
        task = plain_job.s(delay=3600)
        self.huey.add_schedule(task)
        self.assertEqual(self.huey.scheduled_count(), 1)
        self.assertEqual(len(self.huey.scheduled()), 1)

        now = self.huey._get_timestamp()
        periodic = self.huey.read_periodic(now)
        self.assertEqual(len(periodic), 1)
        self.assertEqual(type(periodic[0]).__name__, 'night_tick')

        # The scheduler enqueues periodic plans even while the freeze gate is
        # armed; admission itself remains voucher-controlled.
        from huey.consumer import Scheduler
        stop_flag = threading.Event()
        scheduler = Scheduler(self.huey, stop_flag, interval=1,
                              periodic=True)
        scheduler.enqueue_periodic_tasks(now)
        self.assertEqual(self.huey.pending_count(), 1)
        enqueued = self.huey.dequeue()
        self.assertIsNotNone(enqueued)
        group = self.huey._resolve_voucher_group(
            self.huey.serialize_task(enqueued))
        self.assertEqual(group, 'night')

    def test_retry_under_reuse_rule_consumes_one_voucher(self):
        calls = {'n': 0}

        @self.huey.task(retries=1, retry_delay=0, voucher_group='night',
                        name='reuse_retry_job')
        def flaky_job():
            calls['n'] += 1
            if calls['n'] == 1:
                raise ValueError('first attempt fails')
            return 'done'

        result = flaky_job()
        first = self.huey.dequeue()
        self.assertIsNotNone(first)
        self.assertIsNone(self.huey.execute(first))  # failure -> retry queue
        self.assertEqual(calls['n'], 1)
        self.assertEqual(self.huey.pending_count(), 1)

        second = self.huey.dequeue()
        self.assertEqual(second.id, first.id)
        self.assertEqual(self.huey.execute(second), 'done')
        self.assertEqual(calls['n'], 2)

        status = self.huey.voucher_status('night')
        self.assertEqual(status['used'], 1)
        self.assertEqual(status['real_executions'], 2)
        self.assertEqual(status['available'], 1)
        self.assertEqual(result.get(), 'done')

    def test_retry_under_consume_rule_needs_second_voucher(self):
        self.huey.configure_voucher_group(
            'night', quota=2, retry_rule=RULE_CONSUME, retry_wait=0.01)
        calls = {'n': 0}

        @self.huey.task(retries=1, retry_delay=0, voucher_group='night',
                        name='consume_retry_job')
        def flaky_job():
            calls['n'] += 1
            if calls['n'] == 1:
                raise ValueError('first attempt fails')
            return 'done'

        flaky_job()
        first = self.huey.dequeue()
        self.assertIsNone(self.huey.execute(first))
        second = self.huey.dequeue()
        self.assertIsNotNone(second)
        self.assertEqual(self.huey.execute(second), 'done')

        status = self.huey.voucher_status('night')
        self.assertEqual(status['used'], 2)
        self.assertEqual(status['available'], 0)

    def test_consumer_runs_exactly_quota_tasks(self):
        ran = []
        lock = threading.Lock()
        self.huey.storage.park_deferred = True

        @self.huey.task(voucher_group='night', name='consumer_night_job')
        def consumer_job(order_id):
            with lock:
                ran.append(order_id)
            time.sleep(0.02)
            return order_id

        for order_id in range(4):
            consumer_job(order_id)

        consumer = self.huey.create_consumer(
            workers=2, periodic=False, initial_delay=0.02, max_delay=0.05,
            scheduler_interval=1, check_worker_health=False)
        consumer.start()
        try:
            deadline = time.monotonic() + 15
            while time.monotonic() < deadline and len(ran) < 2:
                time.sleep(0.05)
            self.assertEqual(len(ran), 2,
                             'expected exactly two runs, got %r' % ran)
            # Give any over-eager contender a moment to prove it is gated.
            time.sleep(1.2)
            self.assertEqual(sorted(ran), [0, 1])
        finally:
            consumer.stop(graceful=True)

        status = self.huey.voucher_status('night')
        self.assertEqual(status['used'], 2)

    def test_restart_reconcile_with_retained_plan(self):
        @self.huey.task(voucher_group='night', name='restart_job')
        def restart_job(order_id):
            return order_id

        restart_job(1)
        restart_job(2)
        restart_job(3)

        for expected in (1, 2):
            task = self.huey.dequeue()
            self.assertIsNotNone(task)
            self.huey.execute(task)
        self.assertIsNone(self.huey.dequeue())  # third waits in queue

        report = self.huey.reconcile_vouchers()
        account = report.groups['night']
        self.assertEqual(account.real_executions, 2)
        self.assertEqual(account.used, 2)
        self.assertEqual(account.pending_candidates, 1)
        self.assertEqual(account.retained_plans, 0)

        # A fresh process-equivalent: new Huey/storage on the same database.
        self.huey.storage.close()
        restarted = VoucherHuey(
            name='night', filename=self.db_path, utc=False,
            voucher_groups={'night': {'quota': 2, 'retry_wait': 0.02}})
        # A real process restart re-registers task classes from app code.
        @restarted.task(name='restart_job', voucher_group='night')
        def restart_job_reloaded(order_id):
            return order_id
        try:
            report2 = restarted.reconcile_vouchers()
            account2 = report2.groups['night']
            self.assertEqual(account2.real_executions, 2)
            self.assertEqual(account2.used, 2)
            self.assertEqual(account2.available, 0)
            self.assertEqual(account2.pending_candidates, 1)
            self.assertEqual(account2.issues, [])

            # Ending the freeze lifts the gate; the retained candidate flows.
            restarted.configure_voucher_group(
                'night', quota=2, freeze_end=time.time() - 1)
            candidate = restarted.dequeue()
            self.assertIsNotNone(candidate)
            self.assertEqual(candidate.args, (3,))
            self.assertEqual(restarted.execute(candidate), 3)
        finally:
            restarted.storage.close()


class TestVoucherCrossProcess(unittest.TestCase):
    def _run_script(self, code, timeout=30):
        env = dict(os.environ)
        env['PYTHONPATH'] = REPO_ROOT + os.pathsep + env.get('PYTHONPATH', '')
        proc = subprocess.run([sys.executable, '-c', code], cwd=REPO_ROOT,
                              env=env, capture_output=True, text=True,
                              timeout=timeout)
        self.assertEqual(proc.returncode, 0,
                         'subprocess failed: %s\n%s' %
                         (proc.stdout, proc.stderr))
        return proc.stdout.strip().splitlines()[-1]

    def test_claim_race_across_processes(self):
        path = temp_db(prefix='huey-voucher-mp-')
        pool = VoucherPool(path, name='mp')
        pool.configure('mp', quota=3, retry_wait=0.01)
        pool.close()

        code = (
            'import json, os, sys\n'
            'from huey.vouchers import VoucherPool\n'
            'path, group = sys.argv[1], sys.argv[2]\n'
            'pool = VoucherPool(path, name="mp")\n'
            'granted = 0\n'
            'for i in range(2):\n'
            '    r = pool.claim(group, task_id="p%s-%d" % (os.getpid(), i))\n'
            '    granted += 1 if r.granted else 0\n'
            'print("RESULT " + json.dumps({"granted": granted}))\n'
        )
        env = dict(os.environ)
        env['PYTHONPATH'] = REPO_ROOT
        procs = []
        for _ in range(5):
            procs.append(subprocess.Popen(
                [sys.executable, '-c', code, path, 'mp'], cwd=REPO_ROOT,
                env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                text=True))
        total_granted = 0
        for proc in procs:
            stdout, stderr = proc.communicate(timeout=30)
            self.assertEqual(proc.returncode, 0, stderr)
            line = [ln for ln in stdout.splitlines() if ln.startswith('RESULT ')][-1]
            total_granted += json.loads(line[len('RESULT '):])['granted']
        self.assertEqual(total_granted, 3)

    def test_restart_reconcile_in_new_process(self):
        path = temp_db(prefix='huey-voucher-restart-')
        huey = VoucherHuey(
            name='night', filename=path, utc=False,
            voucher_groups={'night': {'quota': 2}})

        @huey.task(voucher_group='night', name='mp_restart_job')
        def job(i):
            return i

        for i in range(2):
            job(i)
        for _ in range(2):
            task = huey.dequeue()
            self.assertIsNotNone(task)
            huey.execute(task)
        huey.storage.close()

        code = (
            'import json, sys\n'
            'from huey.vouchers import VoucherPool\n'
            'pool = VoucherPool(sys.argv[1], name="night")\n'
            'report = pool.reconcile().to_dict()\n'
            'print("REPORT " + json.dumps(report["groups"]["night"]))\n'
        )
        env = dict(os.environ)
        env['PYTHONPATH'] = REPO_ROOT
        proc = subprocess.run([sys.executable, '-c', code, path],
                              cwd=REPO_ROOT, env=env,
                              capture_output=True, text=True, timeout=30)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        line = [ln for ln in proc.stdout.splitlines()
                if ln.startswith('REPORT ')][-1]
        account = json.loads(line[len('REPORT '):])
        self.assertEqual(account['real_executions'], 2)
        self.assertEqual(account['used'], 2)
        self.assertEqual(account['available'], 0)


if __name__ == '__main__':
    unittest.main()
