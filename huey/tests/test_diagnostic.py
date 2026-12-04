import datetime
import os
import shutil
import tempfile
import unittest

from unittest import mock

import huey
from huey.api import MemoryHuey
from huey.api import Huey
from huey.api import SqliteHuey
from huey.api import TaskDiagnostic
from huey.tests.base import BaseTestCase


class FakeClock(object):
    """Mutable clock usable in place of huey.api.utcnow / huey.utils.utcnow."""

    def __init__(self, start):
        self.now = start

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += datetime.timedelta(seconds=seconds)


ALIAS_METHODS = (
    'diagnose', 'task_diagnose', 'task_diagnostic', 'task_diagnosis',
    'get_task_diagnostic', 'inspect_task', 'task_status',
    'get_task_status', 'task_location', 'get_task_location',
    'get_task_info')


class DiagnosticScenarioTests(object):
    """Shared scenario suite run against both Memory and SQLite storage."""

    def test_diagnostic_is_exported(self):
        self.assertIs(huey.TaskDiagnostic, TaskDiagnostic)

    def test_eta_reason_for_future_scheduled_task_in_queue(self):
        @self.huey.task()
        def eta_task(value):
            return value

        result = eta_task.schedule(delay=3600)
        diag = self.huey.diagnose_task(result.id)

        self.assertIsInstance(diag, TaskDiagnostic)
        self.assertEqual(diag['task_id'], result.id)
        self.assertEqual(diag.task_id, result.id)
        self.assertEqual(diag['state'], 'scheduled')
        self.assertEqual(diag['status'], 'scheduled')
        self.assertEqual(diag.state, 'scheduled')
        self.assertEqual(diag['reason'], 'eta')
        self.assertEqual(diag.reason, 'eta')
        self.assertEqual(diag['location'], 'queue')
        self.assertFalse(diag['due'])
        self.assertIsNotNone(diag['eta'])
        self.assertIsNone(diag['revocation'])
        self.assertTrue(diag['found'])
        self.assertTrue(diag['determinable'])
        self.assertIn('future ETA', diag['detail'])
        self.assertEqual(diag.to_dict()['reason'], 'eta')

        # The scheduled task lives in the queue with a future eta until a
        # worker picks it up and moves it to the schedule.
        self.assertEqual(self.huey.pending_count(), 1)
        self.assertEqual(self.huey.scheduled_count(), 0)

        # Repeated read-only queries must not move or consume anything.
        for _ in range(4):
            repeated = self.huey.diagnose_task(result.id)
            self.assertEqual(repeated['reason'], 'eta')
        self.assertEqual(self.huey.pending_count(), 1)
        self.assertEqual(self.huey.scheduled_count(), 0)

        # The Result wrapper is accepted as well.
        self.assertEqual(self.huey.diagnose_task(result)['reason'], 'eta')

    def test_eta_reason_after_task_moved_to_schedule(self):
        @self.huey.task()
        def eta_task():
            return 1

        result = eta_task.schedule(delay=3600)
        self.assertTrue(self.execute_next() is None)

        self.assertEqual(self.huey.pending_count(), 0)
        self.assertEqual(self.huey.scheduled_count(), 1)

        diag = self.huey.diagnose_task(result.id)
        self.assertEqual(diag['state'], 'scheduled')
        self.assertEqual(diag['reason'], 'eta')
        self.assertEqual(diag['location'], 'schedule')
        self.assertFalse(diag['due'])

        for _ in range(3):
            self.assertEqual(self.huey.diagnose_task(result.id)['reason'],
                             'eta')
        self.assertEqual(self.huey.scheduled_count(), 1)
        self.assertEqual(self.huey.pending_count(), 0)

    def test_retry_backoff_reason(self):
        runs = []

        @self.huey.task(retries=2, retry_delay=3600, retry_backoff=2)
        def flaky_task():
            runs.append(1)
            raise ValueError('boom')

        result = flaky_task()
        self.assertTrue(self.execute_next() is None)
        self.assertEqual(len(runs), 1)
        self.assertEqual(self.huey.pending_count(), 0)
        self.assertEqual(self.huey.scheduled_count(), 1)

        diag = self.huey.diagnose_task(result.id)
        self.assertEqual(diag['state'], 'scheduled')
        self.assertEqual(diag['reason'], 'retry_backoff')
        self.assertEqual(diag['location'], 'schedule')
        self.assertFalse(diag['due'])
        self.assertEqual(diag['result_kind'], 'error')
        self.assertIsNotNone(diag['result'])
        self.assertEqual(diag['result'].metadata['task_id'], result.id)
        # The retry copy carries the decremented retry count and the grown
        # backoff delay, exactly as serialized by _requeue_task().
        self.assertEqual(diag['retries'], 1)
        self.assertEqual(diag['retry_delay'], 7200)
        self.assertEqual(diag['retry_backoff'], 2)

        pending_before = self.huey.pending_count()
        scheduled_before = self.huey.scheduled_count()
        for _ in range(4):
            repeated = self.huey.task_diagnostic(result.id)
            self.assertEqual(repeated['reason'], 'retry_backoff')
        self.assertEqual(self.huey.pending_count(), pending_before)
        self.assertEqual(self.huey.scheduled_count(), scheduled_before)

    def test_revoked_once_reason_matches_real_execution(self):
        runs = []

        @self.huey.task()
        def revoked_task():
            runs.append('ran')
            return 1

        result = revoked_task(1)
        result.revoke()  # Result.revoke defaults to revoke_once=True.

        diag = self.huey.diagnose_task(result.id)
        self.assertEqual(diag['state'], 'revoked')
        self.assertEqual(diag['reason'], 'revoked')
        self.assertTrue(diag['revoked'])
        self.assertTrue(diag['revocation']['once'])
        self.assertEqual(diag['revocation']['key'], 'r:%s' % result.id)

        # Peek-only diagnosis must not consume the revoke-once flag.
        for _ in range(3):
            self.assertEqual(self.huey.diagnose_task(result.id)['reason'],
                             'revoked')
        self.assertEqual(self.huey.pending_count(), 1)

        # The real execution path applies the same revocation decision and
        # skips the task without running the body.
        self.assertTrue(self.execute_next() is None)
        self.assertEqual(runs, [])

        # The non-peek execution check consumed the one-shot revocation.
        after = self.huey.diagnose_task(result.id)
        self.assertNotEqual(after['reason'], 'revoked')

    def test_revoked_by_id_persistent_reason_matches_execution(self):
        runs = []

        @self.huey.task()
        def revoked_task():
            runs.append(1)

        result = revoked_task(1)
        self.huey.revoke_by_id(result.id)

        diag = self.huey.diagnose_task(result.id)
        self.assertEqual(diag['reason'], 'revoked')
        self.assertFalse(diag['revocation']['once'])
        self.assertIsNone(diag['revocation']['until'])

        self.assertTrue(self.execute_next() is None)
        self.assertEqual(runs, [])

        # A persistent revocation keeps blocking later inspections/copies.
        self.assertEqual(self.huey.diagnose_task(result.id)['reason'],
                         'revoked')
        self.assertTrue(self.huey.is_revoked(result.id, peek=True))

    def test_class_level_revocation_detected_via_payload(self):
        @self.huey.task()
        def class_revoked_task():
            return 1

        class_revoked_task.revoke()  # Revoke every invocation of the class.
        first = class_revoked_task(1)
        second = class_revoked_task(2)

        expected_key = self.huey._task_key(class_revoked_task.task_class,
                                           'rt')
        for result in (first, second):
            diag = self.huey.diagnose_task(result.id)
            self.assertEqual(diag['reason'], 'revoked')
            self.assertEqual(diag['revocation']['key'], expected_key)

        self.assertEqual(self.huey.pending_count(), 2)
        for _ in range(2):
            self.assertEqual(self.huey.diagnose_task(first.id)['reason'],
                             'revoked')
        self.assertEqual(self.huey.pending_count(), 2)

    def test_unknown_task_is_explicitly_indeterminate(self):
        diag = self.huey.diagnose_task('never-enqueued-id')
        self.assertEqual(diag['state'], 'unknown')
        self.assertEqual(diag['status'], 'unknown')
        self.assertEqual(diag['reason'], 'unknown')
        self.assertFalse(diag['found'])
        self.assertFalse(diag['determinable'])
        self.assertIsNone(diag['location'])
        self.assertIn('not found', diag['detail'])

        for method_name in ALIAS_METHODS:
            method = getattr(self.huey, method_name)
            self.assertEqual(method('never-enqueued-id')['reason'],
                             'unknown', msg=method_name)

    def test_completed_success_result_is_reused(self):
        @self.huey.task()
        def add_task(value):
            return value + 1

        result = add_task(41)
        self.assertEqual(self.execute_next(), 42)

        diag = self.huey.diagnose_task(result.id)
        self.assertEqual(diag['state'], 'finished')
        self.assertEqual(diag['reason'], 'completed')
        self.assertEqual(diag['result_kind'], 'success')
        self.assertEqual(diag['result'], 42)
        self.assertIsNone(diag['location'])

    def test_terminal_error_result_is_reused(self):
        @self.huey.task(retries=0)
        def failing_task():
            raise ValueError('terminal')

        result = failing_task()
        self.assertTrue(self.execute_next() is None)

        diag = self.huey.diagnose_task(result.id)
        self.assertEqual(diag['state'], 'finished')
        self.assertEqual(diag['reason'], 'failed')
        self.assertEqual(diag['result_kind'], 'error')
        self.assertEqual(diag['result'].metadata['error'],
                         "ValueError('terminal')")
        self.assertEqual(self.huey.pending_count(), 0)
        self.assertEqual(self.huey.scheduled_count(), 0)

    def test_explicit_timestamp_drives_eta_decision(self):
        @self.huey.task()
        def timed_task():
            return 1

        eta = datetime.datetime(2030, 1, 1, 0, 0, 0)
        result = timed_task.schedule(eta=eta)

        before_eta = self.huey.diagnose_task(
            result.id, timestamp=datetime.datetime(2029, 1, 1))
        self.assertEqual(before_eta['reason'], 'eta')
        self.assertFalse(before_eta['due'])

        after_eta = self.huey.diagnose_task(
            result.id, timestamp=datetime.datetime(2031, 1, 1))
        self.assertEqual(after_eta['reason'], 'ready')
        self.assertTrue(after_eta['due'])

        self.assertEqual(self.huey.pending_count(), 1)


class TestMemoryDiagnostic(DiagnosticScenarioTests, BaseTestCase):
    def get_huey(self):
        return MemoryHuey(utc=False)


class TestSqliteDiagnostic(DiagnosticScenarioTests, BaseTestCase):
    def setUp(self):
        self.db_dir = tempfile.mkdtemp(
            prefix='huey-diagnostic-',
            dir=os.environ.get('TMPDIR') or None)
        self.db_file = os.path.join(self.db_dir, 'huey-diagnostic.db')
        super(TestSqliteDiagnostic, self).setUp()

    def get_huey(self):
        return SqliteHuey(name='diagnostic', filename=self.db_file,
                          utc=False)

    def tearDown(self):
        try:
            self.huey.storage.close()
        finally:
            super(TestSqliteDiagnostic, self).tearDown()
            shutil.rmtree(self.db_dir, ignore_errors=True)


class FakeClockReadOnlyTests(unittest.TestCase):
    """
    Advance a fake clock around repeated diagnoses and prove the read-only
    contract holds for both Memory and SQLite storage.
    """

    def setUp(self):
        self.clock = FakeClock(datetime.datetime(2026, 6, 1, 12, 0, 0))
        self.tmpdir = tempfile.mkdtemp(
            prefix='huey-diagnostic-clock-',
            dir=os.environ.get('TMPDIR') or None)
        self.patchers = [
            mock.patch('huey.api.utcnow', self.clock),
            mock.patch('huey.utils.utcnow', self.clock),
        ]
        for patcher in self.patchers:
            patcher.start()

    def tearDown(self):
        for patcher in reversed(self.patchers):
            patcher.stop()
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def _build_huey(self, backend):
        if backend == 'memory':
            return MemoryHuey(name='diagnostic-clock', utc=True), None
        path = os.path.join(self.tmpdir, 'clock-diagnostic.db')
        return SqliteHuey(name='diagnostic-clock', filename=path,
                          utc=True), path

    def _assert_backend(self, backend):
        huey, db_path = self._build_huey(backend)
        try:
            @huey.task()
            def eta_job():
                return 1

            eta_result = eta_job.schedule(delay=3600)
            eta_id = eta_result.id
            queue_before = huey.pending_count()
            schedule_before = huey.scheduled_count()

            self.assertEqual(huey.diagnose_task(eta_id)['reason'], 'eta')
            for _ in range(2):
                huey.diagnose_task(eta_id)
                self.clock.advance(1800)
                self.assertEqual(
                    huey.diagnose_task(eta_id)['task_id'], eta_id)

            self.assertEqual(huey.pending_count(), queue_before)
            self.assertEqual(huey.scheduled_count(), schedule_before)

            self.clock.advance(2000)
            due_diag = huey.diagnose_task(eta_id)
            self.assertTrue(due_diag['due'])
            self.assertEqual(huey.pending_count(), queue_before)
            self.assertEqual(huey.scheduled_count(), schedule_before)

            # Clear the ETA fixture so the retry section dequeues its own task.
            huey.flush()

            @huey.task(retries=2, retry_delay=60)
            def retry_job():
                raise ValueError('clock retry boom')

            retry_result = retry_job()
            retry_task = huey.dequeue()
            huey.execute(retry_task)
            retry_diag = huey.diagnose_task(retry_result.id)
            self.assertEqual(retry_diag['reason'], 'retry_backoff')

            counts = (huey.pending_count(), huey.scheduled_count())
            self.clock.advance(30)
            for _ in range(4):
                huey.diagnose_task(retry_result.id)
            self.assertEqual(
                (huey.pending_count(), huey.scheduled_count()), counts)

            runs = []

            @huey.task()
            def revoked_job():
                runs.append(1)

            revoked_result = revoked_job(1)
            huey.revoke_by_id(revoked_result.id)
            self.assertEqual(
                huey.diagnose_task(revoked_result.id)['reason'], 'revoked')
            queue_with_revoked = huey.pending_count()
            huey.diagnose_task(revoked_result.id)
            self.assertEqual(huey.pending_count(), queue_with_revoked)

            revoked_task = huey.dequeue()
            huey.execute(revoked_task)
            self.assertEqual(runs, [])
        finally:
            if db_path is not None:
                huey.storage.close()
                for suffix in ('', '-wal', '-shm'):
                    leftover = db_path + suffix
                    if os.path.exists(leftover):
                        os.unlink(leftover)
            else:
                huey.flush()

    def test_memory_storage_fake_clock_read_only(self):
        self._assert_backend('memory')

    def test_sqlite_storage_fake_clock_read_only(self):
        self._assert_backend('sqlite')


class TestDiagnosticWithoutResults(unittest.TestCase):
    def test_retry_backoff_inferred_from_retry_config(self):
        huey = MemoryHuey(results=False, utc=False)
        runs = []

        @huey.task(retries=2, retry_delay=3600)
        def flaky_task():
            runs.append(1)
            raise ValueError('no result stored')

        enqueued = flaky_task.s()
        result_id = enqueued.id
        huey.enqueue(enqueued)
        task = huey.dequeue()
        self.assertTrue(huey.execute(task) is None)
        self.assertEqual(len(runs), 1)

        diag = huey.diagnose_task(result_id)
        self.assertEqual(diag['reason'], 'retry_backoff')
        self.assertEqual(diag['location'], 'schedule')
        self.assertIsNone(diag['result_kind'])
        self.assertEqual(huey.scheduled_count(), 1)

        for _ in range(3):
            huey.diagnose_task(result_id)
        self.assertEqual(huey.scheduled_count(), 1)
        self.assertEqual(huey.pending_count(), 0)


class TestDiagnosticAliases(unittest.TestCase):
    def test_alias_methods_share_implementation(self):
        huey = MemoryHuey(utc=False)
        for method_name in ALIAS_METHODS:
            self.assertIs(getattr(Huey, method_name), Huey.diagnose_task)
            self.assertEqual(
                getattr(huey, method_name)('missing')['reason'], 'unknown')


if __name__ == '__main__':
    unittest.main()
