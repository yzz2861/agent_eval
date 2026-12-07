import os
import shutil
import tempfile
import unittest

from huey.api import SqliteHuey
from huey.exceptions import HookVersionMismatch
from huey.tests.base import BaseTestCase
from huey.utils import Error


class TestHookResume(BaseTestCase):
    def setUp(self):
        self.tmpdir = tempfile.mkdtemp()
        super(TestHookResume, self).setUp()

    def tearDown(self):
        super(TestHookResume, self).tearDown()
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def get_huey(self):
        db_file = os.path.join(self.tmpdir, 'huey-test.db')
        return SqliteHuey(filename=db_file, utc=False)

    def build_pipeline(self, records, state, **task_kwargs):
        task_kwargs.setdefault('retries', 1)
        task_kwargs.setdefault('resume_hooks', True)

        @self.huey.task(**task_kwargs)
        def move_device(payload):
            records.append(('main', payload))
            return 'mapping:%s' % payload

        @move_device.hook
        def write_mapping(task, value):
            records.append(('hook1', value))

        @move_device.hook
        def sync_audit(task, value):
            records.append(('hook2-attempt',))
            if state.get('fail'):
                raise RuntimeError('audit store offline')
            records.append(('hook2', value))

        @self.huey.task()
        def downstream(value):
            records.append(('downstream', value))

        return move_device, downstream

    def hook_state_key(self, task_id):
        return 'hook:%s' % task_id

    def test_second_hook_fails_then_resumes(self):
        records = []
        state = {'fail': True}
        move_device, downstream = self.build_pipeline(records, state)

        pipe = move_device.s('dev-1').then(downstream)
        task_id = pipe.id
        self.huey.enqueue(pipe)

        # First run: main + hook1 run once, hook2 fails, task is requeued.
        self.assertTrue(self.execute_next() is None)
        self.assertEqual(records, [
            ('main', 'dev-1'),
            ('hook1', 'mapping:dev-1'),
            ('hook2-attempt',),
        ])
        self.assertEqual(len(self.huey), 1)  # Task requeued for retry.

        # Checkpoint saved the main value, hook index and last error.
        saved = self.huey.get(self.hook_state_key(task_id), peek=True)
        self.assertTrue(saved is not None)
        saved_value, hook_idx, last_error, version = saved
        self.assertEqual(saved_value, 'mapping:dev-1')
        self.assertEqual(hook_idx, 1)
        self.assertIn('audit store offline', last_error)
        self.assertEqual(version, ('write_mapping', 'sync_audit'))

        # Let the second hook recover, then retry: resumes at hook stage,
        # so the main function and first hook are not run again.
        state['fail'] = False
        self.assertEqual(self.execute_next(), 'mapping:dev-1')
        self.assertEqual(records, [
            ('main', 'dev-1'),
            ('hook1', 'mapping:dev-1'),
            ('hook2-attempt',),
            ('hook2-attempt',),
            ('hook2', 'mapping:dev-1'),
        ])
        self.assertEqual(sum(1 for r in records if r[0] == 'main'), 1)
        self.assertEqual(sum(1 for r in records if r[0] == 'hook1'), 1)

        # Checkpoint cleared once every required hook succeeded.
        self.assertTrue(
            self.huey.get(self.hook_state_key(task_id), peek=True) is None)

        # The downstream callback was only enqueued after all required
        # hooks succeeded, and receives the original payload.
        self.assertEqual(len(self.huey), 1)
        self.assertTrue(self.execute_next() is None)
        self.assertEqual(records[-1], ('downstream', 'mapping:dev-1'))

    def test_hook_version_mismatch(self):
        records = []
        state = {'fail': True}
        move_device, downstream = self.build_pipeline(records, state)

        pipe = move_device.s('dev-1').then(downstream)
        task_id = pipe.id
        self.huey.enqueue(pipe)
        self.execute_next()
        self.assertEqual(len(records), 3)

        # User changes the hook list before the retry runs.
        @move_device.hook
        def extra_hook(task, value):
            records.append(('extra',))

        state['fail'] = False
        self.assertTrue(self.execute_next() is None)

        # Main function was not re-run; the mismatch was surfaced instead.
        self.assertEqual(sum(1 for r in records if r[0] == 'main'), 1)
        self.assertEqual(len(self.huey), 0)  # Retries exhausted.
        result = self.huey.get(task_id, peek=True)
        self.assertTrue(isinstance(result, Error))
        self.assertIn('version mismatch', result.metadata['error'])
        self.assertIn(HookVersionMismatch.__name__,
                      result.metadata['error'])

        # Stale checkpoint is cleaned up on final failure.
        self.assertTrue(
            self.huey.get(self.hook_state_key(task_id), peek=True) is None)

    def test_optional_hook_failure_does_not_block(self):
        records = []

        @self.huey.task(resume_hooks=True)
        def task_a(n):
            records.append(('main', n))
            return n + 1

        @task_a.hook(required=False)
        def flaky(task, value):
            records.append(('optional',))
            raise RuntimeError('boom')

        @task_a.hook
        def required(task, value):
            records.append(('required', value))

        @self.huey.task()
        def downstream(value):
            records.append(('downstream', value))

        self.huey.enqueue(task_a.s(1).then(downstream))
        self.assertEqual(self.execute_next(), 2)
        self.assertEqual(records, [
            ('main', 1), ('optional',), ('required', 2)])
        self.assertTrue(self.execute_next() is None)
        self.assertEqual(records[-1], ('downstream', 2))

    def test_hook_failure_without_resume_reruns_task(self):
        records = []
        state = {'fail': True}
        move_device, _ = self.build_pipeline(records, state,
                                             resume_hooks=False)

        self.huey.enqueue(move_device.s('dev-1'))
        self.execute_next()
        self.assertEqual(records, [
            ('main', 'dev-1'), ('hook1', 'mapping:dev-1'),
            ('hook2-attempt',)])

        # No checkpoint was saved, so the retry re-runs everything.
        state['fail'] = False
        self.assertEqual(self.execute_next(), 'mapping:dev-1')
        self.assertEqual(sum(1 for r in records if r[0] == 'main'), 2)
        self.assertEqual(sum(1 for r in records if r[0] == 'hook1'), 2)


if __name__ == '__main__':
    unittest.main()
