import os
import shutil
import tempfile
import unittest

from huey import ActionState
from huey import MemoryHuey
from huey import SqliteHuey
from huey.tests.base import BaseTestCase


class TestActionStates(BaseTestCase):
    def test_prepare_dispatch_confirm(self):
        @self.huey.task(context=True)
        def action_task(action_id, task=None):
            return self.huey.prepare_action(action_id, task=task)

        task = action_task.s('slot-1')
        record = self.huey.prepare_action('slot-1', task=task)
        self.assertEqual(record.state, ActionState.PREPARED)
        self.assertTrue(record.can_dispatch)
        self.assertFalse(record.needs_reconciliation)
        self.assertFalse(record.must_not_repeat)

        record = self.huey.begin_action('slot-1', task=task)
        self.assertEqual(record.state, ActionState.PENDING_RECONCILIATION)
        self.assertFalse(record.can_dispatch)
        self.assertTrue(record.needs_reconciliation)
        self.assertTrue(record.must_not_repeat)
        self.assertEqual(record.attempts, 1)

        record = self.huey.confirm_action('slot-1', task=task,
                                          receipt={'accepted': True})
        self.assertEqual(record.state, ActionState.CONFIRMED)
        self.assertTrue(record.is_confirmed)
        self.assertFalse(record.needs_reconciliation)
        self.assertFalse(record.can_dispatch)
        self.assertTrue(record.must_not_repeat)
        self.assertEqual(record.receipt, {'accepted': True})

        # Confirming is idempotent and never increments the dispatch count.
        record = self.huey.confirm_action('slot-1', task=task,
                                          receipt={'accepted': True})
        self.assertEqual(record.state, ActionState.CONFIRMED)
        self.assertEqual(record.attempts, 1)

    def test_prepare_is_idempotent(self):
        @self.huey.task()
        def action_task(action_id):
            return action_id

        first = action_task.s('slot-2')
        second = action_task.s('slot-2')
        r1 = self.huey.prepare_action('slot-2', task=first)
        r2 = self.huey.prepare_action('slot-2', task=second)
        self.assertEqual(r1.action_id, r2.action_id)
        self.assertEqual(r2.state, ActionState.PREPARED)
        self.assertEqual(r2.task_id, first.id)

    def test_begin_does_not_change_confirmed(self):
        self.huey.confirm_action('slot-3', receipt={'done': True})
        record = self.huey.begin_action('slot-3')
        self.assertEqual(record.state, ActionState.CONFIRMED)
        self.assertEqual(record.receipt, {'done': True})

    def test_action_records_not_counted_as_results(self):
        @self.huey.task()
        def action_task():
            return 1

        self.huey.prepare_action('slot-4')
        self.assertEqual(self.huey.result_count(), 0)
        result = action_task()
        self.huey.execute(self.huey.dequeue())
        self.assertEqual(self.huey.result_count(), 1)
        self.assertEqual(result.get(), 1)

    def test_prepare_captures_active_task_without_explicit_argument(self):
        @self.huey.task()
        def action_task(action_id):
            record = self.huey.prepare_action(action_id, retry_delay=10)
            return record.task_id

        result = action_task('slot-5')
        self.huey.execute(self.huey.dequeue())
        self.assertEqual(result.get(), result.id)
        record = self.huey.get_action('slot-5')
        self.assertEqual(record.task_id, result.id)
        self.assertEqual(record.schedule['retry_delay'], 10)
        self.assertTrue(record.settled)


class TestActionSqliteRecovery(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.mkdtemp()
        self.filename = os.path.join(self.tmpdir, 'actions.db')

    def tearDown(self):
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def get_huey(self, name='q'):
        return SqliteHuey(name, filename=self.filename)

    def make_task(self, huey, events):
        @huey.task(context=True, name='device_action')
        def device_action(action_id, task=None):
            record = huey.prepare_action(
                action_id, task=task, retry_delay=0)
            if record.state == ActionState.CONFIRMED:
                return ('confirmed', record.receipt)
            if record.state == ActionState.PENDING_RECONCILIATION:
                events.append(('query', action_id))
                record = huey.confirm_action(
                    action_id, task=task, receipt={'started': True})
                return ('reconciled', record.receipt)

            huey.begin_action(action_id, task=task)
            events.append(('dispatch', action_id))
            raise KeyboardInterrupt('worker exits before device receipt')
        return device_action

    def test_sqlite_reopen_recovers_pending_without_redispatch(self):
        events = []
        huey = self.get_huey()
        task_wrapper = self.make_task(huey, events)
        task_wrapper('slot-a')
        task = huey.dequeue()
        huey.execute(task)
        self.assertEqual(events, [('dispatch', 'slot-a')])
        self.assertEqual(huey.action_state('slot-a'),
                         ActionState.PENDING_RECONCILIATION)
        huey.storage.close()

        reopened = self.get_huey()
        task_wrapper = self.make_task(reopened, events)
        recovered = reopened.recover_actions()
        self.assertEqual([r.action_id for r in recovered], ['slot-a'])
        self.assertEqual(reopened.pending_count(), 1)

        task = reopened.dequeue()
        self.assertEqual(task.action_id, 'slot-a')
        self.assertEqual(task.action_state,
                         ActionState.PENDING_RECONCILIATION)
        value = reopened.execute(task)
        self.assertEqual(value, ('reconciled', {'started': True}))
        self.assertEqual(events, [('dispatch', 'slot-a'),
                                  ('query', 'slot-a')])
        self.assertEqual(reopened.action_state('slot-a'),
                         ActionState.CONFIRMED)
        self.assertTrue(reopened.get_action('slot-a').settled)
        reopened.storage.close()

    def test_sqlite_reopen_recovers_prepared_before_action(self):
        events = []
        huey = self.get_huey()

        @huey.task(context=True, name='prepared_action')
        def prepared_action(action_id, task=None):
            record = huey.prepare_action(action_id, task=task)
            if record.state == ActionState.CONFIRMED:
                return ('confirmed', record.receipt)
            if record.state == ActionState.PENDING_RECONCILIATION:
                events.append(('query', action_id))
                return ('query', action_id)
            huey.begin_action(action_id, task=task)
            events.append(('dispatch', action_id))
            huey.confirm_action(action_id, task=task, receipt={'ok': True})
            return ('done', action_id)

        task = prepared_action.s('slot-d')
        huey.prepare_action('slot-d', task=task)
        huey.storage.close()

        reopened = self.get_huey()

        @reopened.task(context=True, name='prepared_action')
        def recovered_prepared_action(action_id, task=None):
            record = reopened.prepare_action(action_id, task=task)
            if record.state == ActionState.CONFIRMED:
                return ('confirmed', record.receipt)
            if record.state == ActionState.PENDING_RECONCILIATION:
                events.append(('query', action_id))
                return ('query', action_id)
            reopened.begin_action(action_id, task=task)
            events.append(('dispatch', action_id))
            reopened.confirm_action(action_id, task=task,
                                    receipt={'ok': True})
            return ('done', action_id)

        recovered = reopened.recover_actions()
        self.assertEqual([r.state for r in recovered],
                         [ActionState.PREPARED])
        task = reopened.dequeue()
        self.assertEqual(task.action_id, 'slot-d')
        value = reopened.execute(task)
        self.assertEqual(value, ('done', 'slot-d'))
        self.assertEqual(events, [('dispatch', 'slot-d')])
        self.assertEqual(reopened.action_state('slot-d'),
                         ActionState.CONFIRMED)
        reopened.storage.close()

    def test_sqlite_reopen_recovers_confirmed_without_device_query(self):
        events = []
        huey = self.get_huey()

        @huey.task(context=True, name='device_action')
        def device_action(action_id, task=None):
            record = huey.prepare_action(action_id, task=task)
            if record.state == ActionState.CONFIRMED:
                return ('confirmed', record.receipt)
            huey.begin_action(action_id, task=task)
            events.append(('dispatch', action_id))
            record = huey.confirm_action(
                action_id, task=task, receipt={'started': True})
            events.append(('receipt', action_id))
            raise KeyboardInterrupt('worker exits after receipt')

        device_action('slot-b')
        task = huey.dequeue()
        huey.execute(task)
        self.assertEqual(events, [('dispatch', 'slot-b'),
                                  ('receipt', 'slot-b')])
        self.assertEqual(huey.action_state('slot-b'), ActionState.CONFIRMED)
        huey.storage.close()

        reopened = self.get_huey()

        @reopened.task(context=True, name='device_action')
        def recovered_action(action_id, task=None):
            record = reopened.prepare_action(action_id, task=task)
            if record.state == ActionState.CONFIRMED:
                return ('confirmed', record.receipt)
            if record.state == ActionState.PENDING_RECONCILIATION:
                events.append(('query', action_id))
            raise AssertionError('unexpected action state')

        recovered = reopened.recover_actions()
        self.assertEqual([r.state for r in recovered],
                         [ActionState.CONFIRMED])
        task = reopened.dequeue()
        self.assertEqual(task.action_id, 'slot-b')
        value = reopened.execute(task)
        self.assertEqual(value, ('confirmed', {'started': True}))
        self.assertEqual(events, [('dispatch', 'slot-b'),
                                  ('receipt', 'slot-b')])
        self.assertTrue(reopened.get_action('slot-b').settled)
        reopened.storage.close()

    def test_recovery_preserves_followup_schedule(self):
        events = []
        huey = self.get_huey()
        task_wrapper = self.make_task(huey, events)
        task = task_wrapper.s('slot-c')
        record = huey.prepare_action('slot-c', task=task, retry_delay=30,
                                     retry_backoff=2, priority=5,
                                     max_delay=60)
        record = huey.begin_action('slot-c', task=task)
        self.assertEqual(record.schedule['retry_delay'], 30)
        self.assertEqual(record.schedule['max_delay'], 60)
        huey.storage.close()

        reopened = self.get_huey()
        self.make_task(reopened, events)
        reopened.recover_actions()
        self.assertEqual(reopened.pending_count(), 0)
        self.assertEqual(reopened.scheduled_count(), 1)
        scheduled = reopened.scheduled()[0]
        self.assertEqual(scheduled.action_id, 'slot-c')
        self.assertEqual(scheduled.priority, 5)
        self.assertIsNotNone(scheduled.eta)
        reopened.storage.close()


if __name__ == '__main__':
    unittest.main()
