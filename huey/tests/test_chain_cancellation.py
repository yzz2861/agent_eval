import os
import tempfile
import time

from huey import signals as S
from huey.api import group
from huey.exceptions import RetryTask
from huey.exceptions import TaskException
from huey.tests.base import BaseTestCase


class TestChainCancellation(BaseTestCase):
    def _members(self, scope, name=None):
        members = list(scope.status().get('members', {}).values())
        if name is not None:
            members = [m for m in members if m.get('name') == name]
        return members

    def _member_by_state(self, scope, name, state):
        matches = [m for m in self._members(scope, name)
                   if m.get('state') == state]
        self.assertTrue(
            matches,
            'expected %r/%r in %s' % (name, state, scope.describe()))
        return matches[0]

    def test_export_cancel_scenario_two_subtasks(self):
        # Scenario: the export page starts two shard subtasks and a downstream
        # packaging task (a group -> chord callback). The user cancels after
        # shard A has written its file; shard B is still waiting in the queue.
        workdir = tempfile.TemporaryDirectory()
        self.addCleanup(workdir.cleanup)
        work = workdir.name
        job_id = 'export-job-scenario'
        chain_events = []
        self.huey._signal.connect(
            lambda signal, task, cid=None: chain_events.append(
                (signal, task.id, cid)),
            S.SIGNAL_CHAIN_CANCELLED)

        @self.huey.task()
        def export_shard(shard):
            path = os.path.join(work, 'export-%s.txt' % shard)
            with open(path, 'w', encoding='utf-8') as fh:
                fh.write('export payload for shard %s' % shard)
            if shard == 'a':
                # The cancel request is serviced at an explicit cooperation
                # point, immediately after this shard's file is durable.
                self.huey.revoke_chain(
                    cid=job_id,
                    reason='user clicked cancel on export page')
                self.huey.check_cancelled(
                    checkpoint='after_write', output=path)
            return path

        @self.huey.task()
        def package_export(results):
            path = os.path.join(work, 'package.zip')
            with open(path, 'w', encoding='utf-8') as fh:
                fh.write('packaged %s' % (results,))
            return path

        scope = self.huey.chain_cancellation(job_id, name='export-page')
        chain = group([export_shard.s('a'), export_shard.s('b')]).then(
            package_export)
        scope.bind(chain)
        chord_result = self.huey.enqueue(chain)

        self.assertEqual(self.huey.pending_count(), 2)

        # Shard A is dequeued first: it writes its file and then stops at the
        # after_write checkpoint instead of running to completion.
        task_a = self.huey.dequeue()
        self.assertEqual(task_a.args, ('a',))
        self.assertEqual(task_a.cancel_id, job_id)
        self.assertIsNone(self.huey.execute(task_a))

        path_a = os.path.join(work, 'export-a.txt')
        self.assertTrue(os.path.exists(path_a))
        with open(path_a, encoding='utf-8') as fh:
            self.assertIn('shard a', fh.read())
        self.assertFalse(os.path.exists(os.path.join(work, 'export-b.txt')))
        self.assertFalse(os.path.exists(os.path.join(work, 'package.zip')))

        member_a = self._member_by_state(scope, 'export_shard', 'stopped')
        self.assertEqual(member_a['stage'], 'after_write')
        self.assertEqual(member_a['output'], path_a)
        self.assertEqual(scope.status()['state'], 'cancelled')
        chord_cid = task_a.chord_config.cid

        # Shard B was still waiting. When it is picked up the execution entry
        # point observes the composite cancellation and skips it without ever
        # invoking the task body.
        task_b = self.huey.dequeue()
        self.assertEqual(task_b.args, ('b',))
        self.assertEqual(task_b.cancel_id, job_id)
        self.assertIsNone(self.huey.execute(task_b))

        self.assertEqual(self.huey.pending_count(), 0)
        self.assertFalse(os.path.exists(os.path.join(work, 'export-b.txt')))
        self.assertFalse(os.path.exists(os.path.join(work, 'package.zip')))

        member_b = self._member_by_state(scope, 'export_shard', 'skipped')
        self.assertEqual(member_b['reason'],
                         'chain-cancelled-before-execution')
        member_package = self._member_by_state(
            scope, 'package_export', 'cancelled')
        self.assertEqual(member_package['reason'],
                         'chain-cancelled-before-chord-callback')

        # The chord aggregation counter is cleaned up and the packaging
        # callback was never enqueued.
        self.assertNotIn('chord:%s' % chord_cid,
                         self.huey.storage._counters)

        report = scope.describe()
        self.assertIn('stopped at after_write', report)
        self.assertIn('skipped at chain-cancelled-before-execution', report)
        self.assertIn('cancelled at chain-cancelled-before-chord-callback',
                      report)

        signalled_ids = {event[1] for event in chain_events}
        self.assertIn(task_b.id, signalled_ids)
        self.assertIn(member_package['id'], signalled_ids)

        # Shard A exited via CancelExecution, so its result is the canceled
        # error rather than the path it wrote.
        result_a = chord_result.results._results[0]
        self.assertEqual(result_a.id, task_a.id)
        with self.assertRaises(TaskException):
            result_a.get()

    def test_revoke_chain_from_root_result_controls_pipeline(self):
        ran = []

        @self.huey.task()
        def step(n):
            ran.append(n)
            return n + 1

        pipe = step.s(1).then(step, 2).then(step, 3)
        r1, r2, r3 = self.huey.enqueue(pipe)

        # The export page only knows the root result; the composite entry
        # walks the whole linked chain and revokes every known node.
        scope = self.huey.revoke_chain(r1, reason='cancel whole pipeline')
        self.assertTrue(scope.cid)

        task = self.huey.dequeue()
        self.huey.execute(task)

        self.assertEqual(ran, [])
        self.assertEqual(self.huey.pending_count(), 0)
        self.assertEqual(len(scope.status()['members']), 3)

        head = scope.member(r1.id)
        self.assertEqual(head['state'], 'skipped')
        self.assertEqual(head['reason'],
                         'chain-cancelled-before-execution')
        for result in (r1, r2, r3):
            self.assertTrue(result.is_revoked())
        self.assertTrue(self.huey.is_chain_cancelled(scope.cid))

    def test_chain_cancel_visible_to_retries(self):
        calls = []

        @self.huey.task(retries=2)
        def flaky():
            calls.append(1)
            if len(calls) == 1:
                raise RetryTask()
            return 'done'

        scope = self.huey.chain_cancellation('retry-job')
        result = self.huey.enqueue(flaky.s(cancel_id=scope.cid))

        first = self.huey.dequeue()
        self.assertEqual(first.cancel_id, scope.cid)
        self.huey.execute(first)  # Raises RetryTask and is requeued.
        self.assertEqual(len(calls), 1)
        self.assertEqual(self.huey.pending_count(), 1)

        # Cancel lands while the retry is waiting in the queue.
        self.huey.revoke_chain(cid=scope.cid, reason='cancel retry')
        retry_task = self.huey.dequeue()
        self.assertEqual(retry_task.cancel_id, scope.cid)
        self.assertIsNone(self.huey.execute(retry_task))

        self.assertEqual(len(calls), 1)  # Retry body never ran again.
        self.assertEqual(self.huey.pending_count(), 0)
        self.assertEqual(scope.member(result.id)['state'], 'skipped')

    def test_new_subtask_inherits_chain_scope(self):
        child_ran = []

        @self.huey.task()
        def child():
            child_ran.append(1)
            return 'child'

        @self.huey.task()
        def parent():
            spawned = child()  # New subtask added while the chain runs.
            self.huey.revoke_chain(cid='dynamic-job',
                                    reason='cancel after subtask added')
            return spawned.id

        scope = self.huey.chain_cancellation('dynamic-job')
        parent_result = self.huey.enqueue(parent.s(cancel_id=scope.cid))

        self.huey.execute(self.huey.dequeue())  # Parent runs and spawns child.
        self.assertEqual(child_ran, [])
        self.assertEqual(self.huey.pending_count(), 1)

        self.huey.execute(self.huey.dequeue())  # Child sees the scope cancel.
        self.assertEqual(child_ran, [])
        self.assertEqual(self.huey.pending_count(), 0)

        states = {m['name']: m['state'] for m in scope.members()}
        self.assertEqual(states['parent'], 'completed')
        self.assertEqual(states['child'], 'skipped')
        self.assertTrue(parent_result.get())  # Parent returned child task id.

    def test_checkpoint_continues_when_chain_active(self):
        @self.huey.task(context=True)
        def cooperative(n, task=None):
            task.check_cancelled(checkpoint='mid-work')
            return n + 1

        scope = self.huey.chain_cancellation('active-scope')
        result = self.huey.enqueue(cooperative.s(3, cancel_id=scope.cid))
        self.assertEqual(self.execute_next(), 4)
        self.assertEqual(result.get(), 4)

    def test_checkpoint_stops_running_task_cooperatively(self):
        @self.huey.task()
        def cooperative_stop():
            self.huey.revoke_chain(cid='checkpoint-job')
            self.huey.check_cancelled(checkpoint='before-finalize',
                                      artifact='report.dat')
            return 'never returned'

        scope = self.huey.chain_cancellation('checkpoint-job')
        result = self.huey.enqueue(
            cooperative_stop.s(cancel_id=scope.cid))
        self.assertIsNone(self.execute_next())

        member = scope.member(result.id)
        self.assertEqual(member['state'], 'stopped')
        self.assertEqual(member['stage'], 'before-finalize')
        self.assertEqual(member['artifact'], 'report.dat')
        with self.assertRaises(TaskException):
            result.get()

    def test_scope_context_propagates_to_enqueued_tasks(self):
        @self.huey.task()
        def plain():
            return 1

        with self.huey.chain_cancellation('context-job') as scope:
            self.assertEqual(scope.cid, 'context-job')
            plain()

        task = self.huey.dequeue()
        self.assertEqual(task.cancel_id, 'context-job')
        self.assertFalse(scope.is_cancelled())

    def test_restore_chain_allows_future_execution(self):
        @self.huey.task()
        def ok():
            return 'ran'

        scope = self.huey.chain_cancellation('restore-job')
        first = self.huey.enqueue(ok.s(cancel_id=scope.cid))
        self.huey.revoke_chain(cid=scope.cid)
        self.assertIsNone(self.execute_next())
        self.assertEqual(self.huey.pending_count(), 0)
        self.assertTrue(self.huey.is_chain_cancelled('restore-job'))

        restored = self.huey.restore_chain(cid='restore-job')
        self.assertIs(restored, scope)
        self.assertFalse(self.huey.is_chain_cancelled('restore-job'))

        second = self.huey.enqueue(ok.s(cancel_id=scope.cid))
        self.assertEqual(self.execute_next(), 'ran')
        self.assertEqual(second.get(), 'ran')

    def test_cancel_id_survives_task_serialization(self):
        @self.huey.task()
        def serialized():
            return True

        task = serialized.s(cancel_id='serialized-scope')
        restored = self.huey.deserialize_task(self.huey.serialize_task(task))
        self.assertEqual(restored.cancel_id, 'serialized-scope')

    def test_consumer_runs_export_cancel_scenario_threaded(self):
        workdir = tempfile.TemporaryDirectory()
        self.addCleanup(workdir.cleanup)
        work = workdir.name
        job_id = 'export-job-consumer'

        @self.huey.task()
        def export_shard(shard):
            path = os.path.join(work, 'export-%s.txt' % shard)
            with open(path, 'w', encoding='utf-8') as fh:
                fh.write('shard %s' % shard)
            if shard == 'a':
                self.huey.revoke_chain(cid=job_id)
                self.huey.check_cancelled(checkpoint='after_write',
                                          output=path)
            return path

        @self.huey.task()
        def package_export(results):
            path = os.path.join(work, 'package.zip')
            with open(path, 'w', encoding='utf-8') as fh:
                fh.write('package')
            return path

        scope = self.huey.chain_cancellation(job_id)
        chain = group([export_shard.s('a'), export_shard.s('b')]).then(
            package_export)
        scope.bind(chain)

        # A single worker keeps the shards ordered: A writes and cancels at
        # its checkpoint before B is picked up.
        with self.consumer_context(workers=1):
            self.huey.enqueue(chain)
            deadline = time.monotonic() + 20
            while time.monotonic() < deadline:
                states = {m.get('state') for m in scope.members()}
                if {'stopped', 'skipped', 'cancelled'} <= states:
                    break
                time.sleep(0.05)
            else:
                self.fail('chain did not settle: %s' % scope.describe())

        self.assertTrue(os.path.exists(os.path.join(work, 'export-a.txt')))
        self.assertFalse(os.path.exists(os.path.join(work, 'export-b.txt')))
        self.assertFalse(os.path.exists(os.path.join(work, 'package.zip')))
        self.assertEqual(self.huey.pending_count(), 0)
        self.assertEqual(
            self._member_by_state(scope, 'export_shard', 'stopped')['stage'],
            'after_write')
        self.assertEqual(
            self._member_by_state(scope, 'export_shard', 'skipped')['reason'],
            'chain-cancelled-before-execution')
        self.assertEqual(
            self._member_by_state(scope, 'package_export', 'cancelled')
            ['reason'],
            'chain-cancelled-before-chord-callback')
