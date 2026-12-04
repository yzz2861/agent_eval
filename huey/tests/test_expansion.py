import datetime
import os
import shutil
import tempfile
import unittest

from huey import ExpansionPlan
from huey import FileHuey
from huey import SqliteHuey
from huey import crontab
from huey import resume_expansion
from huey import trigger_key_for
from huey.exceptions import ConfigurationError
from huey.exceptions import ExpansionPlanNotFound
from huey.tests.base import BaseTestCase


# Module-level task so serialized messages resolve in fresh Huey instances
# (simulating a process restart against a durable storage backend).
def generate_park_job(park):
    return park


PARK_SET_V1 = [
    {'park_id': 'park-alpha', 'name': 'Alpha Campus'},
    {'park_id': 'park-beta', 'name': 'Beta Campus'},
    {'park_id': 'park-gamma', 'name': 'Gamma Campus'},
]

# The live configuration after the fault point: Alpha is renamed, Gamma is
# gone and Delta was added.  Recovery must ignore this new set.
PARK_SET_CHANGED = [
    {'park_id': 'park-alpha', 'name': 'Alpha Campus (renamed)'},
    {'park_id': 'park-delta', 'name': 'Delta Campus'},
]


class SimulatedCrash(RuntimeError):
    pass


class ExpansionPlanTests(BaseTestCase):
    def setUp(self):
        super(ExpansionPlanTests, self).setUp()
        self.park_jobs = self.huey.task(
            name='generate_park_job')(generate_park_job)

    def make_plan(self, **overrides):
        kwargs = dict(
            name='daily_park_jobs',
            trigger='2026-12-05',
            items=PARK_SET_V1,
            config_id='park-config-v1',
            task=self.park_jobs,
        )
        kwargs.update(overrides)
        return self.huey.expansion_plan(**kwargs)

    def test_trigger_key_granularity(self):
        dt = datetime.datetime(2026, 12, 5, 3, 30, 15)
        self.assertEqual(trigger_key_for(dt, 'day'), '2026-12-05')
        self.assertEqual(trigger_key_for(dt, 'hour'), '2026-12-05-03')
        self.assertEqual(trigger_key_for(dt, 'minute'), '2026-12-05-03-30')
        self.assertEqual(trigger_key_for('business-key'), 'business-key')

    def test_freeze_persists_config_identity_and_frozen_items(self):
        plan = self.make_plan()
        self.assertFalse(plan.existed)
        self.assertEqual(plan.item_keys,
                         ['park-alpha', 'park-beta', 'park-gamma'])
        self.assertEqual(plan.config_id, 'park-config-v1')
        self.assertTrue(plan.config_fingerprint.startswith('sha256:'))

        # The plan is persisted and can be reopened from storage.
        loaded = ExpansionPlan.load(
            self.huey, 'daily_park_jobs', trigger='2026-12-05',
            task=self.park_jobs)
        self.assertIsNotNone(loaded)
        self.assertTrue(loaded.existed)
        self.assertEqual(loaded.config_id, 'park-config-v1')
        self.assertEqual(loaded.config_fingerprint, plan.config_fingerprint)
        self.assertEqual(
            [entry['data']['park_id'] for entry in loaded.items],
            ['park-alpha', 'park-beta', 'park-gamma'])
        # Frozen payloads are the snapshot taken at trigger time.
        self.assertEqual(loaded.items[0]['data']['name'], 'Alpha Campus')

        # Fingerprint reacts to the configuration identity and contents.
        fp_v1 = self.huey.expansion_plan(
            'fp', trigger='t1', items=PARK_SET_V1, config_id='v1').config_fingerprint
        fp_v2 = self.huey.expansion_plan(
            'fp', trigger='t2', items=PARK_SET_V1, config_id='v2').config_fingerprint
        fp_changed_items = self.huey.expansion_plan(
            'fp', trigger='t3', items=PARK_SET_CHANGED,
            config_id='v1').config_fingerprint
        self.assertNotEqual(fp_v1, fp_v2)
        self.assertNotEqual(fp_v1, fp_changed_items)

    def test_dispatch_persists_each_derived_task_ownership(self):
        plan = self.make_plan()
        result = plan.dispatch()

        self.assertEqual(result.dispatched_keys,
                         ['park-alpha', 'park-beta', 'park-gamma'])
        self.assertEqual(result.duplicate_keys, [])
        self.assertEqual(result.errors, [])
        self.assertTrue(result.all_confirmed)
        self.assertEqual(self.huey.pending_count(), 3)
        self.assertEqual(plan.status, 'complete')

        for key in plan.item_keys:
            member = plan.ownership(key)
            self.assertIsNotNone(member)
            self.assertEqual(member['status'], 'dispatched')
            self.assertEqual(member['task_id'], plan.task_id_for(key))
            self.assertEqual(
                member['task_id'],
                'ep:daily_park_jobs:2026-12-05:%s' % key)
            self.assertIn('dispatched_at', member)
            self.assertTrue(plan.is_duplicate(key))

        queued = self.huey.pending()
        self.assertEqual(
            sorted(task.args[0]['park_id'] for task in queued),
            ['park-alpha', 'park-beta', 'park-gamma'])

    def test_redispatch_has_explicit_duplicate_determination(self):
        plan = self.make_plan()
        plan.dispatch()
        original_ids = {key: plan.ownership(key)['task_id']
                        for key in plan.item_keys}

        again = plan.redispatch()
        self.assertEqual(again.dispatched_keys, [])
        self.assertEqual(sorted(again.duplicate_keys), sorted(plan.item_keys))
        for duplicate in again.duplicates:
            self.assertEqual(duplicate.task_id, original_ids[duplicate.key])
        self.assertEqual(self.huey.pending_count(), 3)

        # The Huey-level 补发 entry point reaches the same decision.
        recovery = self.huey.resume_expansion(
            'daily_park_jobs', trigger='2026-12-05', task=self.park_jobs)
        self.assertEqual(recovery.dispatched_keys, [])
        self.assertEqual(sorted(recovery.duplicate_keys), sorted(plan.item_keys))
        self.assertEqual(self.huey.pending_count(), 3)

        # Module-level entry point as well.
        module_result = resume_expansion(
            self.huey, 'daily_park_jobs', trigger='2026-12-05',
            task=self.park_jobs)
        self.assertEqual(len(module_result.duplicates), 3)
        self.assertEqual(self.huey.pending_count(), 3)

    def test_fault_after_first_confirmation_then_list_change_resumes_frozen_set(self):
        plan = self.make_plan()

        # Fault point: the first park's derived task is enqueued and its
        # ownership is durable, then the expansion process dies.
        def crash_after_alpha(plan_obj, key, member, task):
            if key == 'park-alpha':
                raise SimulatedCrash(
                    'worker killed after %s was confirmed' % key)

        with self.assertRaises(SimulatedCrash):
            plan.dispatch(on_confirmed=crash_after_alpha)

        self.assertEqual(self.huey.pending_count(), 1)
        self.assertTrue(plan.is_duplicate('park-alpha'))
        self.assertEqual(plan.ownership('park-alpha')['task_id'],
                         plan.task_id_for('park-alpha'))
        self.assertIsNone(plan.ownership('park-beta'))
        self.assertIsNone(plan.ownership('park-gamma'))

        # The park configuration list is edited and the config identity bumps
        # before the operator restarts and triggers 补发.
        reopened = self.huey.expansion_plan(
            name='daily_park_jobs', trigger='2026-12-05',
            items=PARK_SET_CHANGED, config_id='park-config-v2',
            task=self.park_jobs)

        self.assertTrue(reopened.existed)
        self.assertTrue(reopened.config_changed)
        # Recovery must use the set frozen at the original trigger, not the
        # mutated live list.
        self.assertEqual(reopened.item_keys,
                         ['park-alpha', 'park-beta', 'park-gamma'])
        self.assertEqual(reopened.config_id, 'park-config-v1')
        self.assertEqual(reopened.items[0]['data']['name'], 'Alpha Campus')

        recovery = reopened.resume()
        self.assertEqual(recovery.dispatched_keys,
                         ['park-beta', 'park-gamma'])
        self.assertEqual(recovery.duplicate_keys, ['park-alpha'])
        self.assertEqual(recovery.errors, [])
        self.assertEqual(self.huey.pending_count(), 3)

        queued = self.huey.pending()
        payloads = sorted((task.args[0] for task in queued),
                          key=lambda park: park['park_id'])
        self.assertEqual([park['park_id'] for park in payloads],
                         ['park-alpha', 'park-beta', 'park-gamma'])
        self.assertEqual([park['name'] for park in payloads],
                         ['Alpha Campus', 'Beta Campus', 'Gamma Campus'])
        # The newly added Delta never gets a task; the removed/renamed entries
        # are served from the frozen snapshot.
        self.assertNotIn('park-delta',
                         [park['park_id'] for park in payloads])
        self.assertEqual(payloads[0]['name'], 'Alpha Campus')

        # A subsequent 补发 only reports duplicates and adds no tasks.
        final = self.huey.resume_expansion(
            'daily_park_jobs', trigger='2026-12-05', task=self.park_jobs)
        self.assertEqual(final.dispatched_keys, [])
        self.assertEqual(sorted(final.duplicate_keys),
                         ['park-alpha', 'park-beta', 'park-gamma'])
        self.assertEqual(self.huey.pending_count(), 3)
        self.assertEqual(reopened.status, 'complete')

    def test_stop_after_reaches_exact_fault_point(self):
        plan = self.make_plan()
        first = plan.dispatch(stop_after=1)
        self.assertEqual(first.dispatched_keys, ['park-alpha'])
        self.assertEqual(self.huey.pending_count(), 1)

        fresh = ExpansionPlan.load(
            self.huey, 'daily_park_jobs', trigger='2026-12-05',
            task=self.park_jobs)
        second = fresh.redispatch()
        self.assertEqual(second.dispatched_keys,
                         ['park-beta', 'park-gamma'])
        self.assertEqual(second.duplicate_keys, ['park-alpha'])
        self.assertEqual(self.huey.pending_count(), 3)

    def test_resume_missing_plan_raises(self):
        self.assertIsNone(
            ExpansionPlan.load(self.huey, 'missing-plan', trigger='t'))
        with self.assertRaises(ExpansionPlanNotFound):
            self.huey.resume_expansion('missing-plan', trigger='t')
        with self.assertRaises(ExpansionPlanNotFound):
            resume_expansion(self.huey, 'missing-plan', trigger='t')

    def test_huey_plan_method_aliases(self):
        plan = self.huey.create_expansion_plan(
            name='alias-plan', trigger='2026-12-05', items=PARK_SET_V1,
            config_id='cfg-1', task=self.park_jobs)
        result = plan.dispatch(stop_after=1)
        self.assertEqual(result.dispatched_keys, ['park-alpha'])

        recovery = self.huey.redispatch_expansion(
            'alias-plan', trigger='2026-12-05', task=self.park_jobs)
        self.assertEqual(recovery.dispatched_keys,
                         ['park-beta', 'park-gamma'])
        self.assertEqual(recovery.duplicate_keys, ['park-alpha'])
        self.assertEqual(self.huey.pending_count(), 3)

    def test_duplicate_item_keys_rejected_at_freeze(self):
        with self.assertRaises(ConfigurationError):
            self.huey.expansion_plan(
                'dup-plan', trigger='t',
                items=[{'id': 'same'}, {'id': 'same'}],
                task=self.park_jobs)

    def test_build_task_builder_and_only_selection(self):
        @self.huey.task()
        def custom_park_job(park_id, run_date=None):
            return park_id, run_date

        plan = self.huey.expansion_plan(
            name='custom-plan', trigger='2026-12-05', items=PARK_SET_V1,
            build_task=lambda item, plan_obj: custom_park_job.s(
                item['park_id'], run_date='2026-12-05'))

        result = plan.dispatch(only=['park-beta'])
        self.assertEqual(result.dispatched_keys, ['park-beta'])
        self.assertEqual(self.huey.pending_count(), 1)

        task = self.huey.dequeue()
        self.assertEqual(task.args, ('park-beta',))
        self.assertEqual(task.kwargs, {'run_date': '2026-12-05'})
        # Deterministic ownership id still applies.
        self.assertEqual(task.id, plan.task_id_for('park-beta'))

    def test_periodic_task_entrypoint_is_idempotent_across_retrigger(self):
        config = {'version': 'park-config-v1',
                  'parks': [dict(park) for park in PARK_SET_V1]}
        trigger = '2026-12-05'

        @self.huey.periodic_task(crontab(minute='0', hour='0'),
                                 name='daily_park_jobs')
        def daily_park_jobs():
            plan = self.huey.expansion_plan(
                name='daily_park_jobs', trigger=trigger,
                items=config['parks'], config_id=config['version'],
                task=self.park_jobs)
            return plan.dispatch()

        # The scheduler would enqueue the periodic task when the crontab
        # matches the daily slot.
        slot = datetime.datetime(2026, 12, 5, 0, 0)
        periodic_tasks = [task for task in self.huey.read_periodic(slot)
                          if task.name == 'daily_park_jobs']
        self.assertEqual(len(periodic_tasks), 1)
        self.huey.enqueue(periodic_tasks[0])
        self.execute_next()  # Execute the periodic expansion entrypoint.

        self.assertEqual(self.huey.pending_count(), 3)
        plan = ExpansionPlan.load(
            self.huey, 'daily_park_jobs', trigger=trigger,
            task=self.park_jobs)
        self.assertEqual(plan.status, 'complete')

        # Configuration changes and the slot is triggered again (restart or
        # scheduler at-least-once); the periodic entrypoint must not fan out
        # against the new list.
        config['version'] = 'park-config-v2'
        config['parks'] = [{'park_id': 'park-alpha'},
                           {'park_id': 'park-delta'}]
        retrigger_result = daily_park_jobs.func()
        self.assertEqual(retrigger_result.dispatched_keys, [])
        self.assertEqual(sorted(retrigger_result.duplicate_keys),
                         ['park-alpha', 'park-beta', 'park-gamma'])
        self.assertEqual(self.huey.pending_count(), 3)


class ExpansionPlanStorageRestartTests(unittest.TestCase):
    """Cross-instance restart against durable File/Sqlite storage."""

    def setUp(self):
        self.tmpdir = tempfile.mkdtemp(
            prefix='huey-expansion-', dir=os.environ.get('TMPDIR') or None)

    def tearDown(self):
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def _assert_restart_recovery(self, huey_cls, storage_kwargs):
        huey1 = huey_cls('exp-restart', **storage_kwargs)
        jobs1 = huey1.task(name='generate_park_job')(generate_park_job)
        plan = huey1.expansion_plan(
            name='daily_park_jobs', trigger='2026-12-05',
            items=PARK_SET_V1, config_id='park-config-v1', task=jobs1)
        first = plan.dispatch(stop_after=1)
        self.assertEqual(first.dispatched_keys, ['park-alpha'])
        self.assertEqual(huey1.pending_count(), 1)
        huey1.storage.close()

        # Fresh process: new Huey instance, same durable storage, changed list.
        huey2 = huey_cls('exp-restart', **storage_kwargs)
        jobs2 = huey2.task(name='generate_park_job')(generate_park_job)
        reopened = huey2.expansion_plan(
            name='daily_park_jobs', trigger='2026-12-05',
            items=PARK_SET_CHANGED, config_id='park-config-v2', task=jobs2)
        self.assertTrue(reopened.existed)
        self.assertTrue(reopened.config_changed)
        self.assertEqual(reopened.item_keys,
                         ['park-alpha', 'park-beta', 'park-gamma'])

        recovery = huey2.resume_expansion(
            'daily_park_jobs', trigger='2026-12-05', task=jobs2)
        self.assertEqual(recovery.dispatched_keys,
                         ['park-beta', 'park-gamma'])
        self.assertEqual(recovery.duplicate_keys, ['park-alpha'])
        self.assertEqual(huey2.pending_count(), 3)

        payloads = sorted(
            (task.args[0]['park_id'] for task in huey2.pending()),
            key=lambda park_id: park_id)
        self.assertEqual(payloads,
                         ['park-alpha', 'park-beta', 'park-gamma'])
        huey2.storage.close()

    def test_file_storage_restart_recovers_frozen_set(self):
        path = os.path.join(self.tmpdir, 'file-store')
        self._assert_restart_recovery(FileHuey, {'path': path})

    def test_sqlite_storage_restart_recovers_frozen_set(self):
        db_path = os.path.join(self.tmpdir, 'huey-expansion.db')
        self._assert_restart_recovery(
            SqliteHuey, {'filename': db_path, 'journal_mode': 'DELETE'})


if __name__ == '__main__':
    unittest.main()
