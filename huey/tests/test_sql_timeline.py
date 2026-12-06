import datetime
import os
import shutil
import tempfile
import time
import unittest

from huey import SqliteHuey
from huey.constants import EmptyData


class SqliteTimelineTestCase(unittest.TestCase):
    def setUp(self):
        self.db_dir = tempfile.mkdtemp(prefix='huey-timeline-')
        self.db_file = os.path.join(self.db_dir, 'timeline.db')
        self.huey = SqliteHuey(
            'timeline-test', filename=self.db_file, timeout=5)

    def tearDown(self):
        try:
            self.huey.storage.close()
        except Exception:
            pass
        shutil.rmtree(self.db_dir, ignore_errors=True)

    def _drive_schedule_lifecycle(self, task, delay=0.05):
        # The TaskWrapper.schedule() API first inserts an ETA-bearing row into
        # the queue; a worker dequeues and parks it in the schedule table.
        parked = self.huey.dequeue()
        self.assertIsNotNone(parked)
        self.assertIsNone(self.huey.execute(parked))

        time.sleep(delay + 0.05)

        # The scheduler recovers due rows and re-enqueues them into the queue.
        recovered = self.huey.read_schedule(self.huey._get_timestamp())
        self.assertEqual(len(recovered), 1)
        self.assertEqual(recovered[0].id, task.id)
        for recovered_task in recovered:
            self.huey.enqueue(recovered_task)

        queued = self.huey.dequeue()
        self.assertIsNotNone(queued)
        return self.huey.execute(queued)

    def _peek_result(self, task_id):
        value = self.huey.get_raw(task_id, peek=True)
        return None if value is EmptyData else value

    def test_scheduled_slice_has_two_waits_and_one_run(self):
        @self.huey.task()
        def record_slice(slice_id):
            time.sleep(0.02)
            return {'slice': slice_id}

        task = record_slice.schedule(('slice-1',), delay=0.05)
        result = self._drive_schedule_lifecycle(task)
        self.assertEqual(result, {'slice': 'slice-1'})
        self.assertIsNotNone(self._peek_result(task.id))

        timeline = self.huey.task_timeline(task.id)
        self.assertEqual(timeline['wait_count'], 2)
        self.assertEqual([w['kind'] for w in timeline['waits']],
                         ['schedule', 'queue'])
        self.assertEqual(timeline['run_count'], 1)
        self.assertEqual(timeline['runs'][0]['status'], 'completed')
        self.assertIsNotNone(timeline['original_dispatch_time'])
        self.assertEqual(timeline['original_dispatch_time'],
                         timeline['current_dispatch_time'])
        self.assertGreaterEqual(
            timeline['original_dispatch_time'],
            timeline['original_enqueue_time'])
        self.assertIsNotNone(timeline['waits'][0]['duration'])
        self.assertGreaterEqual(timeline['waits'][0]['duration'], 0.04)

        # A brand-new Huey/storage against the same file (consumer restart)
        # recovers the full timeline using only the persisted task id.
        self.huey.storage.close()
        restarted = SqliteHuey('timeline-test', filename=self.db_file,
                                timeout=5)
        try:
            recovered = restarted.task_timeline(task.id)
            self.assertEqual(recovered['wait_count'], 2)
            self.assertEqual(recovered['run_count'], 1)
            self.assertEqual(
                [w['kind'] for w in recovered['waits']],
                ['schedule', 'queue'])
            self.assertAlmostEqual(
                recovered['original_dispatch_time'],
                timeline['original_dispatch_time'], places=6)
            self.assertEqual(len(recovered['events']), len(timeline['events']))
            times = restarted.dispatch_times(task.id)
            self.assertEqual(times['original_dispatch_time'],
                             recovered['original_dispatch_time'])
            summary = restarted.task_track_summary(task.id)
            self.assertEqual(summary['status'], 'completed')
        finally:
            restarted.storage.close()

    def test_retry_after_start_is_not_ordinary_queue_wait(self):
        attempts = {'n': 0}

        @self.huey.task(retries=1)
        def flaky_slice(slice_id):
            attempts['n'] += 1
            if attempts['n'] == 1:
                raise RuntimeError('started then failed')
            return {'slice': slice_id, 'attempts': attempts['n']}

        task = flaky_slice('slice-2')

        first = self.huey.dequeue()
        self.huey.execute(first)
        self.assertEqual(attempts['n'], 1)
        self.assertEqual(self.huey.pending_count(), 1)

        second = self.huey.dequeue()
        result = self.huey.execute(second)
        self.assertEqual(result, {'slice': 'slice-2', 'attempts': 2})

        timeline = self.huey.task_timeline(task.id)
        self.assertEqual(
            [w['kind'] for w in timeline['waits']], ['queue', 'retry'])
        self.assertFalse(timeline['waits'][0]['is_retry'])
        self.assertTrue(timeline['waits'][1]['is_retry'])
        self.assertEqual(timeline['waits'][1]['channel'], 'queue')
        self.assertIsNotNone(timeline['retry_wait_time'])
        self.assertIsNotNone(timeline['queue_wait_time'])
        self.assertEqual(timeline['run_count'], 2)
        self.assertEqual(timeline['runs'][-1]['status'], 'completed')

    def test_priority_change_before_execution_reorders_queue(self):
        @self.huey.task()
        def priority_task(tag):
            return tag

        low = priority_task('low')
        raised = priority_task('raised')
        middle = priority_task('middle')

        self.assertEqual(self.huey.update_task_priority(raised.id, 9), 1)
        self.assertEqual(self.huey.set_task_priority(middle.id, 4), 1)

        order = []
        for _ in range(3):
            task = self.huey.dequeue()
            order.append(self.huey.execute(task))
        self.assertEqual(order, ['raised', 'middle', 'low'])

        timeline = self.huey.task_timeline(raised.id)
        self.assertEqual(timeline['current_priority'], 9.0)
        self.assertIn('priority_changed',
                      [e['phase'] for e in timeline['events']])

    def test_priority_change_for_scheduled_task_propagates(self):
        @self.huey.task()
        def scheduled_task(tag):
            return tag

        task = scheduled_task.schedule(('scheduled',), delay=30)
        parked = self.huey.dequeue()
        self.assertIsNone(self.huey.execute(parked))

        self.assertEqual(self.huey.change_task_priority(task.id, 7), 1)

        future = datetime.datetime.now() + datetime.timedelta(days=1)
        recovered = self.huey.read_schedule(future)
        self.assertEqual(len(recovered), 1)
        self.huey.enqueue(recovered[0])

        queued = self.huey.dequeue()
        self.assertEqual(queued.priority, 7)
        future_ts = future
        self.assertEqual(self.huey.execute(queued, timestamp=future_ts),
                         'scheduled')

        timeline = self.huey.task_timeline(task.id)
        self.assertTrue(
            any(e['phase'] == 'priority_changed' for e in timeline['events']))
        self.assertEqual(timeline['run_count'], 1)

    def test_query_entry_points_and_track_list(self):
        @self.huey.task()
        def simple_task(value):
            return value * 2

        task = simple_task(21)
        queued = self.huey.dequeue()
        self.assertEqual(self.huey.execute(queued), 42)

        report = self.huey.task_timeline(task.id)
        storage_report = self.huey.storage.task_timeline(task.id)
        self.assertEqual(report['task_id'], storage_report['task_id'])
        self.assertEqual(report['wait_count'], storage_report['wait_count'])
        self.assertEqual(report['run_count'], storage_report['run_count'])
        self.assertEqual(self.huey.timeline(task.id)['task_id'], task.id)
        self.assertEqual(len(self.huey.task_wait_segments(task.id)), 1)
        self.assertEqual(len(self.huey.task_run_segments(task.id)), 1)
        self.assertEqual(self.huey.task_timeline_events(task.id)[-1]['phase'],
                         'result_recorded')

        times = self.huey.dispatch_times(task.id)
        self.assertIsNotNone(times['original_dispatch_time'])
        self.assertEqual(times['original_dispatch_time'],
                         times['current_dispatch_time'])

        items = self.huey.task_track_items()
        self.assertIn(task.id, [item['task_id'] for item in items])
        self.assertIsNotNone(self.huey.task_track_summary(task.id))

    def test_disabling_timeline_keeps_queue_working(self):
        db_file = os.path.join(self.db_dir, 'no-timeline.db')
        huey = SqliteHuey('no-timeline', filename=db_file,
                           track_timeline=False, timeout=5)
        try:
            @huey.task()
            def plain_task():
                return 'ok'

            task = plain_task()
            queued = huey.dequeue()
            self.assertEqual(huey.execute(queued), 'ok')
            self.assertEqual(huey.task_timeline(task.id)['events'], [])
        finally:
            huey.storage.close()

    def test_flush_all_clears_timeline(self):
        @self.huey.task()
        def plain_task():
            return 'ok'

        task = plain_task()
        queued = self.huey.dequeue()
        self.huey.execute(queued)
        self.assertEqual(len(self.huey.task_timeline_events(task.id)), 3)

        self.huey.flush()
        self.assertEqual(self.huey.task_timeline_events(task.id), [])
        self.assertEqual(self.huey.task_track_items(), [])


if __name__ == '__main__':
    unittest.main()
