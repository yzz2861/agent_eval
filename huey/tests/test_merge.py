import datetime
import unittest

from huey.tests.base import BaseTestCase


def union_segments(pending, new):
    pending.kwargs['segments'] = sorted(
        set(pending.kwargs['segments']) | set(new.kwargs['segments']))
    return pending


class TestTaskMerging(BaseTestCase):
    def get_task(self, **kwargs):
        @self.huey.task(**kwargs)
        def refresh(track_id, segments=None):
            return track_id, segments
        return refresh

    def test_pending_tasks_with_same_key_are_merged(self):
        refresh = self.get_task(
            merge_key=lambda track_id, **kw: track_id,
            merge=union_segments)

        refresh('t1', segments=[1, 2])
        refresh('t1', segments=[3])
        self.assertEqual(self.huey.pending_count(), 1)

        task = self.huey.dequeue()
        self.assertEqual(task.args, ('t1',))
        self.assertEqual(task.kwargs['segments'], [1, 2, 3])

    def test_distinct_keys_are_not_merged(self):
        refresh = self.get_task(
            merge_key=lambda track_id, **kw: track_id,
            merge=union_segments)

        refresh('t1', segments=[1])
        refresh('t2', segments=[2])
        self.assertEqual(self.huey.pending_count(), 2)

    def test_merge_key_released_on_dequeue(self):
        refresh = self.get_task(
            merge_key=lambda track_id, **kw: track_id,
            merge=union_segments)

        refresh('t1', segments=[1])
        in_flight = self.huey.dequeue()  # Worker fetches the merged task.

        # Enqueued while the previous one is being processed: new entry.
        refresh('t1', segments=[2])
        self.assertEqual(self.huey.pending_count(), 1)

        self.assertEqual(self.huey.execute(in_flight), ('t1', [1]))
        next_task = self.huey.dequeue()
        self.assertEqual(next_task.kwargs['segments'], [2])
        self.assertEqual(self.huey.execute(next_task), ('t1', [2]))

    def test_default_merge_keeps_earliest_eta(self):
        refresh = self.get_task(merge_key=lambda track_id, **kw: track_id)

        now = datetime.datetime.now()
        later = refresh.s('t1', eta=now + datetime.timedelta(seconds=30))
        sooner = refresh.s('t1', eta=now)
        self.huey.enqueue(later)
        self.huey.enqueue(sooner)
        self.assertEqual(self.huey.pending_count(), 1)

        task = self.huey.dequeue()
        self.assertEqual(task.eta, now)  # Earliest scheduled time retained.
        self.assertEqual(task.id, later.id)  # Pending task kept by default.

    def test_static_merge_key(self):
        refresh = self.get_task(merge_key='refresh-all')
        refresh('t1')
        refresh('t2')
        self.assertEqual(self.huey.pending_count(), 1)

    def test_no_merge_key_enqueues_normally(self):
        refresh = self.get_task()
        refresh('t1')
        refresh('t1')
        self.assertEqual(self.huey.pending_count(), 2)

    def test_flush_releases_merge_keys(self):
        refresh = self.get_task(
            merge_key=lambda track_id, **kw: track_id,
            merge=union_segments)

        refresh('t1', segments=[1])
        self.huey.flush()
        refresh('t1', segments=[2])
        self.assertEqual(self.huey.pending_count(), 1)
        task = self.huey.dequeue()
        self.assertEqual(task.kwargs['segments'], [2])

    def test_merge_receives_task_instances(self):
        seen = []

        def record_merge(pending, new):
            seen.append((pending, new))
            return pending

        refresh = self.get_task(
            merge_key=lambda track_id, **kw: track_id,
            merge=record_merge)

        first = refresh.s('t1', segments=[1])
        second = refresh.s('t1', segments=[2])
        self.huey.enqueue(first)
        self.huey.enqueue(second)

        self.assertEqual(len(seen), 1)
        pending, new = seen[0]
        self.assertEqual(pending.id, first.id)
        self.assertEqual(new.id, second.id)
        self.assertEqual(pending.kwargs['segments'], [1])
        self.assertEqual(new.kwargs['segments'], [2])


class TestMemoryStorageMerge(unittest.TestCase):
    def get_storage(self):
        from huey.storage import MemoryStorage
        return MemoryStorage('test-merge')

    def test_merge_enqueue_and_release(self):
        storage = self.get_storage()
        merge = lambda old, new: old + new

        self.assertFalse(storage.merge_enqueue('k', b'a', merge))
        self.assertTrue(storage.merge_enqueue('k', b'b', merge))
        self.assertEqual(storage.queue_size(), 1)
        self.assertEqual(storage.dequeue(), b'ab')

        # Key released after dequeue: next insert is a new entry.
        self.assertFalse(storage.merge_enqueue('k', b'c', merge))
        self.assertEqual(storage.dequeue(), b'c')

    def test_merge_enqueue_priority(self):
        storage = self.get_storage()
        storage.merge_enqueue('low', b'low', None, priority=1)
        storage.enqueue(b'high', priority=10)
        self.assertEqual(storage.dequeue(), b'high')
        self.assertEqual(storage.dequeue(), b'low')

    def test_flush_queue_clears_keys(self):
        storage = self.get_storage()
        merge = lambda old, new: old + new
        storage.merge_enqueue('k', b'a', merge)
        storage.flush_queue()
        self.assertFalse(storage.merge_enqueue('k', b'b', merge))
        self.assertEqual(storage.dequeue(), b'b')


if __name__ == '__main__':
    unittest.main()
