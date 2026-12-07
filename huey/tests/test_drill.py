import datetime
import os
import shutil
import tempfile
import unittest

from huey.api import MemoryHuey
from huey.api import SqliteHuey
from huey.contrib.drill import DEQUEUE
from huey.contrib.drill import DrillRecorder
from huey.contrib.drill import DrillView
from huey.contrib.drill import ENQUEUE
from huey.contrib.drill import RESULT
from huey.contrib.drill import SCHEDULE
from huey.contrib.drill import STATE_HISTORY_GAP
from huey.contrib.drill import STATE_IN_FLIGHT
from huey.contrib.drill import STATE_LOST
from huey.contrib.drill import STATE_PENDING
from huey.contrib.drill import STATE_SCHEDULED
from huey.contrib.drill import STATE_SETTLED


class DrillTestCase(unittest.TestCase):
    def get_huey(self):
        return MemoryHuey(utc=False)

    def setUp(self):
        super(DrillTestCase, self).setUp()
        self.huey = self.get_huey()

        @self.huey.task()
        def drill_task(n):
            return n + 1

        self.task = drill_task
        self.recorder = DrillRecorder(self.huey.storage)
        self.huey.storage = self.recorder.storage

    def enqueue(self, n=1):
        return self.huey.enqueue(self.task.s(n))

    def test_journal_records_order_and_task_association(self):
        r1 = self.enqueue(1)
        sched_task = self.task.s(2, eta=datetime.datetime(2030, 1, 1))
        self.huey.add_schedule(sched_task)
        task = self.huey.dequeue()
        self.huey.execute(task)

        events = self.recorder.journal.events
        self.assertEqual([e.event for e in events],
                         [ENQUEUE, SCHEDULE, DEQUEUE, RESULT])
        self.assertEqual([e.seq for e in events], [1, 2, 3, 4])

        # Every event is associated with the correct task id.
        self.assertEqual(events[0].task_id, r1.task.id)
        self.assertEqual(events[1].task_id, sched_task.id)
        self.assertEqual(events[2].task_id, r1.task.id)
        self.assertEqual(events[3].task_id, r1.task.id)

        # Sequence numbers are strictly increasing.
        seqs = [e.seq for e in events]
        self.assertEqual(seqs, sorted(seqs))

    def test_dequeue_without_result_is_in_flight_not_unexecuted(self):
        r1 = self.enqueue(1)
        task = self.huey.dequeue()
        # Pause here: no result is stored, simulating a consumer that
        # crashed after dequeue but before settling.

        view = self.recorder.drill_view()
        entry = view.get(r1.task.id)
        self.assertEqual(entry.state, STATE_IN_FLIGHT)
        self.assertFalse(entry.safe_to_redispatch)
        self.assertIn('unknown', entry.note)
        self.assertIn(entry, view.needs_review())
        self.assertNotIn(entry, view.redispatch_candidates())

    def test_completed_control_task_is_settled(self):
        r1 = self.enqueue(1)
        task = self.huey.dequeue()
        self.huey.execute(task)

        view = self.recorder.drill_view()
        entry = view.get(r1.task.id)
        self.assertEqual(entry.state, STATE_SETTLED)
        self.assertFalse(entry.safe_to_redispatch)
        self.assertNotIn(entry, view.needs_review())

    def test_pending_and_scheduled_tasks(self):
        r1 = self.enqueue(1)
        sched_task = self.task.s(2, eta=datetime.datetime(2030, 1, 1))
        self.huey.add_schedule(sched_task)

        view = self.recorder.drill_view()
        self.assertEqual(view.get(r1.task.id).state, STATE_PENDING)
        self.assertEqual(view.get(sched_task.id).state, STATE_SCHEDULED)
        self.assertEqual(view.redispatch_candidates(), ())

    def test_lost_message_is_safe_to_redispatch(self):
        r1 = self.enqueue(1)
        # Message disappears from the queue without a recorded dequeue,
        # e.g. an admin manually purged the row.
        self.recorder.storage.wrapped.dequeue()

        view = self.recorder.drill_view()
        entry = view.get(r1.task.id)
        self.assertEqual(entry.state, STATE_LOST)
        self.assertTrue(entry.safe_to_redispatch)
        self.assertEqual(view.redispatch_candidates(), (entry,))

    def test_history_gap_shown_for_pre_snapshot_items(self):
        # Enqueue directly into the raw storage *before* the journal
        # existed: the view must flag the missing history explicitly.
        raw = self.recorder.storage.wrapped
        legacy = self.task.s(9)
        raw.enqueue(self.huey.serialize_task(legacy))

        view = self.recorder.drill_view()
        entry = view.get(legacy.id)
        self.assertEqual(entry.state, STATE_HISTORY_GAP)
        self.assertFalse(entry.safe_to_redispatch)
        self.assertIsNone(entry.last_event)
        self.assertIn(entry, view.needs_review())
        self.assertIn('gap', entry.note)

    def test_view_is_read_only(self):
        r1 = self.enqueue(1)
        view = self.recorder.drill_view()

        self.assertIsInstance(view.entries(), tuple)
        entry = view.get(r1.task.id)
        self.assertRaises(AttributeError, setattr, entry, 'state', 'x')
        self.assertRaises(AttributeError, setattr, view.snapshot,
                          'taken_at', 0)
        # The view holds no reference to live storage.
        self.assertFalse(hasattr(view, 'storage'))

    def test_render_includes_events_and_states(self):
        r1 = self.enqueue(1)
        self.huey.dequeue()
        output = self.recorder.drill_view().render()
        self.assertIn('enqueue', output)
        self.assertIn('dequeue', output)
        self.assertIn(STATE_IN_FLIGHT, output)
        self.assertIn(r1.task.id, output)


class TestSqliteDrill(DrillTestCase):
    def setUp(self):
        self.tempdir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tempdir, True)
        super(TestSqliteDrill, self).setUp()

    def get_huey(self):
        return SqliteHuey(filename=os.path.join(self.tempdir, 'drill.db'),
                          utc=False)


if __name__ == '__main__':
    unittest.main()

