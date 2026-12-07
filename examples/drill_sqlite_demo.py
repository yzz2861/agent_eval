"""
现场演练 (live drill) demo: reconstruct a read-only queue view from Huey
SQLite storage records.

Scenario:

1. A "legacy" message is enqueued *before* event recording starts -- the
   drill view must show it as a history gap.
2. Recording begins (DrillRecorder wraps the storage).
3. Several tasks are enqueued; one is scheduled for the future.
4. A simulated consumer dequeues the "crash victim" task and pauses --
   no result is ever stored (crash between dequeue and settle).
5. A control task is dequeued and executed for real, storing its result.
6. A "lost" message vanishes from the queue without a recorded dequeue.
7. The read-only drill view is rebuilt from the storage records and
   printed for the operator, who can see which messages are safe to
   re-dispatch and which need manual review.

Run: python examples/drill_sqlite_demo.py
"""

import datetime
import os
import shutil
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

from huey.api import SqliteHuey
from huey.contrib.drill import DrillRecorder


def main():
    tempdir = tempfile.mkdtemp(prefix='huey-drill-')
    try:
        db_file = os.path.join(tempdir, 'drill-demo.db')
        huey = SqliteHuey('drill-demo', filename=db_file, utc=False)

        @huey.task()
        def demo_task(n):
            return n * 10

        # 1. Legacy message enqueued before recording starts (history gap).
        # Negative priority keeps it at the back of the FIFO so the demo
        # dequeues below hit the tasks we expect.
        legacy = demo_task.s(0)
        huey.storage.enqueue(huey.serialize_task(legacy), priority=-1)

        # 2. Start recording storage events.
        recorder = DrillRecorder(huey.storage)
        huey.storage = recorder.storage

        # 3. Enqueue tasks; order matters for the FIFO dequeues below.
        crash_victim = demo_task.s(1)
        control = demo_task.s(2)
        lost = demo_task.s(3)
        pending = demo_task.s(4)
        for task in (crash_victim, control, lost, pending):
            huey.enqueue(task)

        scheduled = demo_task.s(5, eta=datetime.datetime.now() +
                              datetime.timedelta(hours=1))
        huey.add_schedule(scheduled)

        # 4. Consumer dequeues the crash victim and pauses -- no result.
        victim_task = huey.dequeue()
        assert victim_task.id == crash_victim.id
        print('paused after dequeue of %s (no result stored)'
              % victim_task.id)

        # 5. Control task runs to completion for real.
        control_task = huey.dequeue()
        assert control_task.id == control.id
        huey.execute(control_task)
        print('control task %s executed, result stored' % control_task.id)

        # 6. The "lost" message disappears without a recorded dequeue.
        recorder.storage.wrapped.dequeue()

        # 7. Rebuild the read-only drill view from the storage records.
        view = recorder.drill_view()
        print()
        print(view.render())
        print()

        # Verify the reconstruction matches the scenario.
        expect = {
            legacy.id: 'history-gap',
            crash_victim.id: 'in-flight',
            control.id: 'settled',
            lost.id: 'lost',
            pending.id: 'pending',
            scheduled.id: 'scheduled',
        }
        for task_id, state in expect.items():
            entry = view.get(task_id)
            assert entry is not None, task_id
            assert entry.state == state, (task_id, entry.state, state)

        candidates = view.redispatch_candidates()
        assert [e.task_id for e in candidates] == [lost.id]
        assert set(e.task_id for e in view.needs_review()) == \
            set((legacy.id, crash_victim.id))

        print('drill checks passed:')
        print('  safe to re-dispatch : %s' % [e.task_id for e in candidates])
        print('  needs manual review : %s'
              % [e.task_id for e in view.needs_review()])
        return 0
    finally:
        shutil.rmtree(tempdir, True)


if __name__ == '__main__':
    sys.exit(main())
