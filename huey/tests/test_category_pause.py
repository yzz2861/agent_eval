import datetime
import os
import shutil
import tempfile
import time

from huey import MemoryHuey
from huey import SqliteHuey
from huey.consumer import Consumer
from huey.consumer import Scheduler
from huey.exceptions import ResultTimeout
from huey.registry import Message
from huey.tests.base import BaseTestCase


# Fixed clock for the whole scenario. The subtitle category is paused at T0
# and resumed two hours later at T_RESUME, matching the service window.
T0 = datetime.datetime(2026, 1, 2, 12, 0, 0)
T_RESUME = T0 + datetime.timedelta(hours=2)
T_LATER = T_RESUME + datetime.timedelta(hours=1)

SUBTITLE_CATEGORY = 'subtitle'
REVIEW_CATEGORY = 'review'


class _NoSleepScheduler(Scheduler):
    def sleep_for_interval(self, current, interval):
        pass


class _TraceConsumer(Consumer):
    scheduler_class = _NoSleepScheduler


class CategoryPauseResumeTests(BaseTestCase):
    consumer_class = _TraceConsumer

    def get_huey(self):
        # Naive local clock, same convention as the consumer scheduling tests.
        return MemoryHuey(utc=False)

    def make_consumer(self, workers=1):
        return self.consumer(workers=workers)

    def worker(self, consumer):
        return consumer.worker_threads[0][0]

    def run_scheduler(self, consumer, now):
        scheduler = consumer._create_scheduler()
        scheduler._next_loop = time.monotonic() + 60
        scheduler._next_periodic = time.monotonic() - 60
        scheduler.loop(now)

    def run_workers(self, consumer, count, now):
        worker = self.worker(consumer)
        for _ in range(count):
            worker.loop(now)

    def test_pause_resume_trace_with_legacy_message(self):
        trace = []

        @self.huey.task(name=SUBTITLE_CATEGORY)
        def subtitle_transcription(segment):
            trace.append((SUBTITLE_CATEGORY, segment))
            return segment

        @self.huey.task(name=REVIEW_CATEGORY)
        def review_job(job_id):
            trace.append((REVIEW_CATEGORY, job_id))
            return job_id

        consumer = self.make_consumer()

        # --- Setup: review jobs are immediate; subtitle jobs carry ETAs. ---
        review_job('r1')
        review_job('r2')
        subtitle_transcription.schedule(
            ('s-due-30m',), eta=T0 + datetime.timedelta(minutes=30))
        subtitle_transcription.schedule(
            ('s-due-90m',), eta=T0 + datetime.timedelta(minutes=90))
        subtitle_transcription.schedule(
            ('s-due-at-resume',), eta=T_RESUME)
        subtitle_transcription.schedule(
            ('s-future',), eta=T_RESUME + datetime.timedelta(minutes=60))

        # Drain the initial queue at T0. Reviews execute; subtitle messages
        # are parked into the schedule with their original ETAs.
        self.run_workers(consumer, 6, T0)
        self.assertEqual(trace, [(REVIEW_CATEGORY, 'r1'),
                                 (REVIEW_CATEGORY, 'r2')])
        self.assertEqual(self.huey.pending_count(), 0)
        self.assertEqual(self.huey.scheduled_count(), 4)

        # --- Pause the subtitle category at the fixed clock T0. ----------
        summary = consumer.pause_category(SUBTITLE_CATEGORY, now=T0)
        self.assertEqual(summary['category'], SUBTITLE_CATEGORY)
        self.assertEqual(summary['scheduled_moved'], 4)
        self.assertEqual(consumer.paused_categories(), [SUBTITLE_CATEGORY])
        self.assertTrue(consumer.is_category_paused(SUBTITLE_CATEGORY))
        self.assertEqual(self.huey.pending_count(), 0)
        self.assertEqual(self.huey.scheduled_count(), 0)

        # The original expiry times are still queryable and unchanged.
        held = consumer.paused_items(SUBTITLE_CATEGORY)
        self.assertEqual(
            [eta for eta, _ in held],
            [T0 + datetime.timedelta(minutes=30),
             T0 + datetime.timedelta(minutes=90),
             T_RESUME,
             T_RESUME + datetime.timedelta(minutes=60)])
        self.assertEqual([task.args[0] for _, task in held],
                         ['s-due-30m', 's-due-90m',
                          's-due-at-resume', 's-future'])

        # --- Mix in a historical serialized message (older Message shape). -
        subtitle_name = self.huey._registry.task_to_string(
            subtitle_transcription.task_class)
        legacy_eta = T0 + datetime.timedelta(minutes=5)
        legacy_message = Message(
            'legacy-subtitle-0001', subtitle_name, legacy_eta,
            0, None, None, ('legacy-segment',), {})
        legacy_blob = self.huey.serializer.serialize(legacy_message)
        self.huey.storage.add_paused_task(
            SUBTITLE_CATEGORY, legacy_blob, legacy_eta)

        # New messages of the paused category keep arriving before resume.
        subtitle_transcription('s-new-immediate')
        self.assertEqual(self.huey.paused_count(SUBTITLE_CATEGORY), 6)

        # --- Other Huey actors keep running, including scheduled work. ----
        review_job('r3')
        review_job.schedule(('r-scheduled',),
                            eta=T0 + datetime.timedelta(minutes=10))
        # r3 is immediate; the scheduled review is parked on the second loop.
        self.run_workers(consumer, 2, T0)
        self.run_scheduler(consumer, T0 + datetime.timedelta(minutes=10))
        self.run_workers(consumer, 1, T0 + datetime.timedelta(minutes=10))

        # The hot scheduler at the resume clock sees an empty active schedule:
        # paused items live in the holding area and cannot be read out early.
        self.run_scheduler(consumer, T_RESUME)
        self.assertEqual(self.huey.pending_count(), 0)
        self.assertEqual(self.huey.scheduled_count(), 0)

        trace_before_resume = list(trace)
        self.assertEqual(
            trace_before_resume,
            [(REVIEW_CATEGORY, 'r1'),
             (REVIEW_CATEGORY, 'r2'),
             (REVIEW_CATEGORY, 'r3'),
             (REVIEW_CATEGORY, 'r-scheduled')])
        self.assertFalse(any(category == SUBTITLE_CATEGORY
                            for category, _ in trace_before_resume))

        # --- Resume: release only a small batch of due items (limit=2). ----
        released = consumer.resume_category(
            SUBTITLE_CATEGORY, now=T_RESUME, batch_size=2)
        self.assertEqual([task.args[0] for task in released],
                         ['s-new-immediate', 'legacy-segment'])
        self.assertFalse(consumer.is_category_paused(SUBTITLE_CATEGORY))
        self.assertEqual(consumer.paused_categories(), [])

        self.run_workers(consumer, len(released), T_RESUME)
        self.assertEqual(
            trace,
            trace_before_resume + [
                (SUBTITLE_CATEGORY, 's-new-immediate'),
                (SUBTITLE_CATEGORY, 'legacy-segment')])

        # The remaining items keep their original ETAs; the unexpired one
        # (T_RESUME + 60m) is still held and was not pulled by the scheduler.
        remaining = consumer.paused_items(SUBTITLE_CATEGORY)
        self.assertEqual(
            [eta for eta, _ in remaining],
            [T0 + datetime.timedelta(minutes=30),
             T0 + datetime.timedelta(minutes=90),
             T_RESUME,
             T_RESUME + datetime.timedelta(minutes=60)])

        # --- Second batch releases the next two due items. ----------------
        released = consumer.resume_category(
            SUBTITLE_CATEGORY, now=T_RESUME, limit=2)
        self.assertEqual([task.args[0] for task in released],
                         ['s-due-30m', 's-due-90m'])
        self.run_workers(consumer, len(released), T_RESUME)
        self.assertEqual(
            trace,
            trace_before_resume + [
                (SUBTITLE_CATEGORY, 's-new-immediate'),
                (SUBTITLE_CATEGORY, 'legacy-segment'),
                (SUBTITLE_CATEGORY, 's-due-30m'),
                (SUBTITLE_CATEGORY, 's-due-90m')])

        # --- Advance the fixed clock past the last original ETA and drain. -
        self.run_scheduler(consumer, T_RESUME)
        released = consumer.resume_category(
            SUBTITLE_CATEGORY, now=T_LATER)
        self.assertEqual([task.args[0] for task in released],
                         ['s-due-at-resume', 's-future'])
        self.run_workers(consumer, len(released), T_LATER)

        # The complete before/after execution trace is directly checkable.
        self.assertEqual(
            trace,
            [(REVIEW_CATEGORY, 'r1'),
             (REVIEW_CATEGORY, 'r2'),
             (REVIEW_CATEGORY, 'r3'),
             (REVIEW_CATEGORY, 'r-scheduled'),
             (SUBTITLE_CATEGORY, 's-new-immediate'),
             (SUBTITLE_CATEGORY, 'legacy-segment'),
             (SUBTITLE_CATEGORY, 's-due-30m'),
             (SUBTITLE_CATEGORY, 's-due-90m'),
             (SUBTITLE_CATEGORY, 's-due-at-resume'),
             (SUBTITLE_CATEGORY, 's-future')])
        self.assertEqual(self.huey.paused_count(SUBTITLE_CATEGORY), 0)

    def test_worker_and_scheduler_rehold_paused_messages(self):
        trace = []

        @self.huey.task(name=SUBTITLE_CATEGORY)
        def subtitle_transcription(segment):
            trace.append(segment)
            return segment

        consumer = self.make_consumer()
        worker = self.worker(consumer)
        now = datetime.datetime(2026, 3, 1, 9, 0, 0)

        consumer.pause_category(SUBTITLE_CATEGORY, now=now)

        # A due subtitle message that reached the active schedule is read
        # by the hot scheduler and must be re-held, never enqueued.
        scheduled_task = subtitle_transcription.s(
            'from-schedule', eta=now)
        self.huey.add_schedule(scheduled_task)
        self.run_scheduler(consumer, now + datetime.timedelta(seconds=1))
        self.assertEqual(self.huey.scheduled_count(), 0)
        self.assertEqual(trace, [])
        self.assertIn('from-schedule',
                      [task.args[0] for _, task in
                       consumer.paused_items(SUBTITLE_CATEGORY)])

        # A subtitle message already in the active queue is re-held by the
        # worker instead of being executed.
        queued_task = subtitle_transcription.s('from-queue')
        self.huey.storage.enqueue(
            self.huey.serialize_task(queued_task), queued_task.priority)
        worker.loop(now)
        self.assertEqual(trace, [])
        held_args = [task.args[0] for _, task in
                     consumer.paused_items(SUBTITLE_CATEGORY)]
        self.assertIn('from-queue', held_args)

        released = consumer.resume_category(
            SUBTITLE_CATEGORY, now=now + datetime.timedelta(seconds=2))
        self.assertEqual({task.args[0] for task in released},
                         {'from-schedule', 'from-queue'})
        self.run_workers(consumer, len(released),
                         now + datetime.timedelta(seconds=2))
        # Immediate (eta=None) entry is released before the scheduled one.
        self.assertEqual(trace, ['from-queue', 'from-schedule'])

    def test_resume_clock_gating_and_batch_limit(self):
        trace = []

        @self.huey.task(name=SUBTITLE_CATEGORY)
        def subtitle_transcription(segment):
            trace.append(segment)
            return segment

        consumer = self.make_consumer()
        worker = self.worker(consumer)
        t0 = datetime.datetime(2026, 5, 1, 0, 0, 0)
        future_eta = t0 + datetime.timedelta(hours=2)

        subtitle_transcription.schedule(('future',), eta=future_eta)
        worker.loop(t0)  # park the message in the schedule
        self.assertEqual(self.huey.scheduled_count(), 1)

        self.huey.pause_task_category(SUBTITLE_CATEGORY, now=t0)
        self.assertEqual(self.huey.paused_count(SUBTITLE_CATEGORY), 1)

        # Resuming one hour early releases nothing: the original ETA is in
        # the future and must not be read out early.
        released = self.huey.resume_task_category(
            SUBTITLE_CATEGORY, now=t0 + datetime.timedelta(hours=1))
        self.assertEqual(released, [])
        self.assertEqual(self.huey.paused_count(SUBTITLE_CATEGORY), 1)
        self.assertEqual(consumer.paused_items(SUBTITLE_CATEGORY)[0][0],
                         future_eta)

        # At the original expiry a bounded batch releases the message.
        released = self.huey.resume_category(
            SUBTITLE_CATEGORY, now=future_eta, count=1)
        self.assertEqual([task.args[0] for task in released], ['future'])
        self.run_workers(consumer, 1, future_eta)
        self.assertEqual(trace, ['future'])

    def test_explicit_category_decorator(self):
        trace = []

        @self.huey.task(category='video.subtitle')
        def transcribe_segment(segment):
            trace.append(segment)
            return segment

        consumer = self.make_consumer()
        worker = self.worker(consumer)
        now = datetime.datetime(2026, 6, 1, 12, 0, 0)

        consumer.pause_category('video.subtitle', now=now)
        transcribe_segment('held-segment')
        self.assertEqual(
            self.huey.paused_count('video.subtitle'), 1)

        # The worker has nothing to dequeue because enqueue routed the task.
        worker.loop(now)
        self.assertEqual(trace, [])

        consumer.resume_category('video.subtitle', now=now)
        worker.loop(now)
        self.assertEqual(trace, ['held-segment'])

    def test_running_consumer_pause_resume_threads(self):
        trace = []

        @self.huey.task(name=SUBTITLE_CATEGORY)
        def subtitle_transcription(segment):
            trace.append(segment)
            time.sleep(0.05)
            return segment

        @self.huey.task()
        def add_one(value):
            return value + 1

        consumer = self.consumer(workers=1)
        consumer.start()
        try:
            ready = add_one(1)
            self.assertEqual(ready.get(blocking=True, timeout=5), 2)

            consumer.pause_category(SUBTITLE_CATEGORY)
            held = subtitle_transcription('threaded-segment')
            with self.assertRaises(ResultTimeout):
                held.get(blocking=True, timeout=0.5)
            self.assertEqual(trace, [])

            consumer.resume_category(SUBTITLE_CATEGORY)
            self.assertEqual(held.get(blocking=True, timeout=5),
                             'threaded-segment')
            self.assertEqual(trace, ['threaded-segment'])
        finally:
            consumer.stop(graceful=True)

    def test_sqlite_backend_paused_store_with_legacy_message(self):
        tmpdir = tempfile.mkdtemp(prefix='huey-category-pause-')
        db_path = os.path.join(tmpdir, 'huey_category_pause.db')
        huey = SqliteHuey(filename=db_path, utc=False)
        consumer = Consumer(huey, workers=1, initial_delay=0.001,
                           max_delay=0.001, check_worker_health=False)
        worker = consumer.worker_threads[0][0]
        try:
            trace = []

            @huey.task(name=SUBTITLE_CATEGORY)
            def subtitle_transcription(segment):
                trace.append(segment)
                return segment

            now = datetime.datetime(2026, 9, 1, 12, 0, 0)
            huey.pause_category(SUBTITLE_CATEGORY, now=now)

            subtitle_name = huey._registry.task_to_string(
                subtitle_transcription.task_class)
            legacy = Message('legacy-sqlite-1', subtitle_name, now,
                             0, None, None, ('legacy-sqlite-segment',), {})
            huey.storage.add_paused_task(
                SUBTITLE_CATEGORY,
                huey.serializer.serialize(legacy), now)

            items = huey.paused_items(SUBTITLE_CATEGORY)
            self.assertEqual(len(items), 1)
            self.assertEqual(items[0][0], now)

            released = huey.resume_category(SUBTITLE_CATEGORY, now=now)
            self.assertEqual([task.args[0] for task in released],
                             ['legacy-sqlite-segment'])
            worker.loop(now)
            self.assertEqual(trace, ['legacy-sqlite-segment'])
        finally:
            huey.storage.close()
            shutil.rmtree(tmpdir, ignore_errors=True)
