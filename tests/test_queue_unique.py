"""Tests for Queue unique job enqueue behavior."""

from datetime import datetime, timedelta, timezone

from rq import Queue
from rq.exceptions import DuplicateJobError
from rq.executions import Execution, ExecutionRegistry
from rq.job import JobStatus
from rq.job_history import JobHistory
from rq.rate_limit import RateLimit
from rq.scheduler import RQScheduler
from tests import RQTestCase
from tests.fixtures import div_by_zero, say_hello


class TestEnqueueJobUnique(RQTestCase):
    """Tests for Queue unique enqueue integration."""

    def test_unique_allows_redispatch_of_unfinished_identity(self):
        queue = Queue(connection=self.connection)
        job = queue.enqueue(say_hello, job_id='redispatch-job', unique=True)

        redispatched = queue.enqueue(say_hello, job_id='redispatch-job', unique=True)

        self.assertEqual(queue.job_ids, [job.id])
        self.assertEqual(redispatched.get_status(), JobStatus.QUEUED)

    def test_unique_allows_redispatch_of_orphaned_started_identity(self):
        queue = Queue(connection=self.connection)
        job = queue.enqueue(say_hello, job_id='orphaned-job', unique=True)
        job.set_status(JobStatus.STARTED)
        execution = Execution(id='exec-1', job_id=job.id, connection=self.connection, worker_name='gone-worker')
        execution.created_at = job.started_at or job.enqueued_at
        execution.last_heartbeat = execution.created_at
        execution.save(ttl=60)
        ExecutionRegistry(job.id, self.connection).add(execution=execution, ttl=60)
        queue.started_job_registry.add_execution(execution, ttl=60)

        redispatched = queue.enqueue(say_hello, job_id='orphaned-job', unique=True)

        self.assertEqual(queue.job_ids, ['orphaned-job'])
        self.assertEqual(redispatched.get_status(), JobStatus.QUEUED)
        self.assertIsNone(JobHistory.fetch('orphaned-job', self.connection))
        self.assertFalse(self.connection.exists(execution.key))
        self.assertNotIn(execution.composite_key, queue.started_job_registry)

    def test_unique_rejects_redispatch_of_completed_identity(self):
        queue = Queue(connection=self.connection, is_async=False)
        queue.enqueue(say_hello, job_id='completed-job', unique=True, result_ttl=0)

        self.assertTrue(JobHistory.exists('completed-job', self.connection))
        with self.assertRaises(DuplicateJobError):
            queue.enqueue(say_hello, job_id='completed-job', unique=True)

    def test_unique_allows_redispatch_of_failed_identity(self):
        queue = Queue(connection=self.connection, is_async=False)
        job = queue.enqueue(div_by_zero, 1, job_id='failed-job', unique=True)

        self.assertEqual(job.get_status(), JobStatus.FAILED)
        self.assertIsNone(JobHistory.fetch('failed-job', self.connection))

        redispatched = queue.enqueue(say_hello, job_id='failed-job', unique=True)
        self.assertEqual(redispatched.get_status(), JobStatus.QUEUED)

    def test_unique_with_dependencies_raises_exception(self):
        """unique=True with job dependencies raises ValueError."""
        queue = Queue(connection=self.connection)

        # First create a dependency job
        dependency_job = queue.enqueue(say_hello, job_id='dependency-job')

        # Try to enqueue a unique job with dependencies
        with self.assertRaises(ValueError) as context:
            queue.enqueue(say_hello, job_id='dependent-job', depends_on=dependency_job, unique=True)

        self.assertIn('unique=True is not supported with job dependencies', str(context.exception))

    def test_schedule_job_unique_redispatches_unfinished_identity(self):
        """schedule_job with unique=True replaces an unfinished duplicate job_id."""
        queue = Queue(connection=self.connection)

        # Create and schedule first job
        job1 = queue.create_job(say_hello, job_id='scheduled-unique-job')
        scheduled_time = datetime.now(timezone.utc) + timedelta(hours=1)
        queue.schedule_job(job1, scheduled_time, unique=True)

        # Verify job is scheduled
        self.assertEqual(job1.get_status(), JobStatus.SCHEDULED)

        # Redispatch the same unfinished identity.
        job2 = queue.create_job(say_hello, job_id='scheduled-unique-job')
        queue.schedule_job(job2, scheduled_time, unique=True)
        self.assertEqual(self.connection.zcard(queue.scheduled_job_registry.key), 1)

    def test_enqueue_at_unique_redispatches_unfinished_identity(self):
        """enqueue_at and enqueue_in replace an unfinished duplicate job_id."""
        queue = Queue(connection=self.connection)
        scheduled_time = datetime.now(timezone.utc) + timedelta(hours=1)

        job = queue.enqueue_at(scheduled_time, say_hello, job_id='enqueue-at-unique-job', unique=True)
        self.assertEqual(job.get_status(), JobStatus.SCHEDULED)
        self.assertIn(job.id, queue.scheduled_job_registry)

        queue.enqueue_at(scheduled_time, say_hello, job_id='enqueue-at-unique-job', unique=True)
        queue.enqueue_in(timedelta(hours=1), say_hello, job_id='enqueue-at-unique-job', unique=True)
        self.assertEqual(self.connection.zcard(queue.scheduled_job_registry.key), 1)

    def test_scheduler_enqueues_unique_scheduled_job(self):
        """RQScheduler moves a job scheduled with unique=True to its queue."""
        queue = Queue(connection=self.connection)
        scheduled_time = datetime.now(timezone.utc) - timedelta(seconds=1)
        job = queue.enqueue_at(scheduled_time, say_hello, job_id='due-unique-job', unique=True)

        scheduler = RQScheduler([queue], connection=self.connection)
        scheduler.acquire_locks()
        scheduler.enqueue_scheduled_jobs()

        self.assertEqual(queue.job_ids, [job.id])
        self.assertEqual(job.get_status(), JobStatus.QUEUED)
        self.assertNotIn(job.id, queue.scheduled_job_registry)

        redispatched = queue.enqueue(say_hello, job_id='due-unique-job', unique=True)
        self.assertEqual(queue.job_ids, [job.id])
        self.assertEqual(redispatched.get_status(), JobStatus.QUEUED)

    def test_enqueue_at_unique_requires_job_id(self):
        """enqueue_at with unique=True without an explicit job_id raises ValueError."""
        queue = Queue(connection=self.connection)
        scheduled_time = datetime.now(timezone.utc) + timedelta(hours=1)

        with self.assertRaises(ValueError):
            queue.enqueue_at(scheduled_time, say_hello, unique=True)

    def test_unique_with_rate_limit_raises(self):
        """unique=True with a rate-limited job raises ValueError."""
        queue = Queue(connection=self.connection)
        rate_limit = RateLimit(key='rl', concurrency=1)

        with self.assertRaises(ValueError) as context:
            queue.enqueue(say_hello, job_id='unique-rl-job', unique=True, rate_limit=rate_limit)

        self.assertIn('rate-limited jobs', str(context.exception))

    def test_unique_requires_job_id(self):
        """unique=True without an explicit job_id raises ValueError."""
        queue = Queue(connection=self.connection)

        # enqueue
        with self.assertRaises(ValueError):
            queue.enqueue(say_hello, unique=True)

        # enqueue_job
        job = queue.create_job(say_hello)
        with self.assertRaises(ValueError):
            queue.enqueue_job(job, unique=True)

        # schedule_job
        job = queue.create_job(say_hello)
        scheduled_time = datetime.now(timezone.utc) + timedelta(hours=1)
        with self.assertRaises(ValueError):
            queue.schedule_job(job, scheduled_time, unique=True)
