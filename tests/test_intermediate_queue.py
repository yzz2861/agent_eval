from datetime import datetime, timedelta, timezone
from unittest.mock import patch

import pytest

from rq import Queue, Worker
from rq.intermediate_queue import IntermediateQueue
from rq.job import JobStatus
from rq.maintenance import clean_intermediate_queue
from tests import RQTestCase
from tests.fixtures import say_hello


class TestIntermediateQueue(RQTestCase):
    def setUp(self):
        super().setUp()
        self.queue = Queue('foo', connection=self.connection)
        self.intermediate_queue = IntermediateQueue(self.queue.key, connection=self.connection)

    def test_set_first_seen(self):
        """Ensure that the first_seen attribute is set correctly."""
        intermediate_queue = self.intermediate_queue
        job = self.queue.enqueue(say_hello)

        # set_first_seen() should only succeed the first time around
        self.assertTrue(intermediate_queue.set_first_seen(job.id))
        self.assertFalse(intermediate_queue.set_first_seen(job.id))
        # It should succeed again after deleting the key
        self.connection.delete(intermediate_queue.get_first_seen_key(job.id))
        self.assertTrue(intermediate_queue.set_first_seen(job.id))

    def test_get_first_seen(self):
        """Ensure that the first_seen attribute is set correctly."""
        intermediate_queue = self.intermediate_queue
        job = self.queue.enqueue(say_hello)

        self.assertIsNone(intermediate_queue.get_first_seen(job.id))

        # Check first seen was set correctly
        intermediate_queue.set_first_seen(job.id)
        timestamp = intermediate_queue.get_first_seen(job.id)
        assert timestamp
        self.assertLess(datetime.now(tz=timezone.utc) - timestamp, timedelta(seconds=5))

    def test_should_be_cleaned_up(self):
        """Job in the intermediate queue should be cleaned up if it was seen more than 1 minute ago."""
        intermediate_queue = self.intermediate_queue
        job = self.queue.enqueue(say_hello)

        # Returns False if there's no first seen timestamp
        self.assertFalse(intermediate_queue.should_be_cleaned_up(job.id))
        # Returns False since first seen timestamp is less than 1 minute ago
        intermediate_queue.set_first_seen(job.id)
        self.assertFalse(intermediate_queue.should_be_cleaned_up(job.id))

        first_seen_key = intermediate_queue.get_first_seen_key(job.id)
        two_minutes_ago = datetime.now(tz=timezone.utc) - timedelta(minutes=2)
        self.connection.set(first_seen_key, two_minutes_ago.timestamp(), ex=10)
        self.assertTrue(intermediate_queue.should_be_cleaned_up(job.id))

    def test_get_job_ids(self):
        """Dequeueing job from a single queue moves job to intermediate queue."""
        intermediate_queue = self.intermediate_queue
        job_1 = self.queue.enqueue(say_hello)

        # Ensure that the intermediate queue is empty
        self.connection.delete(intermediate_queue.key)

        # Job ID is not in intermediate queue
        self.assertEqual(intermediate_queue.get_job_ids(), [])
        result = Queue.dequeue_any([self.queue], timeout=None, connection=self.connection)
        assert result
        _job, queue = result
        # After job is dequeued, the job ID is in the intermediate queue
        self.assertEqual(intermediate_queue.get_job_ids(), [job_1.id])

        # Test the blocking version
        job_2 = queue.enqueue(say_hello)
        result = Queue.dequeue_any([queue], timeout=1, connection=self.connection)
        assert result
        _job, queue = result
        # After job is dequeued, the job ID is in the intermediate queue
        self.assertEqual(intermediate_queue.get_job_ids(), [job_1.id, job_2.id])

        # After job_1.id is removed, only job_2.id is in the intermediate queue
        intermediate_queue.remove(job_1.id)
        self.assertEqual(intermediate_queue.get_job_ids(), [job_2.id])

    def test_dequeue_any_reliable_multi_queue(self):
        """Dequeueing from multiple queues hands off through the source queue."""
        foo = Queue('foo', connection=self.connection)
        bar = Queue('bar', connection=self.connection)
        foo_intermediate = IntermediateQueue(foo.key, connection=self.connection)
        bar_intermediate = IntermediateQueue(bar.key, connection=self.connection)
        self.connection.delete(foo_intermediate.key, bar_intermediate.key)

        job = bar.enqueue(say_hello, 'from Bar')
        result = Queue.dequeue_any([foo, bar], timeout=None, connection=self.connection)
        assert result
        dequeued_job, queue = result
        self.assertEqual(dequeued_job.id, job.id)
        self.assertEqual(queue, bar)
        self.assertEqual(foo_intermediate.get_job_ids(), [])
        self.assertEqual(bar_intermediate.get_job_ids(), [job.id])

        # A crash before execution leaves a recoverable handoff on the source queue.
        bar_intermediate.set_first_seen(job.id)
        first_seen_key = bar_intermediate.get_first_seen_key(job.id)
        two_minutes_ago = datetime.now(tz=timezone.utc) - timedelta(minutes=2)
        self.connection.set(first_seen_key, two_minutes_ago.timestamp(), ex=10)

        worker = Worker([foo, bar], connection=self.connection)
        self.assertEqual(bar_intermediate.cleanup(worker, bar), [job.id])
        self.assertEqual(bar_intermediate.get_job_ids(), [])
        self.assertEqual(bar.get_job_ids(), [job.id])
        self.assertIsNone(bar_intermediate.get_first_seen(job.id))

        # The same job can be handed off again from the same queue.
        result = Queue.dequeue_any([foo, bar], timeout=None, connection=self.connection)
        assert result
        dequeued_job, queue = result
        self.assertEqual(dequeued_job.id, job.id)
        self.assertEqual(queue, bar)
        self.assertEqual(bar_intermediate.get_job_ids(), [job.id])

    def test_cleanup_intermediate_queue_in_maintenance(self):
        """An unfinished handoff is recovered instead of failed."""
        intermediate_queue = self.intermediate_queue
        job = self.queue.enqueue(say_hello)
        self.connection.delete(intermediate_queue.key)

        # If the process dies after dequeuing but before starting the job, the job
        # stays QUEUED and its handoff entry remains in the intermediate queue.
        with patch.object(Worker, 'execute_job'):
            worker = Worker(self.queue, connection=self.connection)
            worker.work(burst=True)

            self.assertEqual(job.get_status(), JobStatus.QUEUED)
            self.assertNotIn(job.id, self.queue.get_job_ids())
            self.assertEqual(intermediate_queue.get_job_ids(), [job.id])

            self.assertIsNone(intermediate_queue.get_first_seen(job.id))
            intermediate_queue.cleanup(worker, self.queue)
            # The first pass only marks the handoff as seen, leaving a grace period
            # for a healthy worker to register its execution.
            self.assertIsNotNone(intermediate_queue.get_first_seen(job.id))
            self.assertFalse(intermediate_queue.should_be_cleaned_up(job.id))
            self.assertEqual(intermediate_queue.get_job_ids(), [job.id])

            # Once the grace period has passed, the handoff is recovered.
            first_seen_key = intermediate_queue.get_first_seen_key(job.id)
            two_minutes_ago = datetime.now(tz=timezone.utc) - timedelta(minutes=2)
            self.connection.set(first_seen_key, two_minutes_ago.timestamp(), ex=10)

            recovered = intermediate_queue.cleanup(worker, self.queue)
            self.assertEqual(recovered, [job.id])
            self.assertEqual(intermediate_queue.get_job_ids(), [])
            self.assertEqual(job.get_status(), JobStatus.QUEUED)
            self.assertEqual(self.queue.get_job_ids(), [job.id])
            self.assertIsNone(intermediate_queue.get_first_seen(job.id))

            # The same job can be picked up again.
            result = Queue.dequeue_any([self.queue], timeout=None, connection=self.connection)
            assert result
            recovered_job, queue = result
            self.assertEqual(recovered_job.id, job.id)
            self.assertEqual(queue, self.queue)
            self.assertEqual(intermediate_queue.get_job_ids(), [job.id])

    def test_cleanup_intermediate_queue(self):
        """Stale handoffs are removed, never delivered twice."""
        intermediate_queue = self.intermediate_queue
        job = self.queue.enqueue(say_hello)
        self.connection.delete(intermediate_queue.key)

        result = Queue.dequeue_any([self.queue], timeout=None, connection=self.connection)
        assert result
        self.assertEqual(intermediate_queue.get_job_ids(), [job.id])
        worker = Worker(self.queue, connection=self.connection)

        # A job that already finished successfully must not be redelivered; only
        # its stale handoff entry is dropped.
        job.set_status(JobStatus.FINISHED)
        intermediate_queue.cleanup(worker, self.queue)
        self.assertEqual(intermediate_queue.get_job_ids(), [])
        self.assertEqual(self.queue.get_job_ids(), [])
        self.assertEqual(job.get_status(), JobStatus.FINISHED)

        # If the job no longer exists, its intermediate entry is removed immediately.
        job_2 = self.queue.enqueue(say_hello)
        Queue.dequeue_any([self.queue], timeout=None, connection=self.connection)
        self.assertEqual(intermediate_queue.get_job_ids(), [job_2.id])
        job_2.delete()
        intermediate_queue.cleanup(worker, self.queue)
        self.assertEqual(intermediate_queue.get_job_ids(), [])

        # A job owned by a live execution is left alone and is not marked as seen.
        job_3 = self.queue.enqueue(say_hello)
        Queue.dequeue_any([self.queue], timeout=None, connection=self.connection)
        worker.prepare_execution(job_3)
        intermediate_queue.cleanup(worker, self.queue)
        self.assertEqual(intermediate_queue.get_job_ids(), [job_3.id])
        self.assertIsNone(intermediate_queue.get_first_seen(job_3.id))

    def test_no_cleanup_while_in_started_queue(self):
        """Ensure jobs stuck in the intermediate queue are cleaned up."""
        intermediate_queue = self.intermediate_queue
        job = self.queue.enqueue(say_hello)

        self.connection.delete(intermediate_queue.key)

        # If job execution fails after it's dequeued, job should be in the intermediate queue
        # and it's status is still QUEUED
        with patch.object(Worker, 'perform_job'):
            worker = Worker(self.queue, connection=self.connection)
            worker.work(burst=True)

            # If worker.perform_job() does nothing, job status should be `queued`
            # even though it's not in the queue, but it should be in the intermediate queue
            # and the job should be in the started queue (since we only mocked perform_job)
            self.assertEqual(job.get_status(), JobStatus.QUEUED)
            self.assertNotIn(job.id, self.queue.get_job_ids())
            self.assertEqual(intermediate_queue.get_job_ids(), [job.id])

            self.assertIn(job.id, job.started_job_registry.get_job_ids())
            # The worker's in-process execution is dropped once the horse exits,
            # but the execution itself is still in Redis
            execution = job.get_executions()[0]
            self.assertIn(
                (execution.job_id, execution.id),
                job.started_job_registry.get_job_and_execution_ids(),
            )

            # this should NOT remove the job from the queue, nor set the first see key
            # because it's still in the "execution state".
            # perform_job was mocked and never called success or failure.
            intermediate_queue.cleanup(worker, self.queue)
            self.assertIsNone(intermediate_queue.get_first_seen(job.id))

            self.assertEqual(job.get_status(), JobStatus.QUEUED)

    def test_clean_intermediate_queue_deprecation(self):
        with pytest.deprecated_call():
            worker = Worker(self.queue, connection=self.connection)
            clean_intermediate_queue(worker, self.queue)
