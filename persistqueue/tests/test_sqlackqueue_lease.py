# coding=utf-8
"""Scenario tests for lease-based failover of SQLiteAckQueue.

A standby process attaching to the same SQLite queue must only recover
tasks whose claimer is gone (missing/expired lease), never steal tasks
from a live consumer, and a late submission carrying an old claim token
must be rejected with 'StaleTokenError'.
"""

import os
import shutil
import sqlite3
import tempfile
import time
import unittest

from persistqueue import Empty, StaleTokenError
from persistqueue.serializers import pickle as pickle_serializer
from persistqueue.sqlackqueue import AckStatus, SQLiteAckQueue


class _RowCounter:
    def __init__(self):
        self.rows = 0


class _CountingCursor:
    def __init__(self, cursor, counter):
        self._cursor = cursor
        self._counter = counter

    def fetchone(self):
        row = self._cursor.fetchone()
        if row is not None:
            self._counter.rows += 1
        return row

    def fetchall(self):
        rows = self._cursor.fetchall()
        self._counter.rows += len(rows)
        return rows

    def __getattr__(self, name):
        return getattr(self._cursor, name)


class _CountingConnection:
    """Connection proxy counting rows fetched from the database."""

    def __init__(self, conn, counter):
        self._conn = conn
        self._counter = counter

    def execute(self, sql, parameters=()):
        cursor = self._conn.execute(sql, parameters)
        return _CountingCursor(cursor, self._counter)

    def __enter__(self):
        self._conn.__enter__()
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        return self._conn.__exit__(exc_type, exc_val, exc_tb)

    def __getattr__(self, name):
        return getattr(self._conn, name)


class SQLiteAckQueueLeaseTest(unittest.TestCase):
    def setUp(self):
        self.path = tempfile.mkdtemp(suffix='sqlackqueue_lease')

    def tearDown(self):
        shutil.rmtree(self.path, ignore_errors=True)

    def _db_file(self):
        return os.path.join(self.path, 'data.db')

    def _insert_legacy_unack(self, payloads):
        """Insert rows claimed by a pre-lease client (NULL lease columns)."""
        conn = sqlite3.connect(self._db_file())
        try:
            for payload in payloads:
                conn.execute(
                    'INSERT INTO `ack_queue_default` '
                    '(data, timestamp, status) VALUES (?, ?, ?)',
                    (pickle_serializer.dumps(payload), time.time(),
                     AckStatus.unack),
                )
            conn.commit()
        finally:
            conn.close()

    def test_standby_only_resumes_orphaned_claims(self):
        active = SQLiteAckQueue(self.path, lease_seconds=60.0)
        active.put('active-task')
        active_task = active.get()  # claimed by the live process
        self._insert_legacy_unack(['legacy-0', 'legacy-1'])

        standby = SQLiteAckQueue(self.path, lease_seconds=60.0)
        # only the orphaned legacy claims are resumed
        self.assertEqual(2, standby.ready_count())
        # the claim of the live process is preserved
        self.assertEqual(1, standby.unack_count())
        # the standby never receives the actively claimed task
        self.assertEqual('legacy-0', standby.get(block=False))
        self.assertEqual('legacy-1', standby.get(block=False))
        self.assertRaises(Empty, standby.get, block=False)
        # the active process can still submit its result
        self.assertEqual(1, active.ack(active_task))
        self.assertEqual(1, standby.acked_count())
        active.close()
        standby.close()

    def test_takeover_after_lease_expiry_and_stale_token_rejected(self):
        active = SQLiteAckQueue(self.path, lease_seconds=0.2)
        active.put('task-1')
        raw = active.get(raw=True)
        self.assertIn('token', raw)

        standby = SQLiteAckQueue(self.path, auto_resume=False,
                                 lease_seconds=60.0)
        # the valid lease protects the task from the standby
        self.assertRaises(Empty, standby.get, block=False)
        # once the lease expires the standby takes over the task
        time.sleep(0.5)
        taken_over = standby.get(block=False)
        self.assertEqual('task-1', taken_over)
        # the old claim credential arrives late and is rejected,
        # distinguishable from success (id) and unknown item (None)
        self.assertRaises(StaleTokenError, active.ack, id=raw['pqid'])
        self.assertRaises(StaleTokenError, active.ack,
                          id=raw['pqid'], token=raw['token'])
        self.assertRaises(StaleTokenError, active.nack, id=raw['pqid'])
        self.assertRaises(StaleTokenError, active.ack_failed,
                          id=raw['pqid'])
        # the new owner submits the result normally
        self.assertEqual(raw['pqid'], standby.ack(taken_over))
        self.assertEqual(1, standby.acked_count())
        active.close()
        standby.close()

    def test_clean_close_releases_claims(self):
        active = SQLiteAckQueue(self.path, lease_seconds=300.0)
        active.put('task-1')
        active.get()
        active.close()
        # released claims are claimable without waiting for lease expiry
        standby = SQLiteAckQueue(self.path, auto_resume=False)
        self.assertEqual('task-1', standby.get(block=False))
        standby.close()

    def test_restart_never_resumes_acked_tasks(self):
        queue = SQLiteAckQueue(self.path)
        queue.put('task-1')
        queue.put('task-2')
        queue.ack(queue.get())
        queue.close()
        # repeated restarts must not resurrect the acked task
        for _ in range(3):
            queue = SQLiteAckQueue(self.path)
            self.assertEqual(1, queue.acked_count())
            self.assertEqual(1, queue.qsize())
            self.assertEqual('task-2', queue.get(block=False))
            # the claim is released on close, not acked
            queue.close()
        queue = SQLiteAckQueue(self.path)
        queue.ack(queue.get(block=False))
        queue.close()
        queue = SQLiteAckQueue(self.path)
        self.assertEqual(2, queue.acked_count())
        self.assertEqual(0, queue.qsize())
        self.assertRaises(Empty, queue.get, block=False)
        queue.close()

    def test_repeated_resume_keeps_orphans_claimable_once(self):
        queue = SQLiteAckQueue(self.path, auto_resume=False)
        self._insert_legacy_unack(['legacy-0'])
        self.assertEqual(1, queue.resume_unack_tasks())
        self.assertEqual(0, queue.resume_unack_tasks())
        self.assertEqual('legacy-0', queue.get(block=False))
        queue.ack('legacy-0')
        self.assertEqual(0, queue.resume_unack_tasks())
        queue.close()

    def test_heartbeat_extends_lease(self):
        active = SQLiteAckQueue(self.path, lease_seconds=1.0)
        active.put('task-1')
        task = active.get()
        time.sleep(0.6)
        active.heartbeat(task)
        time.sleep(0.6)  # the original lease would have expired by now
        standby = SQLiteAckQueue(self.path, auto_resume=False,
                                 lease_seconds=60.0)
        self.assertRaises(Empty, standby.get, block=False)
        self.assertEqual(1, active.ack(task))
        active.close()
        standby.close()

    def test_legacy_database_is_migrated(self):
        conn = sqlite3.connect(self._db_file())
        conn.execute(
            'CREATE TABLE `ack_queue_default` ('
            '_id INTEGER PRIMARY KEY AUTOINCREMENT, '
            'data BLOB, timestamp FLOAT, status INTEGER)')
        for status, payload in ((AckStatus.ready, 'ready-0'),
                                (AckStatus.unack, 'legacy-0')):
            conn.execute(
                'INSERT INTO `ack_queue_default` '
                '(data, timestamp, status) VALUES (?, ?, ?)',
                (pickle_serializer.dumps(payload), time.time(), status))
        conn.commit()
        conn.close()
        # opening the pre-lease database migrates it and resumes the
        # orphaned claim
        queue = SQLiteAckQueue(self.path)
        self.assertEqual('ready-0', queue.get(block=False))
        self.assertEqual('legacy-0', queue.get(block=False))
        queue.close()

    def test_startup_read_budget_with_legacy_claims(self):
        active = SQLiteAckQueue(self.path, lease_seconds=60.0)
        active_tasks = ['active-%d' % i for i in range(3)]
        for task in active_tasks:
            active.put(task)
        claimed = [active.get() for _ in active_tasks]
        for i in range(2000):
            active.put('healthy-%d' % i)
        self._insert_legacy_unack(['legacy-%d' % i for i in range(8)])

        standby = SQLiteAckQueue(self.path, auto_resume=False,
                                 lease_seconds=60.0)
        counter = _RowCounter()
        standby._getter = _CountingConnection(standby._getter, counter)
        standby._putter = _CountingConnection(standby._putter, counter)

        # once orphaned claims are identifiable, recovering them must not
        # scan the healthy queue records one by one
        self.assertEqual(8, standby.resume_unack_tasks())
        # the claims of the live process are preserved
        self.assertEqual(3, standby.unack_count())
        # the first legacy task is claimable right away
        legacy_id = 3 + 2000 + 1
        self.assertEqual('legacy-0', standby.get(block=False, id=legacy_id))
        self.assertLessEqual(counter.rows, 64)
        # the active process can still submit results during the window
        self.assertEqual(1, active.ack(claimed[0]))
        self.assertEqual(1, standby.acked_count())
        active.close()
        standby.close()


if __name__ == '__main__':
    unittest.main()
