import threading
import unittest

import sqlitedict
from sqlitedict import WriteStatus


class AsyncWriteTest(unittest.TestCase):

    def setUp(self):
        self.db = sqlitedict.SqliteDict(filename=':memory:')

    def tearDown(self):
        self.db.terminate()

    def test_one_rejected_write_is_reported_only_on_its_future(self):
        rejected_key = 64
        rejected_encoded_key = str(rejected_key).replace("'", "''")
        self.db.conn.execute(
            'CREATE TRIGGER reject_one BEFORE INSERT ON "%s" '
            "BEGIN SELECT CASE WHEN NEW.key = '%s' THEN RAISE(ABORT, 'rejected') END; END"
            % (self.db.tablename, rejected_encoded_key),
        )
        self.db.conn.commit()

        futures = [self.db.submit(key, key) for key in range(128)]
        self.db.commit()

        rejected = [future for future in futures if future.rejected()]
        confirmed = [future for future in futures if future.confirmed()]
        self.assertEqual(len(rejected), 1)
        self.assertEqual(rejected[0].request_id, rejected_key)
        self.assertEqual(len(confirmed), 127)
        self.assertEqual(
            sorted(future.request_id for future in confirmed),
            [key for key in range(128) if key != rejected_key],
        )
        self.assertEqual(len(self.db), 127)
        self.assertNotIn(rejected_key, self.db)

        next_future = self.db.submit('next', 'value')
        self.db.commit()
        self.assertTrue(next_future.confirmed())
        self.assertTrue(rejected[0].rejected())
        self.assertEqual(self.db['next'], 'value')

    def test_write_queue_is_bounded_to_16_pending_requests(self):
        release_worker = threading.Event()
        worker_started = threading.Event()

        class BlockingCursor(object):
            def __init__(self, cursor):
                self.cursor = cursor

            def execute(self, req, arg):
                if req.startswith('SELECT 1'):
                    if not worker_started.is_set():
                        worker_started.set()
                    else:
                        return self.cursor.execute(req, arg)
                    release_worker.wait(2)
                return self.cursor.execute(req, arg)

            def __iter__(self):
                return iter(self.cursor)

        class BlockingConnection(sqlitedict.SqliteMultithread):
            def _connect(self):
                conn, cursor = super(BlockingConnection, self)._connect()
                return conn, BlockingCursor(cursor)

        blocked_connection = BlockingConnection(
            ':memory:', autocommit=False, journal_mode='DELETE', max_pending_writes=16,
        )
        maximum_seen = 0

        def submit_writes():
            nonlocal maximum_seen
            for key in range(128):
                blocked_connection.submit_write('SELECT 1', (), key)
                maximum_seen = max(maximum_seen, blocked_connection.pending_writes.qsize())
                if key == 0:
                    worker_started.wait(2)

        producer = threading.Thread(target=submit_writes)
        producer.start()
        worker_started.wait(2)
        self.assertLessEqual(blocked_connection.pending_writes.qsize(), 16)
        release_worker.set()
        producer.join(2)
        self.assertFalse(producer.is_alive())
        self.assertLessEqual(maximum_seen, 16)
        blocked_connection.close()
        blocked_connection.join()

    def test_write_future_statuses(self):
        future = self.db.submit('accepted-then-confirmed', 1)
        self.assertEqual(future.status, WriteStatus.ACCEPTED)
        self.assertFalse(future.done())

        self.db.commit()

        self.assertEqual(future.status, WriteStatus.CONFIRMED)
        self.assertTrue(future.confirmed())
        self.assertTrue(future.done())
        self.assertIsNone(future.result())


if __name__ == '__main__':
    unittest.main()
