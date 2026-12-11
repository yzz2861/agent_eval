import os
import sqlite3
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

import sqlitedict
from sqlitedict import SqliteDict, SqliteOpenTimeout


class _TrackingConnection:
    def __init__(self, connection, closed_connections):
        object.__setattr__(self, "_connection", connection)
        object.__setattr__(self, "_closed_connections", closed_connections)

    def close(self):
        connection = self._connection
        self._closed_connections.append(connection)
        return connection.close()

    def __getattr__(self, name):
        return getattr(self._connection, name)

    def __setattr__(self, name, value):
        setattr(self._connection, name, value)


class OpenTimeoutLifecycleTest(unittest.TestCase):
    OPEN_DELAY = 0.22
    OPEN_TIMEOUT = 0.05
    TIMEOUT_RETURN_LIMIT = 0.09
    WRITE_LIMIT = 0.10
    CLEANUP_TIMEOUT = 2.0

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory(prefix="sqlitedict-timeout-")
        self.filename = os.path.join(self.temp_dir.name, "existing.sqlite")
        with SqliteDict(self.filename, tablename="items", timeout=5) as seed_db:
            seed_db["seed-key"] = "seed-value"
            seed_db.commit()
        self.baseline_thread_count = threading.active_count()

    def tearDown(self):
        self.temp_dir.cleanup()

    def _worker_threads(self):
        return [
            thread
            for thread in threading.enumerate()
            if isinstance(thread, sqlitedict.SqliteMultithread) and thread.is_alive()
        ]

    def _wait_for_workers(self):
        deadline = time.monotonic() + self.CLEANUP_TIMEOUT
        while self._worker_threads() and time.monotonic() < deadline:
            time.sleep(0.005)
        self.assertEqual(self._worker_threads(), [])

    def test_timeout_returns_failure_and_reaps_late_worker(self):
        real_connect = sqlite3.connect
        closed_connections = []

        def delayed_connect(*args, **kwargs):
            time.sleep(self.OPEN_DELAY)
            connection = real_connect(*args, **kwargs)
            return _TrackingConnection(connection, closed_connections)

        started = time.monotonic()
        with patch.object(sqlite3, "connect", side_effect=delayed_connect):
            with self.assertRaises(SqliteOpenTimeout) as timeout_context:
                SqliteDict(self.filename, tablename="items", timeout=self.OPEN_TIMEOUT)

            call_elapsed = time.monotonic() - started
            self.assertLess(call_elapsed, self.TIMEOUT_RETURN_LIMIT)
            self.assertIsInstance(timeout_context.exception, TimeoutError)
            self.assertEqual(timeout_context.exception.timeout, self.OPEN_TIMEOUT)
            self.assertLess(timeout_context.exception.elapsed, self.TIMEOUT_RETURN_LIMIT)

            self._wait_for_workers()
            self.assertEqual(threading.active_count(), self.baseline_thread_count)
            self.assertEqual(len(closed_connections), 1)

            late_connection = closed_connections[0]
            with self.assertRaises(sqlite3.ProgrammingError):
                late_connection.execute("SELECT 1")

        self.assertEqual(sqlite3.connect, real_connect)

        write_started = time.monotonic()
        database = SqliteDict(self.filename, tablename="items", timeout=1.0)
        try:
            database["after-timeout"] = "written-value"
            database.commit()
            write_elapsed = time.monotonic() - write_started
            self.assertEqual(database["after-timeout"], "written-value")
        finally:
            database.close()

        self.assertLess(write_elapsed, self.WRITE_LIMIT)

        with SqliteDict(self.filename, tablename="items", timeout=1.0) as reopened:
            self.assertEqual(reopened["seed-key"], "seed-value")
            self.assertEqual(reopened["after-timeout"], "written-value")

    def test_fast_open_with_short_timeout_preserves_normal_semantics(self):
        started = time.monotonic()
        with SqliteDict(self.filename, tablename="fast", timeout=self.OPEN_TIMEOUT) as database:
            database["answer"] = 42
            database.commit()
        open_write_elapsed = time.monotonic() - started

        self.assertLess(open_write_elapsed, self.TIMEOUT_RETURN_LIMIT)

        with SqliteDict(self.filename, tablename="fast", timeout=self.OPEN_TIMEOUT) as reopened:
            self.assertEqual(reopened["answer"], 42)

    def test_default_timeout_still_opens_and_reopens(self):
        with SqliteDict(self.filename, tablename="default-timeout") as database:
            database["value"] = [1, 2, 3]
            database.commit()

        with SqliteDict(self.filename, tablename="default-timeout") as reopened:
            self.assertEqual(reopened["value"], [1, 2, 3])


if __name__ == "__main__":
    unittest.main()
