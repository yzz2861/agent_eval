import os
import sqlite3
import tempfile
import threading
import time
from functools import partial

try:
    import gevent
    from gevent.event import Event as GreenEvent
except ImportError:
    gevent = None

from peewee import *
from playhouse.sqliteq import AsyncCursor
from playhouse.sqliteq import ResultTimeout
from playhouse.sqliteq import SqliteQueueDatabase
from playhouse.sqliteq import WriterPaused
from playhouse.sqliteq import is_read_only_sql

from .base import BaseTestCase
from .base import TestModel
from .base import db_loader
from .base import get_sqlite_db
from .base import skip_if


get_db = partial(db_loader, 'sqlite', db_class=SqliteQueueDatabase)
db = get_sqlite_db()


class User(TestModel):
    name = TextField(unique=True)

    class Meta:
        table_name = 'threaded_db_test_user'


class BaseTestQueueDatabase(object):
    database_config = {}
    n_rows = 20
    n_threads = 20

    def setUp(self):
        super(BaseTestQueueDatabase, self).setUp()
        User._meta.database = db
        with db:
            db.create_tables([User], safe=True)

        User._meta.database = \
                self.database = get_db(**self.database_config)

        # Sanity check at startup.
        self.assertEqual(self.database.queue_size(), 0)

    def tearDown(self):
        super(BaseTestQueueDatabase, self).tearDown()
        User._meta.database = db
        with db:
            User.drop_table()
        if not self.database.is_closed():
            self.database.close()
        if not db.is_closed():
            db.close()
        filename = db.database
        if os.path.exists(filename):
            os.unlink(filename)

    def test_query_error(self):
        self.database.start()
        curs = self.database.execute_sql('foo bar baz')
        self.assertRaises(OperationalError, curs.fetchone)
        self.database.stop()

    def test_integrity_error(self):
        self.database.start()
        u = User.create(name='u')
        self.assertRaises(IntegrityError, User.create, name='u')

    def test_query_execution(self):
        qr = User.select().execute()
        self.assertEqual(self.database.queue_size(), 0)

        self.database.start()

        try:
            users = list(qr)
            huey = User.create(name='huey')
            mickey = User.create(name='mickey')

            self.assertTrue(huey.id is not None)
            self.assertTrue(mickey.id is not None)
            self.assertEqual(self.database.queue_size(), 0)

        finally:
            self.database.stop()

    def create_thread(self, fn, *args):
        raise NotImplementedError

    def create_event(self):
        raise NotImplementedError

    def test_multiple_threads(self):
        def create_rows(idx, nrows):
            for i in range(idx, idx + nrows):
                User.create(name='u-%s' % i)

        total = self.n_threads * self.n_rows
        self.database.start()
        threads = [self.create_thread(create_rows, i, self.n_rows)
                   for i in range(0, total, self.n_rows)]
        [t.start() for t in threads]
        [t.join() for t in threads]

        self.assertEqual(User.select().count(), total)
        self.database.stop()

    def test_pause(self):
        event_a = self.create_event()
        event_b = self.create_event()

        def create_user(name, event, expect_paused):
            event.wait()
            if expect_paused:
                self.assertRaises(WriterPaused, lambda: User.create(name=name))
            else:
                User.create(name=name)

        self.database.start()

        t_a = self.create_thread(create_user, 'a', event_a, True)
        t_a.start()
        t_b = self.create_thread(create_user, 'b', event_b, False)
        t_b.start()

        User.create(name='c')
        self.assertEqual(User.select().count(), 1)

        # Pause operations but preserve the writer thread/connection.
        self.database.pause()

        event_a.set()
        self.assertEqual(User.select().count(), 1)
        t_a.join()

        self.database.unpause()
        self.assertEqual(User.select().count(), 1)

        event_b.set()
        t_b.join()
        self.assertEqual(User.select().count(), 2)

        self.database.stop()

    def test_stop_returns_true(self):
        self.database.start()
        User.create(name='a')
        self.assertTrue(self.database.stop())

    def test_restart(self):
        self.database.start()
        User.create(name='a')
        self.database.stop()
        self.database._results_timeout = 0.0001

        self.assertRaises(ResultTimeout, User.create, name='b')
        self.assertEqual(User.select().count(), 1)

        self.database.start()  # Will execute the pending "b" INSERT.
        self.database._results_timeout = None

        User.create(name='c')
        self.assertEqual(User.select().count(), 3)
        self.assertEqual(sorted(u.name for u in User.select()),
                         ['a', 'b', 'c'])

    def test_waiting(self):
        D = {}

        def create_user(name):
            D[name] = User.create(name=name).id

        threads = [self.create_thread(create_user, name)
                   for name in ('huey', 'charlie', 'zaizee')]
        [t.start() for t in threads]

        def get_users():
            D['users'] = [(user.id, user.name) for user in User.select()]

        tg = self.create_thread(get_users)
        tg.start()
        threads.append(tg)

        self.database.start()
        [t.join() for t in threads]
        self.database.stop()

        self.assertEqual(sorted(D), ['charlie', 'huey', 'users', 'zaizee'])

    def test_next_method(self):
        self.database.start()

        User.create(name='mickey')
        User.create(name='huey')
        query = iter(User.select().order_by(User.name))
        self.assertEqual(next(query).name, 'huey')
        self.assertEqual(next(query).name, 'mickey')
        self.assertRaises(StopIteration, lambda: next(query))

        self.assertEqual(
            next(self.database.execute_sql('PRAGMA journal_mode'))[0],
            'wal')

        self.database.stop()


class TestThreadedDatabaseThreads(BaseTestQueueDatabase, BaseTestCase):
    database_config = {'use_gevent': False}

    def tearDown(self):
        self.database._results_timeout = None
        super(TestThreadedDatabaseThreads, self).tearDown()

    def create_thread(self, fn, *args):
        t = threading.Thread(target=fn, args=args)
        t.daemon = True
        return t

    def create_event(self):
        return threading.Event()

    def test_timeout(self):
        @self.database.func()
        def slow(n):
            time.sleep(n)
            return 'slept %0.2f' % n

        self.database.start()

        # Make the result timeout very small, then call our function which
        # will cause the query results to time-out.
        self.database._results_timeout = 0.001
        def do_query():
            # Prepend a space so that we can force it through the threaded
            # pipeline, otherwise it would execute normally.
            cursor = self.database.execute_sql(' select slow(?)', (0.01,))
            self.assertEqual(cursor.fetchone()[0], 'slept 0.01')

        self.assertRaises(ResultTimeout, do_query)
        self.database.stop()


@skip_if(gevent is None, 'gevent not installed')
class TestThreadedDatabaseGreenlets(BaseTestQueueDatabase, BaseTestCase):
    database_config = {'use_gevent': True}
    n_rows = 10
    n_threads = 40

    def create_thread(self, fn, *args):
        return gevent.Greenlet(fn, *args)

    def create_event(self):
        return GreenEvent()


class TestCTEReadRouting(BaseTestCase):
    READ_CTE_SQL = (
        'WITH report_summary AS ('
        'SELECT name, value FROM reports WHERE value >= ?'
        ') '
        'SELECT COUNT(*), COALESCE(SUM(value), 0) FROM report_summary')
    UPDATE_CTE_SQL = (
        'WITH selected AS (SELECT id FROM reports WHERE name = ?) '
        'UPDATE reports SET name = ? '
        'WHERE id IN (SELECT id FROM selected)')
    DELETE_CTE_SQL = (
        'WITH selected AS (SELECT id FROM reports WHERE value < 5) '
        'DELETE FROM reports WHERE id IN (SELECT id FROM selected)')

    def setUp(self):
        super(TestCTEReadRouting, self).setUp()
        self._tempdir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self._tempdir.name, 'cte-queue.db')

        bootstrap = sqlite3.connect(self.db_path, isolation_level=None)
        bootstrap.execute('PRAGMA journal_mode=WAL')
        bootstrap.execute(
            'CREATE TABLE reports (id INTEGER PRIMARY KEY, '
            'name TEXT NOT NULL, value INTEGER NOT NULL)')
        bootstrap.executemany(
            'INSERT INTO reports (name, value) VALUES (?, ?)',
            [('r%d' % index, index) for index in range(20)])
        bootstrap.close()

        self.verifier = sqlite3.connect(self.db_path, isolation_level=None)
        self.block_started = threading.Event()
        self.release_block = threading.Event()

        def block_writer():
            self.block_started.set()
            self.release_block.wait(5)
            return 100

        self.database = SqliteQueueDatabase(
            self.db_path, autostart=False, results_timeout=5)
        self.database.register_function(block_writer, 'cte_block_writer')
        self.database.start()

        self.write_queue = self.database._write_queue
        self.original_queue_put = self.write_queue.put
        self.queued_read_only_sql = []
        self.write_queue.put = self._spy_queue_put

        self.addCleanup(self._cleanup)

    def _spy_queue_put(self, item, *args, **kwargs):
        _, payload = item
        if (isinstance(payload, AsyncCursor) and
                self.database.is_read_only_sql(payload.sql)):
            self.queued_read_only_sql.append(payload.sql)
        return self.original_queue_put(item, *args, **kwargs)

    def _cleanup(self):
        self.release_block.set()
        self.database.stop()
        self.verifier.close()
        self._tempdir.cleanup()

    def test_cte_classification(self):
        self.assertTrue(is_read_only_sql(
            'WITH reports AS (SELECT id FROM table_name) SELECT * FROM reports'))
        self.assertTrue(is_read_only_sql(
            'WITH RECURSIVE numbers(n) AS ('
            'SELECT 1 UNION ALL SELECT n + 1 FROM numbers WHERE n < 3) '
            'SELECT * FROM numbers'))
        self.assertTrue(is_read_only_sql(
            "WITH reports AS (SELECT 'UPDATE' AS action) SELECT * FROM reports"))
        self.assertFalse(is_read_only_sql(
            'WITH selected AS (SELECT id FROM reports) '
            'UPDATE reports SET name = ? WHERE id IN (SELECT id FROM selected)'))
        self.assertFalse(is_read_only_sql(
            'WITH selected AS (SELECT id FROM reports) '
            'DELETE FROM reports WHERE id IN (SELECT id FROM selected)'))

    def test_read_only_ctes_serve_while_writer_is_blocked(self):
        blocking_sql = (
            "INSERT INTO reports (name, value) "
            "SELECT 'blocked', cte_block_writer()")
        blocking_cursor = self.database.execute_sql(blocking_sql)
        self.assertTrue(self.block_started.wait(2))

        worker_count = 80
        results = [None] * worker_count
        errors = []
        barrier = threading.Barrier(worker_count)

        def read_report(index):
            try:
                barrier.wait()
                cursor = self.database.execute_sql(self.READ_CTE_SQL, (0,))
                results[index] = cursor.fetchone()
                cursor.close()
                self.database.close()
            except Exception as exc:
                errors.append(exc)

        threads = [
            threading.Thread(target=read_report, args=(index,), daemon=True)
            for index in range(worker_count)
        ]
        started = time.perf_counter()
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(2)
        elapsed_ms = (time.perf_counter() - started) * 1000

        self.assertEqual(errors, [])
        self.assertEqual(self.queued_read_only_sql, [])
        self.assertTrue(all(row == (20, 190) for row in results))
        self.assertLess(elapsed_ms, 100)

        self.release_block.set()
        self.assertEqual(blocking_cursor.fetchall(), [])
        self.assertEqual(
            self.verifier.execute(
                "SELECT value FROM reports WHERE name = 'blocked'").fetchone(),
            (100,))

        update_cursor = self.database.execute_sql(
            self.UPDATE_CTE_SQL, ('r0', 'renamed'))
        self.assertIsInstance(update_cursor, AsyncCursor)
        update_cursor.fetchall()
        self.assertEqual(
            self.verifier.execute(
                'SELECT name FROM reports WHERE id = 1').fetchone(),
            ('renamed',))

        delete_cursor = self.database.execute_sql(self.DELETE_CTE_SQL)
        self.assertIsInstance(delete_cursor, AsyncCursor)
        delete_cursor.fetchall()
        self.assertEqual(
            self.verifier.execute('SELECT COUNT(*) FROM reports').fetchone()[0],
            16)
        self.assertEqual(
            self.verifier.execute(
                'SELECT COUNT(*) FROM reports WHERE value < 5').fetchone()[0],
            0)
