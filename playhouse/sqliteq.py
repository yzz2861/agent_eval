import logging
from collections import deque
from queue import Queue
from threading import Event
from threading import Lock
from threading import Thread

try:
    import gevent
    from gevent import Greenlet as GThread
    from gevent.event import Event as GEvent
    from gevent.queue import Queue as GQueue
except ImportError:
    GThread = GQueue = GEvent = None

from peewee import SqliteDatabase


logger = logging.getLogger('peewee.sqliteq')


class ResultTimeout(Exception):
    pass

class WriterPaused(Exception):
    pass


class WriteWatermark(object):
    __slots__ = ('sequence', 'event')

    def __init__(self, sequence, event):
        self.sequence = sequence
        self.event = event

    def fail(self):
        self.event.set()

    def complete(self):
        self.event.set()

    def wait(self, timeout=None):
        if not self.event.wait(timeout=timeout) and timeout is not None:
            raise ResultTimeout('write watermark not reached, timed out.')


class ShutdownException(Exception):
    pass


class AsyncCursor(object):
    __slots__ = ('sql', 'params', 'timeout', 'watermark',
                 '_event', '_cursor', '_exc', '_idx', '_rows', '_ready')

    def __init__(self, event, sql, params, timeout, watermark=None):
        self._event = event
        self.sql = sql
        self.params = params
        self.timeout = timeout
        self.watermark = watermark
        self._cursor = self._exc = self._idx = self._rows = None
        self._ready = False

    def set_result(self, cursor, exc=None):
        self._cursor = cursor
        self._exc = exc
        self._idx = 0
        self._rows = cursor.fetchall() if exc is None else []
        self._event.set()
        return self

    def _wait(self, timeout=None):
        timeout = timeout if timeout is not None else self.timeout
        if not self._event.wait(timeout=timeout) and timeout is not None:
            raise ResultTimeout('results not ready, timed out.')
        if self._exc is not None:
            raise self._exc
        self._ready = True

    def __iter__(self):
        if not self._ready:
            self._wait()
        if self._exc is not None:
            raise self._exc
        return self

    def next(self):
        if not self._ready:
            self._wait()
        try:
            obj = self._rows[self._idx]
        except IndexError:
            raise StopIteration
        else:
            self._idx += 1
            return obj
    __next__ = next

    @property
    def lastrowid(self):
        if not self._ready:
            self._wait()
        return self._cursor.lastrowid

    @property
    def rowcount(self):
        if not self._ready:
            self._wait()
        return self._cursor.rowcount

    @property
    def description(self):
        if not self._ready:
            self._wait()
        return self._cursor.description

    def close(self):
        if self._cursor is not None:
            self._cursor.close()
            self._cursor = None

    def fetchall(self):
        return list(self)  # Iterating implies waiting until populated.

    def fetchone(self):
        if not self._ready:
            self._wait()
        try:
            return next(self)
        except StopIteration:
            return None

SHUTDOWN = StopIteration
QUERY = object()
WATERMARK = object()
PAUSE = object()
UNPAUSE = object()


class Writer(object):
    __slots__ = ('database', 'queue', 'operations', 'operation_lock',
                 'operation_states')

    def __init__(self, database, queue, operations, operation_lock,
                 operation_states):
        self.database = database
        self.queue = queue
        self.operations = operations
        self.operation_lock = operation_lock
        self.operation_states = operation_states

    def run(self):
        conn = self.database.connection()
        try:
            while True:
                try:
                    if conn is None:  # Paused.
                        if self.wait_unpause():
                            conn = self.database.connection()
                    else:
                        conn = self.loop(conn)
                except ShutdownException:
                    logger.info('writer received shutdown request, exiting.')
                    return
        finally:
            if conn is not None:
                self.database._close(conn)
                self.database._state.reset()

    def wait_unpause(self):
        op, obj = self.queue.get()
        if op is UNPAUSE:
            logger.info('writer unpaused - reconnecting to database.')
            obj.set()
            return True
        elif op is SHUTDOWN:
            raise ShutdownException()
        elif op is WATERMARK:
            self.reject(obj, WriterPaused())
        elif op is PAUSE:
            logger.error('writer received pause, but is already paused.')
            obj.set()
        else:
            self.reject(obj, WriterPaused())
            logger.warning('writer paused, not handling %s', obj)

    def loop(self, conn):
        op, obj = self.queue.get()
        if op is QUERY:
            self.execute(obj)
        elif op is WATERMARK:
            self.complete(obj)
        elif op is PAUSE:
            logger.info('writer paused - closing database connection.')
            self.database._close(conn)
            self.database._state.reset()
            obj.set()
            return
        elif op is UNPAUSE:
            logger.error('writer received unpause, but is already running.')
            obj.set()
        elif op is SHUTDOWN:
            raise ShutdownException()
        else:
            logger.error('writer received unsupported object: %s', obj)
        return conn

    def execute(self, obj):
        logger.debug('received query %s', obj.sql)
        cursor = None
        try:
            cursor = self.database._execute(obj.sql, obj.params)
        except Exception as execute_err:
            self.reject(obj, execute_err)
        if cursor is not None:
            self.complete(obj)
            obj.set_result(cursor, None)

    def complete(self, obj):
        watermark = obj if isinstance(obj, WriteWatermark) else obj.watermark
        with self.operation_lock:
            try:
                self.operations.remove(watermark)
            except ValueError:
                pass
            self.operation_states[watermark.sequence] = True
        watermark.complete()

    def reject(self, obj, exception):
        watermark = obj if isinstance(obj, WriteWatermark) else obj.watermark
        with self.operation_lock:
            try:
                self.operations.remove(watermark)
            except ValueError:
                pass
            self.operation_states[watermark.sequence] = exception
            if not isinstance(exception, WriterPaused):
                self.database._failed_writes[watermark.sequence] = exception
        watermark.fail()
        if isinstance(obj, AsyncCursor):
            obj.set_result(None, exception)


class SqliteQueueDatabase(SqliteDatabase):
    WAL_MODE_ERROR_MESSAGE = ('SQLite must be configured to use the WAL '
                              'journal mode when using this feature. WAL mode '
                              'allows one or more readers to continue reading '
                              'while another connection writes to the '
                              'database.')

    def __init__(self, database, use_gevent=False, autostart=True,
                 queue_max_size=None, results_timeout=None, *args, **kwargs):
        kwargs['check_same_thread'] = False

        # Lock around starting and stopping write thread operations.
        self._qlock = Lock()
        self._write_lock = Lock()
        self._next_write_sequence = 0
        self._pending_writes = deque()
        self._write_states = {}
        self._failed_writes = {}

        # Ensure that journal_mode is WAL. This value is passed to the parent
        # class constructor below.
        pragmas = self._validate_journal_mode(kwargs.pop('pragmas', None))

        # Reference to execute_sql on the parent class. Since we've overridden
        # execute_sql(), this is just a handy way to reference the real
        # implementation.
        Parent = super(SqliteQueueDatabase, self)
        self._execute = Parent.execute_sql

        # Call the parent class constructor with our modified pragmas.
        Parent.__init__(database, pragmas=pragmas, *args, **kwargs)

        self._autostart = autostart
        self._results_timeout = results_timeout
        self._is_stopped = True

        # Get different objects depending on the threading implementation.
        self._thread_helper = self.get_thread_impl(use_gevent)(queue_max_size)

        # Create the writer thread, optionally starting it.
        self._create_write_queue()
        if self._autostart:
            self.start()

    def get_thread_impl(self, use_gevent):
        return GreenletHelper if use_gevent else ThreadHelper

    def _validate_journal_mode(self, pragmas=None):
        if not pragmas:
            return {'journal_mode': 'wal'}

        if not isinstance(pragmas, dict):
            pragmas = dict((k.lower(), v) for (k, v) in pragmas)
        if pragmas.get('journal_mode', 'wal').lower() != 'wal':
            raise ValueError(self.WAL_MODE_ERROR_MESSAGE)

        pragmas['journal_mode'] = 'wal'
        return pragmas

    def _create_write_queue(self):
        self._write_queue = self._thread_helper.queue()

    def queue_size(self):
        return self._write_queue.qsize()

    def _is_select(self, sql):
        return sql.lower().startswith('select')

    def _register_write(self):
        with self._write_lock:
            self._next_write_sequence += 1
            watermark = WriteWatermark(
                self._next_write_sequence,
                self._thread_helper.event())
            self._pending_writes.append(watermark)
        return watermark

    def write_watermark(self):
        watermark = self._register_write()
        self._write_queue.put((WATERMARK, watermark))
        return watermark

    def watermark(self):
        return self.write_watermark()

    def wait_for_watermark(self, watermark, timeout=None):
        if isinstance(watermark, AsyncCursor):
            watermark = watermark.watermark
        if watermark is None:
            return
        watermark.wait(timeout)
        with self._write_lock:
            failure_sequence = 0
            for sequence in sorted(self._failed_writes, reverse=True):
                if sequence <= watermark.sequence:
                    failure_sequence = sequence
                    break
            state = self._write_states.get(watermark.sequence)
            if state is True and not failure_sequence:
                self._write_states.pop(watermark.sequence, None)
            elif state is WriterPaused:
                self._write_states.pop(watermark.sequence, None)
        if failure_sequence:
            raise self._failed_writes[failure_sequence]
        if state is not True:
            if state is None:
                raise ResultTimeout(
                    'write watermark result is not ready.')
            raise state

    def wait_until_watermark(self, watermark, timeout=None):
        return self.wait_for_watermark(watermark, timeout)

    def read_until_watermark(self, sql, params=None, watermark=None,
                             timeout=None):
        self.wait_for_watermark(watermark, timeout)
        return self._execute(sql, params)

    def execute_sql(self, sql, params=None, timeout=None,
                    watermark=None, wait_timeout=None):
        if self._is_select(sql):
            if watermark is not None:
                if wait_timeout is None:
                    wait_timeout = timeout
                return self.read_until_watermark(
                    sql, params, watermark, wait_timeout)
            return self._execute(sql, params)

        write_watermark = self._register_write()
        cursor = AsyncCursor(
            event=self._thread_helper.event(),
            sql=sql,
            params=params,
            timeout=self._results_timeout if timeout is None else timeout,
            watermark=write_watermark)
        self._write_queue.put((QUERY, cursor))
        return cursor

    def start(self):
        with self._qlock:
            if not self._is_stopped:
                return False
            self._pending_writes.clear()
            self._write_states.clear()
            self._failed_writes.clear()
            def run():
                self._writer_worker = Writer(
                    self, self._write_queue, self._pending_writes,
                    self._write_lock, self._write_states)
                self._writer_worker.run()

            self._writer = self._thread_helper.thread(run)
            self._writer.start()
            self._is_stopped = False
            return True

    def stop(self):
        logger.debug('environment stop requested.')
        with self._qlock:
            if self._is_stopped:
                return False

            self._write_queue.put((SHUTDOWN, None))
            writer = self._writer
            self._is_stopped = True

        writer.join()

        # Empty queue of any remaining tasks.
        while not self._write_queue.empty():
            op, obj = self._write_queue.get()
            if op is QUERY or op is WATERMARK:
                watermark = obj if op is WATERMARK else obj.watermark
                with self._write_lock:
                    try:
                        self._pending_writes.remove(watermark)
                    except ValueError:
                        pass
                    self._write_states[
                        watermark.sequence] = ShutdownException()
                    self._failed_writes[
                        watermark.sequence] = ShutdownException()
                watermark.fail()
                if op is QUERY:
                    obj.set_result(None, ShutdownException())
            elif op is PAUSE or op is UNPAUSE:
                obj.set()

        return True

    def is_stopped(self):
        with self._qlock:
            return self._is_stopped

    def pause(self):
        with self._qlock:
            if self._is_stopped:
                return False

            evt = self._thread_helper.event()
            self._write_queue.put((PAUSE, evt))

        evt.wait()

    def unpause(self):
        with self._qlock:
            if self._is_stopped:
                return False

            evt = self._thread_helper.event()
            self._write_queue.put((UNPAUSE, evt))

        evt.wait()

    def __unsupported__(self, *args, **kwargs):
        raise ValueError('This method is not supported by %r.' % type(self))
    atomic = transaction = savepoint = __unsupported__


class ThreadHelper(object):
    __slots__ = ('queue_max_size',)

    def __init__(self, queue_max_size=None):
        self.queue_max_size = queue_max_size

    def event(self): return Event()

    def queue(self, max_size=None):
        max_size = max_size if max_size is not None else self.queue_max_size
        return Queue(maxsize=max_size or 0)

    def thread(self, fn, *args, **kwargs):
        thread = Thread(target=fn, args=args, kwargs=kwargs)
        thread.daemon = True
        return thread


class GreenletHelper(ThreadHelper):
    __slots__ = ()

    def event(self): return GEvent()

    def queue(self, max_size=None):
        max_size = max_size if max_size is not None else self.queue_max_size
        return GQueue(maxsize=max_size or 0)

    def thread(self, fn, *args, **kwargs):
        def wrap(*a, **k):
            gevent.sleep()
            return fn(*a, **k)
        return GThread(wrap, *args, **kwargs)
