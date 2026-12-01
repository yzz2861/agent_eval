"""Test diskcache.recipes."""

import shutil
import threading
import time

import pytest

import diskcache as dc


@pytest.fixture
def cache():
    with dc.Cache() as cache:
        yield cache
    shutil.rmtree(cache.directory, ignore_errors=True)


def test_averager(cache):
    nums = dc.Averager(cache, 'nums')
    for i in range(10):
        nums.add(i)
    assert nums.get() == 4.5
    assert nums.pop() == 4.5
    for i in range(20):
        nums.add(i)
    assert nums.get() == 9.5
    assert nums.pop() == 9.5


def test_lock(cache):
    state = {'num': 0}
    lock = dc.Lock(cache, 'demo')

    def worker():
        state['num'] += 1
        with lock:
            assert lock.locked()
            state['num'] += 1
            time.sleep(0.1)

    with lock:
        thread = threading.Thread(target=worker)
        thread.start()
        time.sleep(0.1)
        assert state['num'] == 1
    thread.join()
    assert state['num'] == 2


def test_rlock(cache):
    state = {'num': 0}
    rlock = dc.RLock(cache, 'demo')

    def worker():
        state['num'] += 1
        with rlock:
            with rlock:
                state['num'] += 1
                time.sleep(0.1)

    with rlock:
        thread = threading.Thread(target=worker)
        thread.start()
        time.sleep(0.1)
        assert state['num'] == 1
    thread.join()
    assert state['num'] == 2


def test_semaphore(cache):
    state = {'num': 0}
    semaphore = dc.BoundedSemaphore(cache, 'demo', value=3)

    def worker():
        state['num'] += 1
        with semaphore:
            state['num'] += 1
            time.sleep(0.1)

    semaphore.acquire()
    semaphore.acquire()
    with semaphore:
        thread = threading.Thread(target=worker)
        thread.start()
        time.sleep(0.1)
        assert state['num'] == 1
    thread.join()
    assert state['num'] == 2
    semaphore.release()
    semaphore.release()


def test_memoize_stampede(cache):
    state = {'num': 0}

    @dc.memoize_stampede(cache, 0.1)
    def worker(num):
        time.sleep(0.01)
        state['num'] += 1
        return num

    start = time.time()
    while (time.time() - start) < 1:
        worker(100)
    assert state['num'] > 0


def test_memoize_stampede_graceful_takeover(tmp_path):
    class Clock:
        """Controllable clock shared by both workers."""

        def __init__(self):
            self.value = 100.0

        def __call__(self):
            return self.value

        def advance(self, seconds):
            self.value += seconds

    clock = Clock()
    paused = threading.Event()
    resume = threading.Event()
    state = {'calls': 0}
    state_lock = threading.Lock()

    def query(number):
        with state_lock:
            state['calls'] += 1
            call = state['calls']
        if call == 2:
            paused.set()
            resume.wait(5)
        return 'result-%d' % call

    options = {
        'expire': 5,
        'grace': 5,
        'timeout': 1,
        'lease': 2,
        'clock': clock,
        'name': 'daily-report',
        'tag': 'daily',
    }

    with dc.Cache(str(tmp_path)) as cache_a:
        with dc.Cache(str(tmp_path)) as cache_b:
            worker_a = dc.memoize_stampede(cache_a, **options)(query)
            worker_b = dc.memoize_stampede(cache_b, **options)(query)

            assert worker_a(1) == 'result-1'
            key = worker_a.__cache_key__(1)

            # Move beyond the grace deadline while worker A owns the lease.
            clock.advance(12)
            old_result = {}

            def old_worker():
                old_result['value'] = worker_a(1)

            thread = threading.Thread(target=old_worker)
            try:
                thread.start()
                assert paused.wait(5)

                # Worker A is still computing, but its lease has expired.
                clock.advance(3)
                assert worker_b(1) == 'result-3'
            finally:
                resume.set()
                thread.join(5)

            assert old_result['value'] == 'result-2'

            # Worker A must not publish after worker B took over.
            record = cache_a.get(key, tag=True)
            assert record[0][0] == 'result-3'
            assert record[1] == 'daily'
            assert worker_a(1) == 'result-3'
            assert state['calls'] == 3
