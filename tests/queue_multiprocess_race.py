"""Standalone spawn-friendly runner for reservation queue arbitration."""

import io
import multiprocessing as mp
import os.path as op
import shutil
import sys
import tempfile

root = op.dirname(op.dirname(op.abspath(__file__)))
if root not in sys.path:
    sys.path.insert(0, root)

import diskcache as dc


class ManualClock(object):
    def __init__(self, value=0):
        self.value = value

    def __call__(self):
        return self.value


def make_cache(directory):
    return dc.Cache(directory, disk_min_file_size=1024)


def deliver_at_deadline(directory, key, now, barrier, results):
    cache = make_cache(directory)
    queue = dc.ReservationQueue(cache, clock=ManualClock(now))
    barrier.wait()
    results.put(queue.deliver(key, io.BytesIO(b'x' * 2048), read=True))
    cache.close()


def timeout_at_deadline(directory, now, barrier, results):
    cache = make_cache(directory)
    queue = dc.ReservationQueue(cache, clock=ManualClock(now))
    barrier.wait()
    key, value = queue.pull('race-worker')
    results.put((key, isinstance(value, dc.TimeoutEvidence)))
    cache.close()


def run(directory=None):
    temporary_directory = directory is None
    if temporary_directory:
        directory = tempfile.mkdtemp()
    context = mp.get_context('spawn')
    clock = ManualClock(7)

    with make_cache(directory) as cache:
        queue = dc.ReservationQueue(cache, clock=clock)
        reservation = queue.reserve(3)

    barrier = context.Barrier(2)
    results = context.Queue()
    deliver_process = context.Process(
        target=deliver_at_deadline,
        args=(
            directory,
            reservation.key,
            reservation.deadline,
            barrier,
            results,
        ),
    )
    timeout_process = context.Process(
        target=timeout_at_deadline,
        args=(directory, reservation.deadline, barrier, results),
    )

    deliver_process.start()
    timeout_process.start()
    deliver_process.join(10)
    timeout_process.join(10)

    assert deliver_process.exitcode == 0
    assert timeout_process.exitcode == 0
    assert set(results.get_nowait() for _ in range(2)) == {
        False,
        (reservation.key, True),
    }

    with make_cache(directory) as reopened:
        value = reopened.get(reservation.key)
        assert isinstance(value, dc.TimeoutEvidence)
        reopened_queue = dc.ReservationQueue(reopened, clock=clock)
        assert reopened_queue.referenced_files() == set()

    if temporary_directory:
        shutil.rmtree(directory, ignore_errors=True)


if __name__ == '__main__':
    run()
