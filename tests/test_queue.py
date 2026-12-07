"""Test durable reservation queues."""

import io
import os
import os.path as op
import shutil
import tempfile

import pytest

import diskcache as dc
from diskcache.core import MODE_PICKLE
from tests import queue_multiprocess_race as queue_race


class ManualClock(object):
    def __init__(self, value=0):
        self.value = value

    def __call__(self):
        return self.value


class FragmentedImageDisk(dc.Disk):
    def store(self, value, read, key=dc.UNKNOWN):
        if read and getattr(value, 'fragment_failure', False):
            value.read()
            filename, full_path = self.filename(key, value)
            directory, _ = op.split(full_path)
            os.makedirs(directory)
            with open(full_path, 'xb') as writer:
                writer.write(b'partial image fragment')
            raise IOError('image fragment failed')
        return super(FragmentedImageDisk, self).store(value, read, key=key)


class InlineReservationDisk(FragmentedImageDisk):
    def store(self, value, read, key=dc.UNKNOWN):
        if not read and isinstance(value, dc.Reservation):
            return 0, MODE_PICKLE, None, self.put(value)[0]
        return super(InlineReservationDisk, self).store(
            value, read, key=key
        )


@pytest.fixture
def directory():
    path = tempfile.mkdtemp()
    yield path
    shutil.rmtree(path, ignore_errors=True)


def make_cache(directory, disk=dc.Disk):
    return dc.Cache(directory, disk_min_file_size=1024, disk=disk)


def test_reservation_requires_positive_ttl(directory):
    with make_cache(directory) as cache:
        queue = dc.ReservationQueue(cache)
        with pytest.raises(ValueError):
            queue.reserve(0)


def test_fanout_cache_is_rejected():
    directory = tempfile.mkdtemp()
    try:
        with dc.FanoutCache(directory) as cache:
            with pytest.raises(TypeError):
                dc.ReservationQueue(cache)
    finally:
        shutil.rmtree(directory, ignore_errors=True)


def test_reservation_delivery_and_persistent_consumers(directory):
    clock = ManualClock(100)

    with make_cache(directory) as cache:
        queue = dc.ReservationQueue(cache, clock=clock)
        first = queue.reserve(10)
        second = queue.reserve(20)

        clock.value = 110
        first_key, first_value = queue.pull('worker-a')
        assert first_key == first.key
        assert isinstance(first_value, dc.TimeoutEvidence)
        assert first_value.deadline == 110
        assert first_value.observed_at == 110

        clock.value = 115
        image = io.BytesIO(b'image-fragment-' + b'x' * 2048)
        assert queue.deliver(second.key, image, read=True)

        second_key, second_value = queue.pull('worker-a')
        assert second_key == second.key
        assert second_value.startswith(b'image-fragment-')

        assert queue.pull('worker-a') == (None, None)

        worker_b_key, worker_b_value = queue.pull('worker-b')
        assert worker_b_key == first.key
        assert isinstance(worker_b_value, dc.TimeoutEvidence)
        worker_b_key, worker_b_value = queue.pull('worker-b')
        assert worker_b_key == second.key
        assert worker_b_value.startswith(b'image-fragment-')

        referenced = queue.referenced_files()
        assert len(referenced) == 1
        result = cache.check(fix=True)
        assert not any(
            issubclass(record.category, dc.UnknownFileWarning)
            for record in result
        )

    clock.value = 130

    with make_cache(directory) as reopened:
        queue = dc.ReservationQueue(reopened, clock=clock)
        assert queue.referenced_files() == referenced

        assert queue.pull('worker-a') == (None, None)
        assert queue.pull('worker-b') == (None, None)

        late = io.BytesIO(b'late-fragment-' + b'y' * 2048)
        assert not queue.deliver(first.key, late, read=True)
        assert queue.referenced_files() == referenced

        late_key, late_value = queue.pull('late-worker')
        assert late_key == first.key
        assert isinstance(late_value, dc.TimeoutEvidence)
        assert queue.referenced_files() == referenced

        result = reopened.check(fix=True)
        assert not any(
            issubclass(record.category, dc.UnknownFileWarning)
            for record in result
        )


def test_failed_file_fragment_leaves_no_queue_reference(directory):
    clock = ManualClock(10)

    with dc.Cache(directory, disk=InlineReservationDisk) as cache:
        queue = dc.ReservationQueue(cache, clock=clock)
        reservation = queue.reserve(5)
        fragment = io.BytesIO(b'broken-fragment')
        fragment.fragment_failure = True

        with pytest.raises(IOError):
            queue.deliver(reservation.key, fragment, read=True)

        assert queue.referenced_files() == set()
        result = cache.check(fix=True)
        assert any(
            issubclass(record.category, dc.UnknownFileWarning)
            for record in result
        )

        clock.value = 16
        _, value = queue.pull('worker')
        assert isinstance(value, dc.TimeoutEvidence)


def test_timeout_expired_records_evidence(directory):
    clock = ManualClock(0)

    with make_cache(directory) as cache:
        queue = dc.ReservationQueue(cache, clock=clock)
        first = queue.reserve(5)
        second = queue.reserve(10)

        clock.value = 6
        assert queue.timeout_expired() == [first.key]
        assert queue.timeout_expired() == []

        clock.value = 11
        assert queue.timeout_expired() == [second.key]
        assert all(
            isinstance(cache.get(item.key), dc.TimeoutEvidence)
            for item in (first, second)
        )


def test_two_processes_agree_at_exact_expiration(directory):
    # The spawn child process is a standalone, importable module.
    queue_race.run(directory)
