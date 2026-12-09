# coding=utf-8

import os
import pickle
import random
import shutil
import subprocess
import sys
import textwrap
import threading
import time
import pytest
from collections import namedtuple
from threading import Thread

from persistqueue import Queue, Empty, Full
from persistqueue.serializers import json as serializers_json
from persistqueue.serializers import pickle as serializers_pickle
try:
    from persistqueue.serializers import msgpack as serializers_msgpack
except ModuleNotFoundError:
    serializers_msgpack = None
try:
    from persistqueue.serializers import cbor2 as serializers_cbor2
except ModuleNotFoundError:
    serializers_cbor2 = None

# map keys as params for readable errors from pytest
serializer_params = [
    pytest.param({}, id="serializer=default"),
    pytest.param({"serializer": serializers_json}, id="serializer=json"),
    pytest.param({"serializer": serializers_pickle}, id="serializer=pickle"),
]
if serializers_msgpack is not None:
    serializer_params.append(
        pytest.param(
            {"serializer": serializers_msgpack}, id="serializer=msgpack"))
if serializers_cbor2 is not None:
    serializer_params.append(
        pytest.param(
            {"serializer": serializers_cbor2}, id="serializer=cbor2"))


@pytest.fixture(autouse=True)
def queue_path(tmp_path):
    path = str(tmp_path / 'queue')
    yield path
    if os.path.exists(path):
        shutil.rmtree(path, ignore_errors=True)


class TestPersist:
    @pytest.mark.parametrize("serializer", serializer_params)
    def test_open_close_single(self, queue_path, serializer):
        q = Queue(queue_path, **serializer)
        q.put('var1')
        del q
        q = Queue(queue_path, **serializer)
        assert q.qsize() == 1
        assert q.get() == 'var1'
        q.task_done()
        del q

    @pytest.mark.parametrize('name', ['pickle', 'json', 'msgpack', 'cbor2'])
    def test_documented_serializer_import(self, queue_path, name):
        pytest.importorskip(name)
        code = textwrap.dedent('''
            import importlib
            import sys
            from persistqueue import Queue, serializers

            serializer = getattr(serializers, sys.argv[2])
            assert serializer is getattr(serializers, sys.argv[2])
            assert serializer is importlib.import_module(
                'persistqueue.serializers.' + sys.argv[2])
            q = Queue(sys.argv[1], serializer=serializer)
            q.put({'message': 'hello'})
            del q
            q = Queue(sys.argv[1], serializer=serializer)
            assert q.get() == {'message': 'hello'}
            q.task_done()
        ''')
        result = subprocess.run(
            [sys.executable, '-c', code, queue_path, name],
            capture_output=True, text=True)
        assert result.returncode == 0, result.stderr

    def test_serializers_without_optional_dependencies(self, queue_path):
        code = textwrap.dedent('''
            import os
            import sys
            sys.modules['msgpack'] = None
            sys.modules['cbor2'] = None
            from persistqueue import Queue, serializers

            for name in ('pickle', 'json'):
                path = os.path.join(sys.argv[1], name)
                serializer = getattr(serializers, name)
                q = Queue(path, serializer=serializer)
                q.put('hello')
                del q
                q = Queue(path, serializer=serializer)
                assert q.get() == 'hello'
                q.task_done()
                del q

            for name in ('msgpack', 'cbor2'):
                try:
                    getattr(serializers, name)
                except ModuleNotFoundError as error:
                    assert error.name == name
                else:
                    raise AssertionError(
                        name + ' should require its dependency')
                assert name not in vars(serializers)

            try:
                serializers.unknown
            except AttributeError as error:
                assert "has no attribute 'unknown'" in str(error)
            else:
                raise AssertionError('Unknown serializer should not be loaded')
        ''')
        result = subprocess.run(
            [sys.executable, '-c', code, queue_path],
            capture_output=True, text=True)
        assert result.returncode == 0, result.stderr

    def test_empty(self, queue_path):
        q = Queue(queue_path)
        assert q.empty() is True
        q.put('var1')
        assert q.empty() is False
        q.get()
        assert q.empty() is True

    def test_full(self, queue_path):
        q = Queue(queue_path, maxsize=3)
        for i in range(1, q.maxsize):
            q.put('var{}'.format(i))
        assert q.full() is False
        q.put('var{}'.format(q.maxsize))
        assert q.full() is True
        q.get()
        assert q.full() is False

    def test_full_without_max_size(self, queue_path):
        q = Queue(queue_path)
        assert q.full() is False
        q.put('var1')
        assert q.full() is False
        q.get()
        assert q.full() is False

    @pytest.mark.parametrize("serializer", serializer_params)
    def test_open_close_1000(self, queue_path, serializer):
        q = Queue(queue_path, **serializer)
        for i in range(1000):
            q.put('var%d' % i)
        assert q.qsize() == 1000
        del q
        q = Queue(queue_path, **serializer)
        assert q.qsize() == 1000
        for i in range(1000):
            data = q.get()
            assert data == 'var%d' % i
            q.task_done()
        with pytest.raises(Empty):
            q.get_nowait()
        q.put('foobar')
        data = q.get()

    @pytest.mark.parametrize("serializer", serializer_params)
    def test_partial_write(self, queue_path, serializer):
        q = Queue(queue_path, **serializer)
        for i in range(100):
            q.put('var%d' % i)
        del q
        with open(os.path.join(queue_path, 'q00000'), 'ab') as f:
            pickle.dump('文字化け', f)
        q = Queue(queue_path, **serializer)
        assert q.qsize() == 100
        for i in range(100):
            assert q.get() == 'var%d' % i
            q.task_done()
        with pytest.raises(Empty):
            q.get_nowait()

    @pytest.mark.parametrize("serializer", serializer_params)
    def test_random_read_write(self, queue_path, serializer):
        q = Queue(queue_path, **serializer)
        n = 0
        for i in range(1000):
            if random.random() < 0.5:
                if n > 0:
                    q.get_nowait()
                    q.task_done()
                    n -= 1
                else:
                    with pytest.raises(Empty):
                        q.get_nowait()
            else:
                q.put('var%d' % random.getrandbits(16))
                n += 1

    @pytest.mark.parametrize("serializer", serializer_params)
    def test_multi_threaded(self, queue_path, serializer):
        q = Queue(queue_path, **serializer)

        def producer():
            for i in range(1000):
                q.put('var%d' % i)

        def consumer():
            for i in range(1000):
                q.get()
                q.task_done()
        c = Thread(target=consumer)
        c.start()
        p = Thread(target=producer)
        p.start()
        c.join()
        p.join()
        q.join()
        with pytest.raises(Empty):
            q.get_nowait()

    def test_put_commit_order_and_no_old_chunk_fsync(
            self, queue_path, monkeypatch):
        chunk_paths = {}
        events = []
        original_openchunk = Queue._openchunk
        original_open_commit = Queue._open_commit
        original_fsync = os.fsync

        def track_openchunk(self, number, mode='rb'):
            chunk = original_openchunk(self, number, mode)
            chunk_paths[chunk.fileno()] = self._qfile(number)
            return chunk

        def track_fsync(fd):
            events.append(chunk_paths.get(fd, 'metadata'))
            return original_fsync(fd)

        def track_open_commit(self):
            commit = original_open_commit(self)
            chunk_paths[commit.fileno()] = 'commit'
            return commit

        monkeypatch.setattr(Queue, '_openchunk', track_openchunk)
        monkeypatch.setattr(os, 'fsync', track_fsync)
        monkeypatch.setattr(Queue, '_open_commit', track_open_commit)

        q = Queue(queue_path, chunksize=3)
        q.put('var0')
        q.put('var1')
        q.put('var2')
        events.clear()
        q.put('var3')

        assert events == [
            os.path.join(queue_path, 'q00001'),
            'commit',
        ]

    @pytest.mark.parametrize('confirmed_count', [1, 3])
    def test_unconfirmed_data_fsync_failure_keeps_committed_boundary(
            self, queue_path, monkeypatch, confirmed_count):
        q = Queue(queue_path, chunksize=3)
        for index in range(confirmed_count):
            q.put('var%d' % index)
        del q

        q = Queue(queue_path, chunksize=3)
        head_num, _, head_offset = q.info['head']
        headfn = q._qfile(head_num)
        original_fsync = os.fsync

        def fail_head_fsync(fd):
            if fd == q.headf.fileno():
                raise OSError('simulated data fsync failure')
            return original_fsync(fd)

        monkeypatch.setattr(os, 'fsync', fail_head_fsync)
        with pytest.raises(OSError):
            q.put('uncommitted')
        assert os.path.getsize(headfn) > head_offset

        monkeypatch.undo()
        del q
        recovered = Queue(queue_path, chunksize=3)
        assert recovered.qsize() == confirmed_count
        assert os.path.getsize(headfn) == head_offset
        for index in range(confirmed_count):
            assert recovered.get() == 'var%d' % index
        recovered.put('next-valid')
        assert recovered.get() == 'next-valid'

    def test_corrupted_commit_frame_keeps_committed_boundary(
            self, queue_path):
        q = Queue(queue_path, chunksize=3)
        for index in range(3):
            q.put('var%d' % index)
        del q

        q = Queue(queue_path, chunksize=3)
        head_num, _, head_offset = q.info['head']
        headfn = q._qfile(head_num)
        commit_path = q._commitpath()
        q.put('uncommitted')
        assert os.path.getsize(headfn) > head_offset

        del q
        with open(commit_path, 'r+b') as commit_file:
            commit_file.seek(-16, os.SEEK_END)
            commit_file.write(b'\0')
        recovered = Queue(queue_path, chunksize=3)
        assert recovered.qsize() == 3
        assert os.path.getsize(headfn) == head_offset
        assert [recovered.get() for _ in range(3)] == [
            'var0', 'var1', 'var2']
        recovered.put('next-valid')
        assert recovered.get() == 'next-valid'

    def test_commit_failure_after_task_done_keeps_consumed_boundary(
            self, queue_path, monkeypatch):
        q = Queue(queue_path, chunksize=3)
        for index in range(3):
            q.put('var%d' % index)
        assert q.get() == 'var0'
        q.task_done()
        del q

        q = Queue(queue_path, chunksize=3)
        head_num, _, head_offset = q.info['head']
        headfn = q._qfile(head_num)
        original_fsync = os.fsync

        def fail_commit_fsync(fd):
            if fd == q.headf.fileno():
                return original_fsync(fd)
            if fd == q.commitf.fileno():
                raise OSError('simulated commit fsync failure')
            return original_fsync(fd)

        monkeypatch.setattr(os, 'fsync', fail_commit_fsync)
        with pytest.raises(OSError):
            q.put('uncommitted')

        monkeypatch.undo()
        del q
        commit_path = os.path.join(queue_path, 'commit')
        with open(commit_path, 'r+b') as commit_file:
            commit_file.seek(-28, os.SEEK_END)
            commit_file.truncate()
        with open(headfn, 'r+b') as head_file:
            head_file.truncate(head_offset)
        recovered = Queue(queue_path, chunksize=3)
        assert recovered.qsize() == 2
        assert os.path.getsize(headfn) == head_offset
        assert [recovered.get() for _ in range(2)] == ['var1', 'var2']

    def test_four_producers_1024_tasks_are_durable(self, queue_path):
        q = Queue(queue_path, chunksize=37)
        errors = []

        def producer(worker_id):
            try:
                for index in range(256):
                    q.put('%02d-%03d' % (worker_id, index))
            except Exception as error:
                errors.append(error)

        threads = [Thread(target=producer, args=(worker_id,))
                   for worker_id in range(4)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()

        assert not errors
        assert q.qsize() == 1024
        del q

        recovered = Queue(queue_path, chunksize=37)
        assert recovered.qsize() == 1024
        items = [recovered.get_nowait() for _ in range(1024)]
        expected = ['%02d-%03d' % (worker_id, index)
                    for worker_id in range(4)
                    for index in range(256)]
        assert sorted(items) == expected

    @pytest.mark.slow
    def test_single_commit_p95_latency_with_four_producers(
            self, queue_path):
        q = Queue(queue_path, chunksize=37)
        latencies = []
        latency_lock = threading.Lock()
        errors = []

        def producer(worker_id):
            try:
                for index in range(256):
                    start = time.perf_counter()
                    q.put('%02d-%03d' % (worker_id, index))
                    elapsed_ms = (time.perf_counter() - start) * 1000
                    with latency_lock:
                        latencies.append(elapsed_ms)
            except Exception as error:
                errors.append(error)

        threads = [Thread(target=producer, args=(worker_id,))
                   for worker_id in range(4)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()

        assert not errors
        assert len(latencies) == 1024
        p95_index = int(len(latencies) * 0.95) - 1
        assert sorted(latencies)[p95_index] <= 30.0

    @pytest.mark.parametrize("serializer", serializer_params)
    def test_garbage_on_head(self, queue_path, serializer):
        q = Queue(queue_path, **serializer)
        q.put('var1')
        del q
        with open(os.path.join(queue_path, 'q00000'), 'ab') as f:
            f.write(b'garbage')
        q = Queue(queue_path, **serializer)
        q.put('var2')
        assert q.qsize() == 2
        assert q.get() == 'var1'
        q.task_done()

    @pytest.mark.parametrize("serializer", serializer_params)
    def test_task_done_too_many_times(self, queue_path, serializer):
        q = Queue(queue_path, **serializer)
        q.put('var1')
        q.get()
        q.task_done()
        with pytest.raises(ValueError):
            q.task_done()

    @pytest.mark.parametrize("serializer", serializer_params)
    def test_get_timeout_negative(self, queue_path, serializer):
        q = Queue(queue_path, **serializer)
        q.put('var1')
        with pytest.raises(ValueError):
            q.get(timeout=-1)

    @pytest.mark.parametrize("serializer", serializer_params)
    def test_get_timeout(self, queue_path, serializer):
        q = Queue(queue_path, **serializer)
        q.put('var1')
        q.get()
        with pytest.raises(Empty):
            q.get(timeout=1)

    @pytest.mark.parametrize("serializer", serializer_params)
    def test_put_nowait(self, queue_path, serializer):
        q = Queue(queue_path, **serializer)
        q.put_nowait('var1')
        assert q.get() == 'var1'
        q.task_done()

    @pytest.mark.parametrize("serializer", serializer_params)
    def test_put_maxsize_reached(self, queue_path, serializer):
        q = Queue(queue_path, maxsize=10, **serializer)
        for x in range(10):
            q.put(x)
        with pytest.raises(Full):
            q.put('full_now', block=False)

    @pytest.mark.parametrize("serializer", serializer_params)
    def test_put_timeout_reached(self, queue_path, serializer):
        q = Queue(queue_path, maxsize=2, **serializer)
        for x in range(2):
            q.put(x)
        with pytest.raises(Full):
            q.put('full_and_timeout', block=True, timeout=1)

    @pytest.mark.parametrize("serializer", serializer_params)
    def test_put_timeout_negative(self, queue_path, serializer):
        q = Queue(queue_path, maxsize=1, **serializer)
        with pytest.raises(ValueError):
            q.put('var1', timeout=-1)

    @pytest.mark.parametrize("serializer", serializer_params)
    def test_put_block_and_wait(self, queue_path, serializer):
        q = Queue(queue_path, maxsize=10, **serializer)

        def consumer():
            for i in range(5):
                q.get()
                q.task_done()

        def producer():
            for j in range(16):
                q.put('var%d' % j)
        p = Thread(target=producer)
        p.start()
        c = Thread(target=consumer)
        c.start()
        c.join()
        val = q.get_nowait()
        p.join()
        assert val == 'var5'

    @pytest.mark.parametrize("serializer", serializer_params)
    def test_clear_tail_file(self, queue_path, serializer):
        q = Queue(queue_path, chunksize=10, **serializer)
        for i in range(35):
            q.put('var%d' % i)
        for _ in range(15):
            q.get()
        q = Queue(queue_path, chunksize=10, **serializer)
        assert q.qsize() == 35
        for _ in range(15):
            q.get()
        q.task_done()
        for _ in range(16):
            q.get()
        q.task_done()
        assert q.qsize() == 4

    def test_protocol(self, queue_path):
        expect_protocol = 2 if sys.version_info[0] == 2 else 4
        assert serializers_pickle.protocol == expect_protocol
        serializer = namedtuple("Serializer", ["dump", "load"])(
            serializers_pickle.dump, lambda fp: fp.read())
        q = Queue(path=queue_path, serializer=serializer)
        q.put(b'a')
        assert q.get() == pickle.dumps(b'a', protocol=expect_protocol)

    @pytest.mark.parametrize("serializer", serializer_params)
    def test_del(self, queue_path, serializer):
        q = Queue(queue_path, **serializer)
        q.__del__()
        assert q.headf.closed
        assert q.tailf.closed

    @pytest.mark.parametrize("serializer", serializer_params)
    def test_autosave_get(self, queue_path, serializer):
        q = Queue(queue_path, autosave=True, **serializer)
        q.put('var1')
        q.put('var2')
        assert q.get() == 'var1'
        del q
        q = Queue(queue_path, autosave=True, **serializer)
        assert q.qsize() == 1
        assert q.get() == 'var2'
        del q

    @pytest.mark.parametrize("serializer", serializer_params)
    def test_autosave_join(self, queue_path, serializer):
        q = Queue(queue_path, autosave=True, **serializer)
        for i in range(10):
            q.put('var%d' % i)

        def consumer():
            for i in range(10):
                q.get()
                q.task_done()
        c = Thread(target=consumer)
        c.start()
        q.join()
        with pytest.raises(Empty):
            q.get_nowait()
