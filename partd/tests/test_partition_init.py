import builtins
import json
import os
import subprocess
import sys
from contextlib import contextmanager
from pathlib import Path
from unittest import mock

from partd.file import INIT_IO_LIMIT, File


REPO_ROOT = Path(__file__).resolve().parents[2]
SIXTY_FOUR_MIB = 64 * 1024 * 1024


ISET_WORKER = """
import json
import sys
from partd.file import File

result = File(sys.argv[1]).iset('sector', b'published')
print(json.dumps({
    'already': result['already_initialized'],
    'changed': result['changed'],
}))
"""


INITIALIZE_WORKER = """
import json
import sys
from partd.file import File

result = File(sys.argv[1]).initialize()
print(json.dumps({
    'initialization_id': result['initialization_id'],
    'changed': result['changed'],
}))
"""


def subprocess_environment():
    env = os.environ.copy()
    existing_pythonpath = env.get('PYTHONPATH', '')
    env['PYTHONPATH'] = str(REPO_ROOT) + (
        os.pathsep + existing_pythonpath if existing_pythonpath else ''
    )
    env['PYTHONDONTWRITEBYTECODE'] = '1'
    return env


def run_worker(code, path):
    return subprocess.run(
        [sys.executable, '-c', code, str(path)],
        cwd=str(REPO_ROOT),
        env=subprocess_environment(),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=60,
        check=True,
    )


@contextmanager
def count_file_io():
    original_open = builtins.open
    stats = {'read_bytes': 0, 'write_bytes': 0, 'opens': []}

    class CountedFile:
        def __init__(self, path, mode='r', *args, **kwargs):
            self.path = os.fspath(path)
            self.mode = mode
            self._file = original_open(path, mode, *args, **kwargs)

        def read(self, size=-1):
            data = self._file.read(size)
            if isinstance(data, str):
                stats['read_bytes'] += len(data.encode('utf-8'))
            else:
                stats['read_bytes'] += len(data)
            return data

        def write(self, data):
            if isinstance(data, str):
                size = len(data.encode('utf-8'))
            else:
                size = len(data)
            written = self._file.write(data)
            stats['write_bytes'] += size
            return written

        def __getattr__(self, name):
            return getattr(self._file, name)

        def __enter__(self):
            self._file.__enter__()
            return self

        def __exit__(self, *args):
            return self._file.__exit__(*args)

    def counted_open(path, *args, **kwargs):
        mode = args[0] if args else kwargs.get('mode', 'r')
        stats['opens'].append((os.fspath(path), mode))
        return CountedFile(path, mode, *args[1:], **kwargs)

    with mock.patch.object(builtins, 'open', side_effect=counted_open):
        yield stats


def test_iset_retry_in_new_process_keeps_appended_data(tmp_path):
    path = tmp_path / 'partition'
    first = File(str(path))
    first.iset('sector', b'published')
    first.append({'sector': b'event-2'})

    output = run_worker(ISET_WORKER, path)
    worker_result = json.loads(output.stdout)
    assert worker_result == {'already': True, 'changed': False}

    reopened = File(str(path))
    assert reopened.get('sector') == b'publishedevent-2'
    assert (path / 'sector').stat().st_size == len(b'publishedevent-2')
    assert File(str(path)).iset(
        'sector', b'published'
    )['already_initialized'] is True


def test_initialize_is_durable_idempotent_and_survives_reopen(tmp_path):
    path = tmp_path / 'partition'
    first = File(str(path))
    created = first.initialize()

    assert created['state'] == 'initialized'
    assert created['changed'] is True
    assert created['already_initialized'] is False
    assert Path(created['marker_path']).is_file()

    second = File(str(path)).initialize()
    assert second['changed'] is False
    assert second['already_initialized'] is True
    assert second['initialization_id'] == created['initialization_id']

    first.append({'events': b'latest'})
    status = File(str(path)).initialization_status()
    assert status['state'] == 'initialized'
    assert File(str(path)).get('events') == b'latest'
    assert File(str(path)).initialize()['already_initialized'] is True

    first.drop()
    assert not (path / '.partd-init').exists()
    assert File(str(path)).initialization_status()['state'] == 'absent'


def test_incomplete_initial_marker_can_resume_without_reset(tmp_path):
    path = tmp_path / 'partial-marker'
    path.mkdir()
    data_path = path / 'sector'
    data_path.write_bytes(b'pub')

    result = File(str(path)).iset('sector', b'published')
    assert result['recovered'] is True
    assert result['changed'] is True
    assert data_path.read_bytes() == b'published'

    incomplete_path = tmp_path / 'incomplete-ledger'
    incomplete_path.mkdir()
    init_dir = incomplete_path / '.partd-init'
    init_dir.mkdir()
    (init_dir / 'ledger.json.dead.tmp').write_text('{broken', encoding='utf-8')

    status = File(str(incomplete_path)).initialization_status()
    assert status['state'] == 'incomplete'
    assert status['resumable'] is True

    recovered = File(str(incomplete_path)).initialize()
    assert recovered['state'] == 'initialized'
    assert recovered['recovered'] is True
    assert recovered['changed'] is True
    assert (init_dir / 'ledger.json').is_file()


def test_ten_processes_compete_to_initialize_64_mib_partition(tmp_path):
    path = tmp_path / 'large-partition'
    File(str(path)).append(
        {'sector': b'x' * SIXTY_FOUR_MIB}, fsync=True
    )

    processes = [
        subprocess.Popen(
            [sys.executable, '-c', INITIALIZE_WORKER, str(path)],
            cwd=str(REPO_ROOT),
            env=subprocess_environment(),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        for _ in range(10)
    ]

    results = []
    for process in processes:
        stdout, stderr = process.communicate(timeout=60)
        assert process.returncode == 0, stderr
        results.append(json.loads(stdout.strip()))

    assert sum(result['changed'] for result in results) == 1
    assert len({result['initialization_id'] for result in results}) == 1
    assert (path / 'sector').stat().st_size == SIXTY_FOUR_MIB

    File(str(path)).append({'sector': b'-confirmed'})
    reader = File(str(path))
    assert reader.get('sector')[-len(b'-confirmed'):] == b'-confirmed'
    assert (path / 'sector').stat().st_size == SIXTY_FOUR_MIB + 10


def test_ten_processes_retry_marker_over_64_mib_append_log(tmp_path):
    path = tmp_path / 'marker-append-log'
    owner = File(str(path))
    owner.iset('sector', b'published')
    owner.append({'sector': b'y' * SIXTY_FOUR_MIB}, fsync=True)

    processes = [
        subprocess.Popen(
            [sys.executable, '-c', ISET_WORKER, str(path)],
            cwd=str(REPO_ROOT),
            env=subprocess_environment(),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        for _ in range(10)
    ]

    results = []
    for process in processes:
        stdout, stderr = process.communicate(timeout=60)
        assert process.returncode == 0, stderr
        results.append(json.loads(stdout.strip()))

    assert all(result['already'] is True for result in results)
    assert all(result['changed'] is False for result in results)
    assert (path / 'sector').stat().st_size == 9 + SIXTY_FOUR_MIB

    data_path = path / 'sector'
    with data_path.open('rb') as handle:
        assert handle.read(9) == b'published'
        handle.seek(-1, os.SEEK_END)
        assert handle.read(1) == b'y'

    File(str(path)).append({'sector': b'event-3'})
    with data_path.open('rb') as handle:
        handle.seek(-len(b'event-3'), os.SEEK_END)
        assert handle.read(len(b'event-3')) == b'event-3'


def test_repeated_initialization_io_is_bounded_and_append_does_not_copy(tmp_path):
    path = tmp_path / 'bounded-io'
    owner = File(str(path))
    owner.iset('sector', b'published')
    owner.append({'sector': b'z' * SIXTY_FOUR_MIB})

    with count_file_io() as io_stats:
        for _ in range(10):
            repeated = File(str(path))
            result = repeated.iset('sector', b'published')
            assert result['already_initialized'] is True
        assert io_stats['read_bytes'] + io_stats['write_bytes'] <= INIT_IO_LIMIT

    with count_file_io() as io_stats:
        for _ in range(10):
            result = File(str(path)).initialize(marker=b'published')
            assert result['already_initialized'] is True
        assert io_stats['read_bytes'] + io_stats['write_bytes'] <= INIT_IO_LIMIT

    payload = b'next-record'
    with count_file_io() as io_stats:
        File(str(path)).append({'sector': payload})

    assert io_stats['read_bytes'] == 0
    assert io_stats['write_bytes'] == len(payload)
    assert (path / 'sector').stat().st_size == 9 + SIXTY_FOUR_MIB + len(payload)
