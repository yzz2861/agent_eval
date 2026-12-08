import pickle
import shutil
import os
import tempfile
import builtins
from unittest import mock

from partd.file import File


def test_partd():
    with File() as p:
        p.append({'x': b'Hello', 'y': b'abc'})
        p.append({'x': b'World!', 'y': b'def'})
        assert os.path.exists(p.filename('x'))
        assert os.path.exists(p.filename('y'))

        result = p.get(['y', 'x'])
        assert result == [b'abcdef', b'HelloWorld!']

        assert p.get('z') == b''

        with p.lock:  # uh oh, possible deadlock
            result = p.get(['x'], lock=False)

    assert not os.path.exists(p.path)


def test_key_tuple():
    with File() as p:
        p.append({('a', 'b'): b'123'})
        assert os.path.exists(p.filename(('a', 'b')))


def test_iset():
    with File() as p:
        p.iset('x', b'123')
        assert 'x' in p._iset_seen
        assert 'y' not in p._iset_seen
        p.iset('x', b'123')
        p.iset('x', b'123')
        assert p.get('x') == b'123'


def test_nested_get():
    with File() as p:
        p.append({'x': b'1', 'y': b'2', 'z': b'3'})
        assert p.get(['x', ['y', 'z']]) == [b'1', [b'2', b'3']]


def test_drop():
    with File() as p:
        p.append({'x': b'123'})
        p.iset('y', b'abc')
        assert p.get('x') == b'123'
        assert p.get('y') == b'abc'

        p.drop()
        assert p.get('x') == b''
        assert p.get('y') == b''

        p.append({'x': b'123'})
        p.iset('y', b'def')
        assert p.get('x') == b'123'
        assert p.get('y') == b'def'


def test_del():
    f = File()

    assert f.path
    assert os.path.exists(f.path)

    f.__del__()
    assert not os.path.exists(f.path)

    with File('Foo') as p:
        p.__del__()
        assert os.path.exists(p.path)


def test_specify_dirname():
    with File(dir=os.getcwd()) as f:
        assert os.getcwd() in f.path


def test_recovery_completes_unfinished_batch_without_touching_other_partition():
    path = tempfile.mkdtemp()
    batch_id = '0123456789abcdef0123456789abcdef'
    try:
        p = File(path)
        p.append({'east': b'old-east', 'west': b'old-west', 'other': b'kept'})

        p = File(path)
        metadata = {
            'batch_id': batch_id,
            'keys': ['east', 'west'],
            'offsets': {'east': 8, 'west': 8},
            'lengths': {'east': 8, 'west': 8},
        }
        payload = {
            'metadata': metadata,
            'values': {'east': b'new-east', 'west': b'new-west'},
        }
        os.makedirs(p._transactions_path(), exist_ok=True)
        with open(p._journal_path(batch_id), 'wb') as f:
            pickle.dump(payload, f)
        with open(p.filename('east'), 'ab') as f:
            f.write(b'new-east')

        recovered = File(path)
        assert recovered.get(['east', 'west', 'other']) == [
            b'old-eastnew-east', b'old-westnew-west', b'kept']
        assert os.listdir(recovered._transactions_path()) == []

        os.makedirs(recovered._transactions_path(), exist_ok=True)
        with open(recovered._journal_path(batch_id), 'wb') as f:
            pickle.dump(payload, f)
        retried = File(path)
        assert retried.get(['east', 'west']) == [
            b'old-eastnew-east', b'old-westnew-west']
        assert os.listdir(retried._transactions_path()) == []

        reopened = File(path)
        reopened.append({'east': b'new-east', 'west': b'new-west'})
        assert reopened.get(['east', 'west', 'other']) == [
            b'old-eastnew-eastnew-east',
            b'old-westnew-westnew-west',
            b'kept',
        ]
    finally:
        shutil.rmtree(path, ignore_errors=True)


def test_recovery_completes_committed_batch_already_applied_to_all_partitions():
    path = tempfile.mkdtemp()
    batch_id = 'fedcba9876543210fedcba9876543210'
    try:
        p = File(path)
        p.append({'east': b'old-east', 'west': b'old-west'})
        metadata = {
            'batch_id': batch_id,
            'keys': ['east', 'west'],
            'offsets': {'east': 8, 'west': 8},
            'lengths': {'east': 8, 'west': 8},
        }
        payload = {
            'metadata': metadata,
            'values': {'east': b'new-east', 'west': b'new-west'},
        }
        os.makedirs(p._transactions_path(), exist_ok=True)
        with open(p._journal_path(batch_id), 'wb') as f:
            pickle.dump(payload, f)
        with open(p.filename('east'), 'ab') as f:
            f.write(b'new-east')
        with open(p.filename('west'), 'ab') as f:
            f.write(b'new-west')

        recovered = File(path)
        assert recovered.get(['east', 'west']) == [
            b'old-eastnew-east', b'old-westnew-west']
        assert os.listdir(recovered._transactions_path()) == []
    finally:
        shutil.rmtree(path, ignore_errors=True)


def test_recovery_only_reads_pending_batch_journal():
    path = tempfile.mkdtemp()
    batch_id = 'abcdef0123456789abcdef0123456789'
    payload_size = 64 * 1024
    try:
        p = File(path)
        p.append({'east': b'old', 'west': b'old', 'other': b'kept'})
        payload = {
            'metadata': {
                'batch_id': batch_id,
                'keys': ['east', 'west'],
                'offsets': {'east': 3, 'west': 3},
                'lengths': {
                    'east': payload_size,
                    'west': payload_size,
                },
            },
            'values': {
                'east': b'e' * payload_size,
                'west': b'w' * payload_size,
            },
        }
        os.makedirs(p._transactions_path(), exist_ok=True)
        journal_path = p._journal_path(batch_id)
        with open(journal_path, 'wb') as f:
            pickle.dump(payload, f)
        journal_size = os.path.getsize(journal_path)

        original_open = builtins.open
        read_sizes = []

        class TrackingFile:
            def __init__(self, path, *args, **kwargs):
                self.handle = original_open(path, *args, **kwargs)

            def read(self, *args, **kwargs):
                data = self.handle.read(*args, **kwargs)
                read_sizes.append(len(data))
                return data

            def __getattr__(self, name):
                return getattr(self.handle, name)

            def __enter__(self):
                self.handle.__enter__()
                return self

            def __exit__(self, *args):
                return self.handle.__exit__(*args)

        with mock.patch('builtins.open', side_effect=TrackingFile) as opened:
            File(path)

        opened_paths = [call.args[0] for call in opened.call_args_list]
        assert not any(opened_path.endswith('other') for opened_path in opened_paths)
        assert journal_size <= 256 * 1024
        assert sum(read_sizes) <= 256 * 1024
    finally:
        shutil.rmtree(path, ignore_errors=True)


def test_successful_append_removes_journal_and_reopens_without_scan():
    path = tempfile.mkdtemp()
    try:
        p = File(path)
        p.append({'east': b'old', 'west': b'old'})
        assert os.path.isdir(p._transactions_path())
        assert os.listdir(p._transactions_path()) == []

        reopened = File(path)
        assert reopened.get(['east', 'west']) == [b'old', b'old']
    finally:
        shutil.rmtree(path, ignore_errors=True)


def test_recovery_removes_pending_journal_without_atomic_commit():
    path = tempfile.mkdtemp()
    batch_id = '1234567890abcdef1234567890abcdef'
    try:
        p = File(path)
        p.append({'east': b'old', 'west': b'old'})
        os.makedirs(p._transactions_path(), exist_ok=True)
        pending_path = p._pending_journal_path(batch_id)
        with open(pending_path, 'wb') as f:
            pickle.dump({'metadata': {}, 'values': {}}, f)

        reopened = File(path)
        assert not os.path.exists(pending_path)
        assert reopened.get(['east', 'west']) == [b'old', b'old']
    finally:
        shutil.rmtree(path, ignore_errors=True)


def test_recovery_preserves_batch_when_partition_has_partial_value():
    path = tempfile.mkdtemp()
    batch_id = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
    try:
        p = File(path)
        p.append({'east': b'old', 'west': b'old'})
        metadata = {
            'batch_id': batch_id,
            'keys': ['east', 'west'],
            'offsets': {'east': 3, 'west': 3},
            'lengths': {'east': 8, 'west': 8},
        }
        payload = {
            'metadata': metadata,
            'values': {'east': b'new-east', 'west': b'new-west'},
        }
        os.makedirs(p._transactions_path(), exist_ok=True)
        with open(p._journal_path(batch_id), 'wb') as f:
            pickle.dump(payload, f)
        with open(p.filename('east'), 'ab') as f:
            f.write(b'par')

        recovered = File(path)
        assert os.path.exists(recovered._journal_path(batch_id))
        assert recovered.get(['east', 'west']) == [b'oldpar', b'old']
    finally:
        shutil.rmtree(path, ignore_errors=True)
