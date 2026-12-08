import atexit
import pickle
from contextlib import suppress
import os
import shutil
import string
import tempfile
import uuid

from .core import Interface
import locket


class File(Interface):
    def __init__(self, path=None, dir=None):
        if not path:
            path = tempfile.mkdtemp(suffix='.partd', dir=dir)
            cleanup_files.append(path)
            self._explicitly_given_path = False
        else:
            self._explicitly_given_path = True
        self.path = path
        if not os.path.exists(path):
            with suppress(OSError):
                os.makedirs(path)
        self.lock = locket.lock_file(self.filename('.lock'))
        self._recover()
        Interface.__init__(self)

    def __getstate__(self):
        return {'path': self.path}

    def __setstate__(self, state):
        Interface.__setstate__(self, state)
        File.__init__(self, state['path'])

    def append(self, data, lock=True, fsync=False, **kwargs):
        if not data:
            return

        if lock:
            self.lock.acquire()
        try:
            os.makedirs(self._transactions_path(), exist_ok=True)
            offsets = {}
            for key in self._sorted_keys(data):
                fn = self.filename(key)
                os.makedirs(os.path.dirname(fn), exist_ok=True)
                offsets[key] = os.path.getsize(fn) if os.path.exists(fn) else 0

            batch_id = uuid.uuid4().hex
            journal = self._journal_path(batch_id)
            pending_journal = self._pending_journal_path(batch_id)
            metadata = {
                'batch_id': batch_id,
                'keys': self._sorted_keys(data),
                'offsets': offsets,
                'lengths': {key: len(data[key]) for key in data},
            }
            self._write_pending_journal(pending_journal, metadata, data, fsync)

            os.replace(pending_journal, journal)
            self._fsync_directory(self._transactions_path(), fsync)

            try:
                self._complete_transaction(metadata, data, fsync)
            except Exception:
                self._abort_transaction(metadata, fsync)
                raise
            if os.path.exists(journal):
                os.remove(journal)
        finally:
            if lock: self.lock.release()

    def _get(self, keys, lock=True, **kwargs):
        assert isinstance(keys, (list, tuple, set))
        if lock:
            self.lock.acquire()
        try:
            result = []
            for key in keys:
                try:
                    with open(self.filename(key), 'rb') as f:
                        result.append(f.read())
                except OSError:
                    result.append(b'')
        finally:
            if lock:
                self.lock.release()
        return result

    def _iset(self, key, value, lock=True):
        """ Idempotent set """
        fn = self.filename(key)
        if not os.path.exists(os.path.dirname(fn)):
            os.makedirs(os.path.dirname(fn))
        if lock:
            self.lock.acquire()
        try:
            with open(fn, 'wb') as f:
                f.write(value)
        finally:
            if lock:
                self.lock.release()

    def _delete(self, keys, lock=True):
        if lock:
            self.lock.acquire()
        try:
            for key in keys:
                path = filename(self.path, key)
                if os.path.exists(path):
                    os.remove(path)
        finally:
            if lock:
                self.lock.release()

    def drop(self):
        if os.path.exists(self.path):
            shutil.rmtree(self.path)
        self._iset_seen.clear()
        os.mkdir(self.path)

    def filename(self, key):
        return filename(self.path, key)

    def _transactions_path(self):
        return os.path.join(self.path, '.transactions')

    def _journal_path(self, batch_id):
        return os.path.join(self._transactions_path(), f'{batch_id}.wal')

    def _pending_journal_path(self, batch_id):
        return os.path.join(self._transactions_path(), f'{batch_id}.tmp')

    def _sorted_keys(self, keys):
        return sorted(keys, key=lambda key: self.filename(key))

    def _write_pending_journal(self, path, metadata, data, fsync):
        payload = {
            'metadata': metadata,
            'values': {key: data[key] for key in metadata['keys']},
        }
        with open(path, 'wb') as f:
            pickle.dump(payload, f, protocol=pickle.HIGHEST_PROTOCOL)
            f.flush()
            if fsync:
                os.fsync(f.fileno())

    def _read_transaction(self, path):
        with open(path, 'rb') as f:
            return pickle.load(f)

    def _complete_transaction(self, metadata, values, fsync):
        expected_sizes = {}
        for key in metadata['keys']:
            fn = self.filename(key)
            offset = metadata['offsets'][key]
            length = metadata['lengths'][key]
            current_size = os.path.getsize(fn) if os.path.exists(fn) else 0

            if current_size < offset:
                raise ValueError(f'{fn} is shorter than batch watermark {offset}')
            if current_size not in (offset, offset + length):
                raise ValueError(f'{fn} contains a partial batch')
            expected_sizes[key] = offset + length

        for key in metadata['keys']:
            fn = self.filename(key)
            offset = metadata['offsets'][key]
            current_size = os.path.getsize(fn) if os.path.exists(fn) else 0
            if current_size < expected_sizes[key]:
                with open(fn, 'ab') as f:
                    f.write(values[key])
                    f.flush()
                    if fsync:
                        os.fsync(f.fileno())

    def _abort_transaction(self, metadata, fsync):
        for key in metadata['keys']:
            fn = self.filename(key)
            offset = metadata['offsets'][key]
            if os.path.exists(fn) and os.path.getsize(fn) > offset:
                with open(fn, 'r+b') as f:
                    f.truncate(offset)
                    f.flush()
                    if fsync:
                        os.fsync(f.fileno())

    def _fsync_directory(self, path, fsync):
        if fsync and os.path.isdir(path):
            fd = os.open(path, os.O_RDONLY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)

    def _recover(self):
        transactions_path = self._transactions_path()
        if not os.path.isdir(transactions_path):
            return
        self.lock.acquire()
        try:
            journal_names = sorted(os.listdir(transactions_path))
            pending = []

            for name in journal_names:
                path = os.path.join(transactions_path, name)
                if name.endswith('.tmp'):
                    os.remove(path)
                    continue
                if not name.endswith('.wal'):
                    continue
                pending.append(path)

            for path in pending:
                transaction = self._read_transaction(path)
                metadata = transaction['metadata']
                values = transaction['values']
                try:
                    self._complete_transaction(metadata, values, fsync=False)
                except Exception:
                    continue
                os.remove(path)
        finally:
            self.lock.release()

    def __exit__(self, *args):
        self.drop()
        os.rmdir(self.path)

    def __del__(self):
        if not self._explicitly_given_path:
            self.drop()
            os.rmdir(self.path)


def filename(path, key):
    return os.path.join(path, escape_filename(token(key)))


# http://stackoverflow.com/questions/295135/turn-a-string-into-a-valid-filename-in-python
valid_chars = "-_.() " + string.ascii_letters + string.digits + os.path.sep


def escape_filename(fn):
    """ Escape text so that it is a valid filename

    >>> escape_filename('Foo!bar?')
    'Foobar'

    """
    return ''.join(filter(valid_chars.__contains__, fn))



def token(key):
    """

    >>> token('hello')
    'hello'
    >>> token(('hello', 'world'))  # doctest: +SKIP
    'hello/world'
    """
    if isinstance(key, str):
        return key
    elif isinstance(key, tuple):
        return os.path.join(*map(token, key))
    else:
        return str(key)


cleanup_files = list()

@atexit.register
def cleanup():
    for fn in cleanup_files:
        if os.path.exists(fn):
            shutil.rmtree(fn)
