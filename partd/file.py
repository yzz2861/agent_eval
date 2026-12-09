import atexit
from contextlib import suppress
import json
import os
import shutil
import string
import tempfile
from threading import RLock

from .core import Interface
import locket


class File(Interface):
    _commit_file = '.partd-commit'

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
        self._commit_lock = RLock()
        Interface.__init__(self)

    def __getstate__(self):
        return {'path': self.path}

    def __setstate__(self, state):
        Interface.__setstate__(self, state)
        File.__init__(self, state['path'])

    def append(self, data, lock=True, fsync=False, **kwargs):
        """ Append a batch atomically at the committed watermark. """
        if not data:
            return

        if lock: self.lock.acquire()
        try:
            with self._commit_lock:
                lengths = self._ensure_committed(data.keys(), fsync=fsync)

            new_lengths = dict(lengths)
            for k, v in data.items():
                fn = self.filename(k)
                dirname = os.path.dirname(fn)
                if not os.path.exists(dirname):
                    os.makedirs(dirname, exist_ok=True)

                committed = lengths[token(k)]
                if os.path.exists(fn):
                    with open(fn, 'r+b') as f:
                        size = os.fstat(f.fileno()).st_size
                        if size > committed:
                            f.truncate(committed)
                        elif size < committed:
                            committed = size
                        f.seek(committed)
                        f.write(v)
                        if fsync:
                            os.fsync(f)
                else:
                    with open(fn, 'wb') as f:
                        if committed:
                            f.seek(committed)
                        f.write(v)
                        if fsync:
                            os.fsync(f)

                new_lengths[token(k)] = committed + len(v)

            with self._commit_lock:
                self._write_commit(new_lengths, fsync=fsync)
        finally:
            if lock: self.lock.release()

    def _get(self, keys, lock=True, **kwargs):
        """ Read a committed snapshot without waiting for writers. """
        assert isinstance(keys, (list, tuple, set))
        lengths = self._read_commit()
        result = []
        for key in keys:
            committed = lengths.get(token(key))
            try:
                with open(self.filename(key), 'rb') as f:
                    if committed is None:
                        raw = f.read()
                        latest = self._read_commit().get(token(key))
                        result.append(raw if latest is None else raw[:latest])
                    else:
                        result.append(f.read(committed))
            except OSError:
                result.append(b'')
        return result

    def _commit_path(self):
        return os.path.join(self.path, self._commit_file)

    def _read_commit(self):
        """ Return the committed length for each key. """
        try:
            with open(self._commit_path(), 'rb') as f:
                raw = f.read()
        except OSError:
            return {}
        try:
            data = json.loads(raw.decode('utf-8'))
            keys = data.get('keys', {})
            return {str(k): int(v) for k, v in keys.items()}
        except (AttributeError, TypeError, ValueError, UnicodeError):
            return {}

    def _write_commit(self, lengths, fsync=False):
        """ Atomically replace the per-key committed watermarks. """
        path = self._commit_path()
        payload = json.dumps({'version': 1, 'keys': lengths},
                             separators=(',', ':')).encode('utf-8')
        fd, tmp = tempfile.mkstemp(prefix='.partd-commit-', dir=self.path)
        try:
            with os.fdopen(fd, 'wb') as f:
                f.write(payload)
                if fsync:
                    os.fsync(f)
            os.replace(tmp, path)
            if fsync:
                self._fsync_dir()
        finally:
            with suppress(OSError):
                os.remove(tmp)

    def _fsync_dir(self):
        try:
            fd = os.open(self.path, os.O_RDONLY)
        except OSError:
            return
        try:
            with suppress(OSError):
                os.fsync(fd)
        finally:
            os.close(fd)

    def _ensure_committed(self, keys, fsync=False):
        """ Make sure every key has a watermark before it is written. """
        lengths = self._read_commit()
        changed = False
        for key in keys:
            tokenized = token(key)
            if tokenized not in lengths:
                try:
                    lengths[tokenized] = os.path.getsize(self.filename(key))
                except OSError:
                    lengths[tokenized] = 0
                changed = True
        if changed:
            self._write_commit(lengths, fsync=fsync)
        return lengths

    def _iset(self, key, value, lock=True):
        """ Idempotent set """
        fn = self.filename(key)
        if not os.path.exists(os.path.dirname(fn)):
            os.makedirs(os.path.dirname(fn), exist_ok=True)
        if lock:
            self.lock.acquire()
        try:
            with self._commit_lock:
                with open(self.filename(key), 'wb') as f:
                    f.write(value)
                lengths = self._read_commit()
                lengths[token(key)] = len(value)
                self._write_commit(lengths)
        finally:
            if lock:
                self.lock.release()

    def _delete(self, keys, lock=True):
        if lock:
            self.lock.acquire()
        try:
            with self._commit_lock:
                lengths = self._read_commit()
                changed = False
                for key in keys:
                    path = filename(self.path, key)
                    if os.path.exists(path):
                        os.remove(path)
                    tokenized = token(key)
                    if tokenized in lengths:
                        del lengths[tokenized]
                        changed = True
                if changed:
                    self._write_commit(lengths)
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
