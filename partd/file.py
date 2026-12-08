import atexit
from contextlib import suppress
import os
import shutil
import string
import tempfile

from .core import Interface
from . import tail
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
        Interface.__init__(self)

    def __getstate__(self):
        return {'path': self.path}

    def __setstate__(self, state):
        Interface.__setstate__(self, state)
        File.__init__(self, state['path'])

    def append(self, data, lock=True, fsync=False, **kwargs):
        if lock: self.lock.acquire()
        try:
            for k, v in data.items():
                fn = self.filename(k)
                if not os.path.exists(os.path.dirname(fn)):
                    os.makedirs(os.path.dirname(fn))
                with open(fn, 'ab') as f:
                    f.write(v)
                    if fsync:
                        os.fsync(f)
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
            with open(self.filename(key), 'wb') as f:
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

    def marked_filename(self, key):
        marked_key = ('__marked__', key) if not isinstance(key, tuple) \
            else ('__marked__',) + key
        return filename(self.path, marked_key)

    def index_filename(self, key):
        index_key = ('__marked_index__', key) if not isinstance(key, tuple) \
            else ('__marked_index__',) + key
        return filename(self.path, index_key)

    def append_marked(self, data, lock=True, fsync=False, **kwargs):
        """Append confirmation marked fragments.

        Each value is framed with the twelve byte marker understood by
        :mod:`partd.tail`; a companion index slot is committed only after the
        data bytes are on disk.  Marked fragments live alongside the ordinary
        partition files and are read back by position with :meth:`tail`.
        """
        if lock:
            self.lock.acquire()
        try:
            for key, value in data.items():
                data_fn = self.marked_filename(key)
                index_fn = self.index_filename(key)
                for fn in (data_fn, index_fn):
                    if not os.path.exists(os.path.dirname(fn)):
                        os.makedirs(os.path.dirname(fn))
                with open(data_fn, 'ab') as stream:
                    stream.write(tail.mark(value))
                    if fsync:
                        os.fsync(stream)
                # The index slot commits the fragment only once its data is
                # durable.  Readers treat bytes without an index slot as an
                # in-flight fragment rather than a confirmed result.
                with open(index_fn, 'ab') as stream:
                    stream.write(tail.index_entry(value))
                    if fsync:
                        os.fsync(stream)
        finally:
            if lock:
                self.lock.release()

    def tail(self, key, count=1, lock=True):
        """Return the last ``count`` confirmed marked fragments for ``key``.

        Returns ``(fragments, positions)`` in stream order.  ``positions`` are
        absolute byte offsets suitable for :meth:`read_fragment_at`.  A
        partially appended tail raises :class:`partd.tail.TailIncomplete`.
        """
        if lock:
            self.lock.acquire()
        try:
            try:
                with open(self.marked_filename(key), 'rb') as data, \
                        open(self.index_filename(key), 'rb') as index:
                    return tail.find_tail(data, index, count=count, key=key)
            except OSError:
                return [], []
        finally:
            if lock:
                self.lock.release()

    def read_fragment_at(self, key, position, lock=True):
        """Verify and read one marked fragment by absolute stream position."""
        if lock:
            self.lock.acquire()
        try:
            with open(self.marked_filename(key), 'rb') as stream:
                return tail.read_fragment_at(stream, position, key=key)
        finally:
            if lock:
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
