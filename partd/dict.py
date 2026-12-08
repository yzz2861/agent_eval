from .core import Interface
from . import tail
from threading import Lock
import io


class Dict(Interface):
    def __init__(self):
        self.lock = Lock()
        self.data = dict()
        Interface.__init__(self)

    def __getstate__(self):
        return {'data': self.data}

    def __setstate__(self, state):
        Interface.__setstate__(self, state)
        Dict.__init__(self)
        self.data = state['data']

    def append(self, data, lock=True, **kwargs):
        if lock: self.lock.acquire()
        try:
            for k, v in data.items():
                if k not in self.data:
                    self.data[k] = []
                self.data[k].append(v)
        finally:
            if lock: self.lock.release()

    def _get(self, keys, lock=True, **kwargs):
        assert isinstance(keys, (list, tuple, set))
        if lock:
            self.lock.acquire()
        try:
            result = [b''.join(self.data.get(key, [])) for key in keys]
        finally:
            if lock:
                self.lock.release()
        return result

    def _iset(self, key, value, lock=True):
        """ Idempotent set """
        if lock:
            self.lock.acquire()
        try:
            self.data[key] = [value]
        finally:
            if lock:
                self.lock.release()

    def _delete(self, keys, lock=True):
        if lock:
            self.lock.acquire()
        try:
            for key in keys:
                if key in self.data:
                    del self.data[key]
        finally:
            if lock:
                self.lock.release()

    def drop(self):
        self._iset_seen.clear()
        self.data.clear()

    @staticmethod
    def _marked_key(key):
        return ('__marked__', key) if not isinstance(key, tuple) \
            else ('__marked__',) + key

    @staticmethod
    def _index_key(key):
        return ('__marked_index__', key) if not isinstance(key, tuple) \
            else ('__marked_index__',) + key

    def append_marked(self, data, lock=True, **kwargs):
        """Append confirmation marked fragments, mirroring :meth:`File.append_marked`."""
        if lock:
            self.lock.acquire()
        try:
            for key, value in data.items():
                marked = self._marked_key(key)
                index = self._index_key(key)
                # Data first, index second: a fragment is only confirmed once
                # its index slot is present, matching File.append_marked.
                self.data[marked] = self.data.get(marked, b'') + tail.mark(value)
                self.data[index] = (
                    self.data.get(index, b'') + tail.index_entry(value)
                )
        finally:
            if lock:
                self.lock.release()

    def _marked_streams(self, key):
        return (io.BytesIO(self.data.get(self._marked_key(key), b'')),
                io.BytesIO(self.data.get(self._index_key(key), b'')))

    def tail(self, key, count=1, lock=True):
        """Return the last ``count`` confirmed marked fragments for ``key``."""
        if lock:
            self.lock.acquire()
        try:
            data, index = self._marked_streams(key)
            with data, index:
                return tail.find_tail(data, index, count=count, key=key)
        finally:
            if lock:
                self.lock.release()

    def read_fragment_at(self, key, position, lock=True):
        """Verify and read one marked fragment by absolute stream position."""
        if lock:
            self.lock.acquire()
        try:
            with io.BytesIO(self.data.get(self._marked_key(key), b'')) as stream:
                return tail.read_fragment_at(stream, position, key=key)
        finally:
            if lock:
                self.lock.release()

    def __exit__(self, *args):
        self.drop()
