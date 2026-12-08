import atexit
import hashlib
import json
import os
import shutil
import string
import tempfile
import uuid
from contextlib import suppress

from .core import Interface
import locket


INIT_DIRNAME = '.partd-init'
INIT_LEDGER_NAME = 'ledger.json'
INIT_FORMAT = 'partd-initialization/1'
INIT_IO_LIMIT = 32 * 1024


class InitializationError(RuntimeError):
    """A committed initialization marker cannot be safely recovered."""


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

    def initialize(self, marker=b'partd-initialization', *,
                   initialization_id=None, fsync=True, lock=True):
        """Create or verify the durable marker for this partition."""
        if lock:
            self.lock.acquire()
        try:
            ledger, read_state = self._read_initialization_ledger()
            recovered = (
                read_state == 'invalid'
                or bool(self._pending_initialization_temps())
            )
            changed = ledger is None
            if ledger is None:
                ledger = self._new_initialization_ledger(
                    marker, initialization_id
                )
            else:
                ledger.setdefault('format', INIT_FORMAT)
                ledger.setdefault('state', 'initialized')
                ledger.setdefault('keys', {})
                marker_record = self._fingerprint_bytes(marker)
                if ledger.get('partition_marker') != marker_record:
                    ledger['partition_marker'] = marker_record
                    changed = True

            self._remove_stale_initialization_temps()
            if changed or not os.path.exists(
                    self._initialization_ledger_path):
                self._write_initialization_ledger(ledger, fsync=fsync)
            return self._initialization_result(
                ledger, changed=changed, recovered=recovered
            )
        finally:
            if lock:
                self.lock.release()

    def ensure_initialized(self, **kwargs):
        return self.initialize(**kwargs)

    def init_partition(self, **kwargs):
        return self.initialize(**kwargs)

    initialize_partition = initialize
    init = initialize

    def initialization_status(self, lock=True):
        if lock:
            self.lock.acquire()
        try:
            ledger, read_state = self._read_initialization_ledger()
            temps = self._pending_initialization_temps()
            if ledger is not None:
                return self._initialization_result(
                    ledger, changed=False, recovered=False
                )
            if temps or read_state == 'invalid':
                return {
                    'state': 'incomplete',
                    'initialized': False,
                    'resumable': True,
                    'marker_path': self._initialization_ledger_path,
                    'pending_markers': temps,
                    'recovery': 'Call initialize() to finish the marker.',
                }
            return {
                'state': 'absent',
                'initialized': False,
                'resumable': True,
                'marker_path': self._initialization_ledger_path,
            }
        finally:
            if lock:
                self.lock.release()

    def iset(self, key, value, lock=True, fsync=True, **kwargs):
        if key in self._iset_seen:
            return
        if lock:
            self.lock.acquire()
        try:
            result = self._initialize_key(key, value, fsync=fsync)
            self._iset_seen.add(key)
            return result
        finally:
            if lock:
                self.lock.release()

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

    def _iset(self, key, value, lock=True, fsync=False):
        """ Idempotent set """
        fn = self.filename(key)
        if not os.path.exists(os.path.dirname(fn)):
            os.makedirs(os.path.dirname(fn))
        if lock:
            self.lock.acquire()
        try:
            with open(self.filename(key), 'wb') as f:
                f.write(value)
                if fsync:
                    os.fsync(f.fileno())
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
            self._forget_initialization_keys(keys)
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

    @property
    def _initialization_dir_path(self):
        return os.path.join(self.path, INIT_DIRNAME)

    @property
    def _initialization_ledger_path(self):
        return os.path.join(self._initialization_dir_path, INIT_LEDGER_NAME)

    def _new_initialization_ledger(self, marker, initialization_id=None):
        return {
            'format': INIT_FORMAT,
            'state': 'initialized',
            'initialization_id': initialization_id or uuid.uuid4().hex,
            'partition_marker': self._fingerprint_bytes(marker),
            'keys': {},
        }

    @staticmethod
    def _fingerprint_bytes(value):
        if isinstance(value, str):
            value = value.encode('utf-8')
        if isinstance(value, (bytearray, memoryview)):
            value = bytes(value)
        if not isinstance(value, bytes):
            raise TypeError('Initialization values must be bytes-like')
        return {
            'sha256': hashlib.sha256(value).hexdigest(),
            'size': len(value),
        }

    def _key_record(self, fingerprint):
        return {
            'sha256': fingerprint['sha256'],
            'size': fingerprint['size'],
        }

    def _relative_key_path(self, key):
        return os.path.relpath(self.filename(key), self.path)

    def _read_initialization_ledger(self):
        path = self._initialization_ledger_path
        try:
            with open(path, 'r', encoding='utf-8') as handle:
                ledger = json.load(handle)
        except FileNotFoundError:
            return None, 'absent'
        except (OSError, ValueError):
            return None, 'invalid'
        if not isinstance(ledger, dict) or ledger.get('format') != INIT_FORMAT:
            return None, 'invalid'
        return ledger, 'valid'

    def _pending_initialization_temps(self):
        directory = self._initialization_dir_path
        try:
            names = os.listdir(directory)
        except OSError:
            return []
        prefix = INIT_LEDGER_NAME + '.'
        return [
            os.path.join(directory, name)
            for name in names
            if name.startswith(prefix) and name.endswith('.tmp')
        ]

    def _remove_stale_initialization_temps(self):
        for path in self._pending_initialization_temps():
            with suppress(OSError):
                os.remove(path)

    def _write_initialization_ledger(self, ledger, fsync=True):
        directory = self._initialization_dir_path
        os.makedirs(directory, exist_ok=True)
        self._remove_stale_initialization_temps()
        payload = json.dumps(
            ledger, ensure_ascii=False, sort_keys=True, separators=(',', ':')
        )
        fd, temporary_path = tempfile.mkstemp(
            prefix=INIT_LEDGER_NAME + '.', suffix='.tmp', dir=directory
        )
        try:
            with os.fdopen(fd, 'w', encoding='utf-8') as handle:
                handle.write(payload)
                handle.flush()
                if fsync:
                    os.fsync(handle.fileno())
            os.replace(temporary_path, self._initialization_ledger_path)
            if fsync:
                directory_fd = os.open(directory, os.O_RDONLY)
                try:
                    os.fsync(directory_fd)
                finally:
                    os.close(directory_fd)
        except BaseException:
            with suppress(OSError):
                os.unlink(temporary_path)
            raise

    def _initialization_result(self, ledger, *, changed, recovered):
        return {
            'state': 'initialized',
            'initialized': True,
            'resumable': True,
            'changed': changed,
            'already_initialized': not changed,
            'recovered': recovered,
            'marker_path': self._initialization_ledger_path,
            'initialization_id': ledger.get('initialization_id'),
            'keys': sorted(ledger.get('keys', {})),
        }

    def _key_result(self, relative_key, fingerprint, *,
                    already=False, changed=False, recovered=False):
        result = {
            'state': 'initialized',
            'key': relative_key,
            'already_initialized': already,
            'changed': changed,
            'recovered': recovered,
            'marker_path': self._initialization_ledger_path,
        }
        result.update(self._key_record(fingerprint))
        return result

    def _inspect_initial_prefix(self, path, value):
        fingerprint = self._fingerprint_bytes(value)
        value_size = fingerprint['size']
        try:
            file_size = os.path.getsize(path)
        except OSError:
            return {'state': 'missing', 'prefix_length': 0, 'size': 0}

        limit = min(value_size, INIT_IO_LIMIT)
        try:
            with open(path, 'rb') as handle:
                prefix = handle.read(limit)
        except OSError:
            return {'state': 'missing', 'prefix_length': 0, 'size': file_size}

        if value_size <= INIT_IO_LIMIT:
            if prefix == value:
                state = 'ok'
            elif value.startswith(prefix):
                state = 'partial'
            else:
                state = 'mismatch'
        elif prefix == value[:limit] and file_size >= value_size:
            state = 'ok'
        elif value.startswith(prefix) and len(prefix) < limit:
            state = 'partial'
        else:
            state = 'mismatch'
        return {
            'state': state,
            'prefix_length': len(prefix),
            'size': file_size,
        }

    def _complete_partial_prefix(self, path, value, prefix_length, fsync):
        if isinstance(value, str):
            value = value.encode('utf-8')
        if isinstance(value, (bytearray, memoryview)):
            value = bytes(value)
        with open(path, 'ab') as handle:
            handle.write(value[prefix_length:])
            handle.flush()
            if fsync:
                os.fsync(handle.fileno())

    def _write_key_value(self, key, value, fsync):
        self._iset(key, value, lock=False, fsync=fsync)

    def _initialize_key(self, key, value, fsync=True):
        fingerprint = self._fingerprint_bytes(value)
        relative_key = self._relative_key_path(key)
        data_path = self.filename(key)

        ledger, _ = self._read_initialization_ledger()
        if ledger is None:
            ledger = self._new_initialization_ledger(value)
        ledger.setdefault('format', INIT_FORMAT)
        ledger.setdefault('state', 'initialized')
        key_records = ledger.setdefault('keys', {})
        record = key_records.get(relative_key)
        matching_record = (
            record is not None
            and record.get('sha256') == fingerprint['sha256']
            and record.get('size') == fingerprint['size']
        )

        if matching_record:
            prefix = self._inspect_initial_prefix(data_path, value)
            if prefix['state'] == 'ok':
                return self._key_result(
                    relative_key, fingerprint, already=True
                )
            if prefix['state'] == 'missing':
                self._write_key_value(key, value, fsync)
            elif prefix['state'] == 'partial':
                self._complete_partial_prefix(
                    data_path, value, prefix['prefix_length'], fsync
                )
            else:
                raise InitializationError(
                    f'Initialization marker for {key!r} does not match '
                    'the committed record'
                )
            key_records[relative_key] = self._key_record(fingerprint)
            self._write_initialization_ledger(ledger, fsync=fsync)
            return self._key_result(
                relative_key, fingerprint, changed=True, recovered=True
            )

        prefix = self._inspect_initial_prefix(data_path, value)
        if prefix['state'] == 'ok':
            key_records[relative_key] = self._key_record(fingerprint)
            self._write_initialization_ledger(ledger, fsync=fsync)
            return self._key_result(
                relative_key, fingerprint, recovered=True
            )
        if prefix['state'] == 'partial':
            self._complete_partial_prefix(
                data_path, value, prefix['prefix_length'], fsync
            )
            key_records[relative_key] = self._key_record(fingerprint)
            self._write_initialization_ledger(ledger, fsync=fsync)
            return self._key_result(
                relative_key, fingerprint, changed=True, recovered=True
            )

        self._write_key_value(key, value, fsync)
        key_records[relative_key] = self._key_record(fingerprint)
        self._write_initialization_ledger(ledger, fsync=fsync)
        return self._key_result(relative_key, fingerprint, changed=True)

    def _forget_initialization_keys(self, keys):
        ledger, _ = self._read_initialization_ledger()
        if ledger is None:
            return
        key_records = ledger.get('keys', {})
        changed = False
        for key in keys:
            relative_key = self._relative_key_path(key)
            if relative_key in key_records:
                del key_records[relative_key]
                changed = True
        if changed:
            self._write_initialization_ledger(ledger)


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
