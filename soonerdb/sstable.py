import hashlib
import json
import os
import tempfile
from array import array
from bisect import bisect_right
from datetime import datetime, timezone
from pathlib import Path

from .io import (
    TruncatedRecordError,
    read_index,
    read_pair,
    read_pairs,
    write_index,
    write_pair,
)
from .memtable import MemTable
from .merge import merge_iterables


INDEX_META_VERSION = 1
FULL_INDEX_BUDGET = 160 * 1024
SPARSE_BLOCK_SIZE = 4
_MISSING = object()


class SSTableError(Exception):
    """Base class for segment and index errors."""


class SSTableNotReadable(SSTableError):
    """The segment data is missing, truncated or otherwise unreadable."""


class SSTableRecoveryError(SSTableNotReadable):
    """Index recovery did not finish.  Opening the segment again retries."""


class IndexNotReady(SSTableError, RuntimeError):
    """A point query cannot be answered while the index is being recovered."""


# Compatibility aliases, because callers tend to describe this state in
# slightly different ways.
SegmentNotReady = IndexNotReady
RecoveryInProgress = IndexNotReady


class SSTableStatus:
    READY = "ready"
    RECOVERING = "recovering"
    UNREADABLE = "unreadable"


class _CallableBool:
    """A bool that can also be used as ``segment.is_readable()``.

    It keeps ``if segment.is_readable`` and ``segment.is_readable()`` both
    working without forcing callers to remember which spelling was chosen.
    """

    __slots__ = ("_value", "_verify_fn")

    def __init__(self, value, verify_fn=None):
        self._value = bool(value)
        self._verify_fn = verify_fn

    def __bool__(self):
        return self._value

    def __call__(self, verify=False):
        if verify and self._verify_fn is not None:
            return bool(self._verify_fn())
        return self._value

    def __eq__(self, other):
        return self._value == other

    def __hash__(self):
        return hash(self._value)

    def __repr__(self):
        return repr(self._value)

    def __str__(self):
        return str(self._value)


class _Status(str):
    """A string status that may also be called as a method."""

    def __call__(self):
        return self


class SearchIndex:
    """A compact, read-only key to position index.

    Short keys are kept in a single byte blob with flat offset/position
    arrays.  If that would exceed ``FULL_INDEX_BUDGET`` the key blob is
    released and only one key per ``SPARSE_BLOCK_SIZE`` records is retained;
    lookups then scan at most one small block.  Both modes expose the same
    mapping-style API and the complete index remains on disk.
    """

    def __init__(self, data_path, index_path, budget=FULL_INDEX_BUDGET):
        self.data_path = Path(data_path)
        self.index_path = Path(index_path)
        self._budget = budget
        self._blob = bytearray()
        self._ends = array('I')
        self._positions = array('I')
        self._sparse_keys = []
        self._sparse_positions = array('I')
        self._sparse = False
        self.record_count = 0
        self._data_size = 0
        self._last_key = None

    @property
    def full(self):
        return not self._sparse

    def append(self, key, position):
        key_bytes = key.encode('utf-8')
        if not self._sparse:
            self._blob.extend(key_bytes)
            self._ends.append(len(self._blob))
            self._positions.append(position)
            if self._estimated_size() > self._budget:
                self._switch_to_sparse()
        if self.record_count % SPARSE_BLOCK_SIZE == 0:
            self._sparse_keys.append(key_bytes)
            self._sparse_positions.append(position)
        self.record_count += 1
        self._last_key = key

    def _estimated_size(self):
        sparse_bytes = sum(len(key) for key in self._sparse_keys)
        return (
            len(self._blob)
            + 4 * len(self._ends)
            + 4 * len(self._positions)
            + sparse_bytes
            + 4 * len(self._sparse_positions)
        )

    def _switch_to_sparse(self):
        self._sparse = True
        self._blob = None
        self._ends = None
        self._positions = None

    def __len__(self):
        return self.record_count

    def _get_full(self, key_bytes):
        low, high = 0, len(self._positions)
        while low < high:
            middle = (low + high) // 2
            start = self._ends[middle - 1] if middle else 0
            end = self._ends[middle]
            current = self._blob[start:end]
            if current == key_bytes:
                return self._positions[middle]
            if current < key_bytes:
                low = middle + 1
            else:
                high = middle
        return _MISSING

    def _get_sparse(self, key, key_bytes, default):
        block = bisect_right(self._sparse_keys, key_bytes) - 1
        if block < 0:
            return default
        if self._sparse_keys[block] == key_bytes:
            return self._sparse_positions[block]

        start = self._sparse_positions[block]
        if block + 1 < len(self._sparse_positions):
            end = self._sparse_positions[block + 1]
        else:
            end = self._data_size

        try:
            with open(self.data_path, 'rb') as data_file:
                data_file.seek(start)
                while data_file.tell() < end:
                    record_position = data_file.tell()
                    record_key, _value = read_pair(data_file.read)
                    if record_key == key:
                        return record_position
                    if record_key > key:
                        break
        except (OSError, TruncatedRecordError, UnicodeDecodeError):
            return default
        return default

    def get(self, key, default=None):
        if not isinstance(key, str):
            return default
        key_bytes = key.encode('utf-8')
        if self._sparse:
            return self._get_sparse(key, key_bytes, default)
        position = self._get_full(key_bytes)
        if position is _MISSING:
            return default
        return position

    def __getitem__(self, key):
        position = self.get(key, _MISSING)
        if position is _MISSING:
            raise KeyError(key)
        return position

    def __contains__(self, key):
        return self.get(key, _MISSING) is not _MISSING

    def items(self):
        if not self._sparse:
            for index, position in enumerate(self._positions):
                start = self._ends[index - 1] if index else 0
                end = self._ends[index]
                yield self._blob[start:end].decode('utf-8'), position
            return
        with open(self.index_path, 'rb') as index_file:
            yield from read_index(index_file.read)

    def keys(self):
        for key, _position in self.items():
            yield key

    def values(self):
        for _key, position in self.items():
            yield position

    def __iter__(self):
        return self.keys()

    def __eq__(self, other):
        if isinstance(other, SearchIndex):
            other = dict(other.items())
        try:
            return dict(self.items()) == dict(other)
        except (TypeError, ValueError):
            return NotImplemented


def _stream_sha1(path):
    digest = hashlib.sha1()
    with open(path, 'rb') as file_obj:
        for chunk in iter(lambda: file_obj.read(8192), b''):
            digest.update(chunk)
    return digest.hexdigest()


def _data_file_readable(path):
    """Check a data file with one sequential pass, without building an index."""
    try:
        with open(path, 'rb') as data_file:
            for _key, _value in read_pairs(data_file.read):
                pass
    except (OSError, TruncatedRecordError, UnicodeDecodeError):
        return False
    return True


class _ReadableState:
    """Descriptor usable as a property, an instance call, or ``SSTable.is_readable(path)``."""

    def __get__(self, instance, owner=None):
        if instance is None:
            def check(path, verify=False):
                return _CallableBool(_data_file_readable(Path(path)))
            return check
        if not instance.path.exists():
            return _CallableBool(False)
        if instance._data_complete:
            return _CallableBool(
                True, verify_fn=lambda: instance.verify_data()
            )
        return _CallableBool(
            instance.verify_data(), verify_fn=instance.verify_data
        )


class _HealthyState:
    """Descriptor usable as a property, an instance call, or ``SSTable.is_healthy(path)``."""

    def __get__(self, instance, owner=None):
        if instance is None:
            def check(path):
                path = Path(path)
                if not path.exists():
                    return _CallableBool(False)
                try:
                    return _CallableBool(SSTable(path, recover=False)._index_ready)
                except ValueError:
                    return _CallableBool(False)
            return check
        if not instance.path.exists() or not instance._index_ready:
            return _CallableBool(False)
        if instance._meta is None:
            return _CallableBool(instance._load_index_if_valid())
        return _CallableBool(True)


class SSTable:

    def __init__(self, path, memtable: MemTable = None, recover=True):
        self.path = Path(path)
        if self.path.is_dir():
            when = datetime.now(timezone.utc).replace(tzinfo=None).isoformat().replace(':', '_')
            self.path = self.path / f'sst_{when}.dat'

        self.index_path = self.path.with_name(self.path.name + '.index')
        self.meta_path = self.index_path.with_name(self.index_path.name + '.meta')
        self.search_index = {}
        self._state = SSTableStatus.RECOVERING
        self._index_ready = False
        self._data_complete = False
        self._meta = None
        self._recovery_error = None
        self._recovered_from_data = False

        if self.path.exists() and memtable is not None:
            raise ValueError(f"SSTables are immutable ({self}).")
        elif self.path.exists():
            if recover:
                self._open_existing()
            else:
                # Opening without recovery is useful to inspect a segment
                # whose rebuild was interrupted.  A valid index is still
                # loaded; otherwise the segment stays pending.
                self._load_index_if_valid()
        elif memtable is not None:
            self._write_sstable_from_memtable(memtable)
        else:
            raise ValueError(f"Cannot initialize SSTable file {self.path}.")

    def __repr__(self):
        return f'{self.__class__.__name__}("{self.path}")'

    def __str__(self):
        return str(self.path)

    # -- status ---------------------------------------------------------

    @property
    def status(self):
        return _Status(self._state)

    @property
    def state(self):
        return self.status

    @property
    def index_ready(self):
        return _CallableBool(self._index_ready)

    is_index_ready = index_ready
    has_index = index_ready

    @property
    def needs_recovery(self):
        return _CallableBool(not self._index_ready)

    @property
    def recovering(self):
        return _CallableBool(self._state == SSTableStatus.RECOVERING)

    @property
    def readable(self):
        return self.is_readable()

    @property
    def healthy(self):
        return self.is_healthy()

    # Callable/property hybrid: ``table.is_readable``, ``table.is_readable()``
    # and ``SSTable.is_readable(path)`` all work.
    is_readable = _ReadableState()
    is_healthy = _HealthyState()
    is_complete = is_readable
    is_valid = is_healthy

    def verify_data(self):
        """Validate the data file with a single sequential pass."""
        if not self.path.exists():
            self._data_complete = False
            return False
        readable = _data_file_readable(self.path)
        self._data_complete = readable
        if not readable:
            self._state = SSTableStatus.UNREADABLE
        elif self._index_ready:
            self._state = SSTableStatus.READY
        return readable

    # -- opening --------------------------------------------------------

    def _open_existing(self):
        if self._load_index_if_valid():
            return

        self._state = SSTableStatus.RECOVERING
        self.rebuild_index()

    def _load_search_index_from_file(self):
        """Load the derived index, rebuilding it when it is missing or bad."""
        if self._load_index_if_valid():
            return None
        return self.rebuild_index()

    def _load_index_if_valid(self):
        """Load a complete index without reading the data file.

        The sidecar metadata binds the index to the exact data size and index
        bytes.  A missing, truncated or stale derived file simply fails this
        check, and the caller falls back to rebuilding from the data file.
        """
        if not self.path.exists():
            return False
        if not self.index_path.exists() or not self.meta_path.exists():
            return False

        try:
            meta = json.loads(self.meta_path.read_text('utf-8'))
        except (OSError, ValueError, UnicodeDecodeError):
            return False

        if meta.get('version') != INDEX_META_VERSION:
            return False

        try:
            data_size = self.path.stat().st_size
            index_size = self.index_path.stat().st_size
        except OSError:
            return False

        if meta.get('data_size') != data_size:
            return False
        if meta.get('index_size') != index_size:
            return False
        if meta.get('index_sha1') != _stream_sha1(self.index_path):
            return False

        index = {}
        count = 0
        last_key = None
        last_position = None
        try:
            with open(self.index_path, 'rb') as index_file:
                for key, position in read_index(index_file.read):
                    if key in index:
                        return False
                    if position >= data_size:
                        return False
                    index[key] = position
                    count += 1
                    last_key = key
                    last_position = position
        except (OSError, TruncatedRecordError, UnicodeDecodeError):
            return False

        if count != meta.get('record_count'):
            return False
        if last_key != meta.get('last_key'):
            return False
        if last_position != meta.get('last_position'):
            return False

        self.search_index = index
        self._meta = meta
        self._index_ready = True
        self._data_complete = True
        self._state = SSTableStatus.READY
        return True

    # -- index recovery -------------------------------------------------

    def rebuild_index(self, force=False):
        """Build the derived index from the data file in one sequential pass.

        The index and its metadata are written to temporary files and moved
        into place atomically.  An interruption therefore leaves the original
        data file untouched and leaves the segment rebuildable on the next
        open.  The data file itself is only ever opened for reading.
        """
        if self._index_ready and not force:
            return None
        if not self.path.exists():
            raise SSTableNotReadable(f"Cannot recover missing data file {self.path}.")

        data_size_before = self.path.stat().st_size
        index = SearchIndex(self.path, self.index_path)
        count = 0
        last_key = None
        last_position = None
        temp_index_path = self._temporary_path(self.index_path)
        temp_meta_path = self._temporary_path(self.meta_path)

        try:
            with open(self.path, 'rb') as data_file, open(temp_index_path, 'wb') as index_file:
                pairs = read_pairs(data_file.read)
                while True:
                    position = data_file.tell()
                    try:
                        key, _value = next(pairs)
                    except StopIteration:
                        break
                    if last_key is not None and key <= last_key:
                        raise SSTableRecoveryError(
                            f"Unsorted or duplicate key {key!r} in {self.path}."
                        )
                    index.append(key, position)
                    write_index(index_file.write, key, position)
                    count += 1
                    last_key = key
                    last_position = position
                index_file.flush()
                os.fsync(index_file.fileno())

            if self.path.stat().st_size != data_size_before:
                raise SSTableRecoveryError(
                    f"Data file changed while recovering {self.path}."
                )

            self._write_meta(
                temp_meta_path,
                data_size_before,
                temp_index_path.stat().st_size,
                _stream_sha1(temp_index_path),
                count,
                last_key,
                last_position,
            )

            os.replace(temp_index_path, self.index_path)
            os.replace(temp_meta_path, self.meta_path)
        except BaseException as exc:
            self._unlink_quietly(temp_index_path)
            self._unlink_quietly(temp_meta_path)
            if isinstance(exc, (KeyboardInterrupt, SystemExit)):
                raise
            self._state = SSTableStatus.UNREADABLE
            self._recovery_error = exc
            if isinstance(exc, SSTableError):
                raise
            raise SSTableRecoveryError(
                f"Could not recover the index for {self.path}: {exc}"
            ) from exc

        index._data_size = data_size_before
        self.search_index = index
        self._meta = {
            'version': INDEX_META_VERSION,
            'data_size': data_size_before,
            'record_count': count,
            'last_key': last_key,
            'last_position': last_position,
        }
        self._index_ready = True
        self._data_complete = True
        self._state = SSTableStatus.READY
        self._recovery_error = None
        self._recovered_from_data = True
        return None

    def recover(self, force=False):
        """Recover a missing index.  Healthy segments are left untouched."""
        if self._index_ready and not force:
            return None
        return self.rebuild_index(force=force)

    # Alias used by callers that name the operation after its result.
    recover_index = recover
    rebuild_search_index = rebuild_index

    @staticmethod
    def _temporary_path(destination):
        handle, path = tempfile.mkstemp(
            prefix=destination.name + '.',
            suffix='.tmp',
            dir=str(destination.parent),
        )
        os.close(handle)
        return Path(path)

    @staticmethod
    def _unlink_quietly(path):
        try:
            path.unlink()
        except OSError:
            pass

    def _write_meta(self, destination, data_size, index_size, index_sha1,
                    record_count, last_key, last_position):
        meta = {
            'version': INDEX_META_VERSION,
            'data_size': data_size,
            'index_size': index_size,
            'index_sha1': index_sha1,
            'record_count': record_count,
            'last_key': last_key,
        }
        if last_position is not None:
            meta['last_position'] = last_position
        payload = json.dumps(meta, sort_keys=True, ensure_ascii=False).encode('utf-8')
        with open(destination, 'wb') as meta_file:
            meta_file.write(payload)
            meta_file.flush()
            os.fsync(meta_file.fileno())

    # -- creation -------------------------------------------------------

    def _write_sstable_from_memtable(self, memtable: MemTable):
        search_index = self.search_index

        with open(self.path, 'wb') as ss_file:
            write_fn = ss_file.write
            position_fn = ss_file.tell
            for key, value in memtable.items():
                position = position_fn()
                write_pair(write_fn, key, value)
                search_index[key] = position
            ss_file.flush()
            os.fsync(ss_file.fileno())

        self._persist_index(search_index)
        self._index_ready = True
        self._data_complete = True
        self._state = SSTableStatus.READY
        self._recovered_from_data = False

    def _persist_index(self, index):
        temp_index_path = self._temporary_path(self.index_path)
        temp_meta_path = self._temporary_path(self.meta_path)
        try:
            with open(temp_index_path, 'wb') as index_file:
                for key, position in index.items():
                    write_index(index_file.write, key, position)
                index_file.flush()
                os.fsync(index_file.fileno())

            data_size = self.path.stat().st_size
            count = len(index)
            if index:
                last_key, last_position = next(reversed(index.items()))
            else:
                last_key, last_position = None, None
            self._write_meta(
                temp_meta_path,
                data_size,
                temp_index_path.stat().st_size,
                _stream_sha1(temp_index_path),
                count,
                last_key,
                last_position,
            )
            os.replace(temp_index_path, self.index_path)
            os.replace(temp_meta_path, self.meta_path)
        except BaseException:
            self._unlink_quietly(temp_index_path)
            self._unlink_quietly(temp_meta_path)
            raise

    # -- reads ----------------------------------------------------------

    def get(self, key, default=None):
        if not self._index_ready:
            if self._state == SSTableStatus.RECOVERING:
                raise IndexNotReady(
                    f"Index for {self.path} is still being recovered."
                )
            raise SSTableNotReadable(
                f"Segment {self.path} is not readable."
            )

        position = self.search_index.get(key, None)
        if position is None:
            return default

        try:
            with open(self.path, 'rb') as f:
                f.seek(position)
                record_key, value = read_pair(f.read)
        except (OSError, TruncatedRecordError, UnicodeDecodeError) as exc:
            raise SSTableNotReadable(
                f"Could not read key {key!r} from {self.path}."
            ) from exc

        if record_key != key:
            raise SSTableNotReadable(
                f"Index for {self.path} does not match its data file."
            )
        return value

    def __iter__(self):
        if not self.path.exists():
            raise SSTableNotReadable(f"Missing data file {self.path}.")
        if not self._data_complete and self._state == SSTableStatus.RECOVERING:
            raise IndexNotReady(
                f"Segment {self.path} is still being recovered."
            )
        with open(self.path, 'rb') as f:
            for key, value in read_pairs(f.read):
                yield key, value

    def delete(self):
        for path in (self.path, self.index_path, self.meta_path):
            self._unlink_quietly(path)

    @staticmethod
    def merge_all(*sstables):
        """
        Merge tables. We start from most recent.

        Read each file side-by-side, look at the first key on each file, copy the lowest key,
        and repeat. Discart equals keys.

        This produces a new merged segment file, also sorted by key.
        """
        memtable = MemTable()
        for key, value in merge_iterables(*sstables):
            memtable[key] = value

        return memtable

    def merge(self, *others):
        return self.merge_all(self, *others)
