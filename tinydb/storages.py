"""
Contains the :class:`base class <tinydb.storages.Storage>` for storages and
implementations.
"""

import json
import os
import tempfile
import threading
import warnings
from abc import ABC, abstractmethod
from contextlib import contextmanager
from typing import Any, Iterator, Optional

__all__ = ('Storage', 'JSONStorage', 'MemoryStorage')

try:
    import fcntl
except ImportError:  # pragma: no cover - Windows
    fcntl = None


_path_locks: dict[str, threading.RLock] = {}
_path_locks_guard = threading.Lock()


def _path_lock(path: str) -> threading.RLock:
    """Return a process-local lock for a storage path."""

    with _path_locks_guard:
        try:
            return _path_locks[path]
        except KeyError:
            lock = _path_locks[path] = threading.RLock()
            return lock


def touch(path: str, create_dirs: bool):
    """
    Create a file if it doesn't exist yet.

    :param path: The file to create.
    :param create_dirs: Whether to create all missing parent directories.
    """
    if create_dirs:
        base_dir = os.path.dirname(path)

        # Check if we need to create missing parent directories
        if base_dir and not os.path.exists(base_dir):
            os.makedirs(base_dir)

    # Create the file by opening it in 'a' mode which creates the file if it
    # does not exist yet but does not modify its contents
    with open(path, 'a'):
        pass


class Storage(ABC):
    """
    The abstract base class for all Storages.

    A Storage (de)serializes the current state of the database and stores it in
    some place (memory, file on disk, ...).
    """

    # Using ABCMeta as metaclass allows instantiating only storages that have
    # implemented read and write

    def revision(self) -> Any:
        """
        Return a token that changes whenever the stored data changes.

        Tables use this to invalidate their query and document-ID caches when
        another TinyDB instance writes to the same storage. The default
        implementation only covers changes made through this storage object.
        Storages that can observe external changes should override it.
        """

        return getattr(self, '_revision', 0)

    @contextmanager
    def exclusive(self) -> Iterator[None]:
        """
        Hold an exclusive lock for a read-modify-write cycle.

        The default implementation is a no-op. Storages that can be shared
        between threads or processes should override this method.
        """

        yield

    def transaction(self):
        """
        Start an explicit transaction for this storage.

        If the storage belongs to a TinyDB instance, this is the same
        transaction as :meth:`TinyDB.transaction`. Otherwise a standalone
        storage-level transaction is returned.
        """

        database = getattr(self, '_transaction_database', None)
        if database is not None:
            return database.transaction()

        from .transaction import StorageTransaction
        return StorageTransaction(self)

    def begin_transaction(self):
        """Alias for :meth:`transaction`."""

        return self.transaction()

    def commit_transaction(self) -> None:
        """Commit the storage-level transaction that is currently active."""

        transaction = getattr(self, '_active_transaction', None)
        if transaction is not None:
            transaction.commit()

    def rollback_transaction(self) -> None:
        """Roll back the storage-level transaction that is active."""

        transaction = getattr(self, '_active_transaction', None)
        if transaction is not None:
            transaction.rollback()

    def begin(self):
        """Alias for :meth:`transaction`."""

        return self.transaction()

    def commit(self) -> None:
        """Alias for :meth:`commit_transaction`."""

        self.commit_transaction()

    def rollback(self) -> None:
        """Alias for :meth:`rollback_transaction`."""

        self.rollback_transaction()

    @abstractmethod
    def read(self) -> Optional[dict[str, dict[str, Any]]]:
        """
        Read the current state.

        Any kind of deserialization should go here.

        Return ``None`` here to indicate that the storage is empty.
        """

        raise NotImplementedError('To be overridden!')

    @abstractmethod
    def write(self, data: dict[str, dict[str, Any]]) -> None:
        """
        Write the current state of the database to the storage.

        Any kind of serialization should go here.

        :param data: The current state of the database.
        """

        raise NotImplementedError('To be overridden!')

    def close(self) -> None:
        """
        Optional: Close open file handles, etc.
        """

        pass


class JSONStorage(Storage):
    """
    Store the data in a JSON file.
    """

    def __init__(self, path: str, create_dirs=False, encoding=None, access_mode='r+', **kwargs):
        """
        Create a new instance.

        Also creates the storage file, if it doesn't exist and the access mode
        is appropriate for writing.

        **Note:** Using an access mode other than `r` or `r+` will probably
        lead to data loss or data corruption!

        **Note:** **Never** pass untrusted or user-controlled code as ``kwargs``
        members like ``cls`` or ``default`` will be called on every write
        operation.

        :param path: Where to store the JSON data.
        :param access_mode: mode in which the file is opened (r, r+)
        :type access_mode: str
        """

        super().__init__()

        self._mode = access_mode
        self.kwargs = kwargs
        self._encoding = encoding
        self._path = os.fspath(path)
        self._revision = 0

        if access_mode not in ('r', 'rb', 'r+', 'rb+'):
            warnings.warn(
                'Using an `access_mode` other than \'r\', \'rb\', \'r+\' '
                'or \'rb+\' can cause data loss or corruption'
            )

        # Create the file if it doesn't exist and creating is allowed by the
        # access mode
        if any([character in self._mode for character in ('+', 'w', 'a')]):  # any of the writing modes
            touch(path, create_dirs=create_dirs)

        # Open the file for reading/writing
        self._handle = open(path, mode=self._mode, encoding=encoding)

    def close(self) -> None:
        self._handle.close()

    def read(self) -> Optional[dict[str, dict[str, Any]]]:
        # Read from the path instead of the long-lived handle. This is needed
        # because an atomic write replaces the file (and its inode), so the
        # handle opened by the constructor may refer to an older version.
        read_mode = 'rb' if 'b' in self._mode else 'r'
        if read_mode == 'rb':
            with open(self._path, mode='rb') as handle:
                contents = handle.read()
        else:
            with open(self._path, mode='r', encoding=self._encoding) as handle:
                contents = handle.read()

        if not contents:
            # File is empty, so we return ``None`` so TinyDB can properly
            # initialize the database
            return None

        # Load the JSON contents of the file
        return json.loads(contents)

    def write(self, data: dict[str, dict[str, Any]]):
        if not any(character in self._mode for character in ('+', 'w', 'a')):
            raise IOError(
                'Cannot write to the database. Access mode is "{0}"'.format(
                    self._mode
                )
            )

        # Serialize first: a serialization error must leave the old file
        # completely untouched.
        serialized = json.dumps(data, **self.kwargs)

        directory = os.path.dirname(os.path.abspath(self._path))
        basename = os.path.basename(self._path)
        fd, temporary_path = tempfile.mkstemp(
            dir=directory, prefix=f'.{basename}.', suffix='.tmp'
        )

        try:
            with os.fdopen(fd, mode='w', encoding=self._encoding) as handle:
                handle.write(serialized)
                handle.flush()
                os.fsync(handle.fileno())

            # Replacing the file is atomic: readers see either the complete
            # old state or the complete new state, never a partial write.
            os.replace(temporary_path, self._path)
            temporary_path = ''

            try:
                directory_fd = os.open(directory, os.O_RDONLY)
            except OSError:  # pragma: no cover - platform dependent
                directory_fd = None

            if directory_fd is not None:
                try:
                    try:
                        os.fsync(directory_fd)
                    except OSError:  # pragma: no cover - platform dependent
                        pass
                finally:
                    os.close(directory_fd)
        finally:
            if temporary_path:
                try:
                    os.remove(temporary_path)
                except OSError:
                    pass

        self._revision += 1

    def revision(self) -> Any:
        try:
            stat = os.stat(self._path)
            return (stat.st_mtime_ns, stat.st_ctime_ns, stat.st_size,
                    stat.st_ino, self._revision)
        except OSError:  # pragma: no cover - file temporarily unavailable
            return self._revision

    @contextmanager
    def exclusive(self) -> Iterator[None]:
        # Serialize read-modify-write cycles between instances in this
        # process and, where supported, between processes.
        with _path_lock(os.path.abspath(self._path)):
            if fcntl is None:  # pragma: no cover - Windows
                yield
                return

            lock_path = self._path + '.lock'
            with open(lock_path, mode='a') as lock_handle:
                fcntl.flock(lock_handle, fcntl.LOCK_EX)
                try:
                    yield
                finally:
                    fcntl.flock(lock_handle, fcntl.LOCK_UN)



class MemoryStorage(Storage):
    """
    Store the data as JSON in memory.
    """

    def __init__(self):
        """
        Create a new instance.
        """

        super().__init__()
        self.memory = None
        self._revision = 0

    def read(self) -> Optional[dict[str, dict[str, Any]]]:
        return self.memory

    def write(self, data: dict[str, dict[str, Any]]):
        self.memory = data
        self._revision += 1
