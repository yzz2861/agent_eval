from __future__ import annotations

import json
import mmap
import os
import pathlib
import sys
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from urllib.parse import quote, unquote

from zict.common import ZictBase, locked


class FileReadSession(ZictBase[str, bytes]):
    """An immutable, point-in-time view of a versioned :class:`File` mapping."""

    _file: "File"
    _version: int
    _filenames: dict[str, str]
    _closed: bool
    _session_id: str

    def __init__(
        self,
        parent: "File",
        version: int,
        filenames: dict[str, str],
        session_id: str,
    ):
        super().__init__()
        self._file = parent
        self._version = version
        self._filenames = dict(filenames)
        self._closed = False
        self._session_id = session_id

    @property
    def version(self) -> int:
        return self._version

    def __getitem__(self, key: str) -> bytearray | memoryview:
        with self.lock:
            if self._closed:
                raise ValueError("I/O operation on closed File read session")
            with self._file._process_lock():
                fn = self._filenames[key]
                return self._file._read_filename(fn)

    def __setitem__(self, key: str, value: bytes) -> None:
        raise TypeError(
            f"{type(self).__name__!r} object does not support item assignment"
        )

    def __delitem__(self, key: str) -> None:
        raise TypeError(
            f"{type(self).__name__!r} object doesn't support item deletion"
        )

    def __contains__(self, key: object) -> bool:
        with self.lock:
            return not self._closed and key in self._filenames

    def __iter__(self) -> Iterator[str]:
        with self.lock:
            return iter(list(self._filenames))

    def __len__(self) -> int:
        with self.lock:
            return len(self._filenames)

    def close(self) -> None:
        with self.lock:
            if self._closed:
                return
            self._closed = True
        self._file._release_read_session(self._session_id)

    def __del__(self) -> None:
        pass

    def __str__(self) -> str:
        state = "closed" if self._closed else f"version {self._version}"
        return (
            f"<FileReadSession: {self._file.directory}, "
            f"{state}, {len(self)} elements>"
        )

    __repr__ = __str__


class File(ZictBase[str, bytes]):
    """Mutable Mapping interface to a directory

    Keys must be strings, values must be buffers

    Unversioned directories shouldn't be shared between processes, as the mapping of
    keys to filenames is cached in memory. Versioned directories persist this mapping
    in a manifest and support restart and cross-process reclamation.

    Parameters
    ----------
    directory: str
        Directory to write to. If it already exists, existing files will be imported as
        mapping elements. If it doesn't exists, it will be created.
    memmap: bool (optional)
        If True, use `mmap` for reading. Defaults to False.
    versioned: bool, optional
        If True, retain overwritten and deleted values for readers holding a
        :meth:`read_session` until the session is closed. A manifest in the directory
        makes existing versioned directories reopen in this mode automatically.

    Notes
    -----
    If you call methods of this class from multiple threads, access will be fast as long
    as atomic disk access such as ``open``, ``os.fstat``, and ``os.remove`` is fast.
    This is not always the case, e.g. in case of slow network mounts or spun-down
    magnetic drives.
    Bytes read/write in the files is not protected by locks; this could cause failures
    on Windows, NFS, and in general whenever it's not OK to delete a file while there
    are file descriptors open on it.
    Versioned directories additionally use an advisory inter-process lock around
    manifest updates and garbage collection.

    Examples
    --------
    >>> z = File('myfile')  # doctest: +SKIP
    >>> z['x'] = b'123'  # doctest: +SKIP
    >>> z['x']  # doctest: +SKIP
    b'123'

    Also supports writing lists of bytes objects

    >>> z['y'] = [b'123', b'4567']  # doctest: +SKIP
    >>> z['y']  # doctest: +SKIP
    b'1234567'

    Or anything that can be used with file.write, like a memoryview

    >>> z['data'] = np.ones(5).data  # doctest: +SKIP
    """

    directory: str
    memmap: bool
    filenames: dict[str, str]
    _inc: int
    versioned: bool
    _manifest_path: str
    _version: int
    _pinned_versions: dict[int, dict[str, str]]
    _session_files: dict[str, set[str]]
    _session_versions: dict[str, int]
    _lock_path: str
    _lock_fh: int | None
    _process_lock_count: int

    def __init__(
        self,
        directory: str | pathlib.Path,
        memmap: bool = False,
        versioned: bool | None = None,
    ):
        super().__init__()
        self.directory = str(directory)
        self.memmap = memmap
        self.filenames = {}
        self._inc = 0
        self.versioned = versioned is True
        self._manifest_path = os.path.join(self.directory, ".zict-manifest.json")
        self._lock_path = os.path.join(self.directory, ".zict-lock")
        self._version = 0
        self._pinned_versions = {}
        self._session_files = {}
        self._session_versions = {}
        self._lock_fh = None
        self._process_lock_count = 0

        if not os.path.exists(self.directory):
            os.makedirs(self.directory, exist_ok=True)
            if versioned is True:
                self._write_manifest()
            return

        if os.path.exists(self._manifest_path):
            if versioned is False:
                raise ValueError(
                    f"Cannot open versioned directory {self.directory!r} with "
                    "versioned=False"
                )
            self.versioned = True
            self._open_versioned_directory()
        elif versioned is True:
            self.versioned = True
            self._open_unversioned_directory()
            self._write_manifest()
        else:
            self._open_unversioned_directory()

    def _open_unversioned_directory(self) -> None:
        for fn in os.listdir(self.directory):
            if fn.startswith("."):
                continue
            self.filenames[self._unsafe_key(fn)] = fn
            self._inc += 1

    def _open_versioned_directory(self) -> None:
        with self._process_lock():
            with open(self._manifest_path, "rb") as fh:
                manifest = json.loads(fh.read().decode("utf-8"))
            sessions = manifest.get("sessions", {})
            self._version = int(manifest["version"])
            self.filenames = {
                str(key): str(value)
                for key, value in manifest["filenames"].items()
            }
            self._inc = int(manifest.get("inc", self._version + 1))
            self._pinned_versions = {
                int(version): {str(key): str(value) for key, value in files.items()}
                for version, files in manifest.get("pinned_versions", {}).items()
            }
            self._session_files = {
                str(session_id): {str(fn) for fn in files}
                for session_id, files in sessions.items()
            }
            self._session_versions = {
                str(session_id): int(version)
                for session_id, version in manifest.get(
                    "session_versions", {}
                ).items()
            }
            self._recover_versioned_directory()

    def _recover_versioned_directory(self) -> None:
        live_files = set(self.filenames.values())
        retained_files = set(live_files)
        for filenames in self._pinned_versions.values():
            retained_files.update(filenames.values())
        for files in self._session_files.values():
            retained_files.update(files)
        stale_session_ids = []
        stale_versions = []
        for fn in os.listdir(self.directory):
            path = os.path.join(self.directory, fn)
            if fn.startswith(".zict-") or os.path.isdir(path):
                if fn.startswith(".zict-tmp-"):
                    os.remove(path)
                continue
            if fn not in retained_files:
                os.remove(path)

        for session_id, files in self._session_files.items():
            if any(fn not in retained_files for fn in files):
                stale_session_ids.append(session_id)
        for session_id in stale_session_ids:
            self._session_files.pop(session_id, None)
            self._session_versions.pop(session_id, None)
        for version, filenames in self._pinned_versions.items():
            if any(fn not in retained_files for fn in filenames.values()):
                stale_versions.append(version)
        for version in stale_versions:
            self._pinned_versions.pop(version, None)
        if stale_session_ids or stale_versions:
            self._write_manifest()

    @contextmanager
    def _process_lock(self) -> Iterator[None]:
        if self._process_lock_count:
            self._process_lock_count += 1
            try:
                yield
            finally:
                self._process_lock_count -= 1
            return

        if self._lock_fh is None:
            self._lock_fh = os.open(self._lock_path, os.O_RDWR | os.O_CREAT, 0o600)
        self._process_lock_count = 1
        if sys.platform == "win32":
            import msvcrt

            msvcrt.locking(self._lock_fh, msvcrt.LK_LOCK, 1)
            try:
                yield
            finally:
                msvcrt.locking(self._lock_fh, msvcrt.LK_UNLCK, 1)
                self._process_lock_count = 0
        else:
            import fcntl

            fcntl.flock(self._lock_fh, fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(self._lock_fh, fcntl.LOCK_UN)
                self._process_lock_count = 0

    def _write_manifest_locked(self) -> None:
        manifest = {
            "version": self._version,
            "inc": self._inc,
            "filenames": self.filenames,
            "pinned_versions": self._pinned_versions,
            "sessions": {
                session_id: sorted(files)
                for session_id, files in self._session_files.items()
            },
            "session_versions": self._session_versions,
        }
        tmp_name = f".zict-tmp-manifest-{uuid.uuid4().hex}"
        tmp_path = os.path.join(self.directory, tmp_name)
        with open(tmp_path, "wb") as fh:
            fh.write(json.dumps(manifest, separators=(",", ":")).encode("utf-8"))
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, self._manifest_path)

    def _write_manifest(self) -> None:
        with self._process_lock():
            self._write_manifest_locked()

    @property
    def version(self) -> int:
        return self._version

    @locked
    def read_session(self, version: int | None = None) -> FileReadSession:
        """Return a consistent read-only view of a committed version."""
        if not self.versioned:
            raise ValueError("Read sessions require versioned=True")
        if version is None:
            version = self._version
        elif version < 0 or version > self._version:
            raise KeyError(version)
        if version != self._version and version not in self._pinned_versions:
            raise KeyError(version)
        session_id = uuid.uuid4().hex
        if version == self._version:
            filenames = dict(self.filenames)
        else:
            filenames = self._pinned_versions[version]
        files = set(filenames.values())
        with self._process_lock():
            self._pinned_versions[version] = dict(filenames)
            self._session_files[session_id] = files
            self._session_versions[session_id] = version
            self._write_manifest_locked()
        return FileReadSession(self, version, filenames, session_id)

    @locked
    def _release_read_session(self, session_id: str) -> None:
        with self._process_lock():
            version = self._session_versions.pop(session_id, None)
            self._session_files.pop(session_id, None)
            if version is not None and version not in self._session_versions.values():
                self._pinned_versions.pop(version, None)
            self._write_manifest_locked()
        self._reclaim_versioned_files()

    def _reclaim_versioned_files(self) -> None:
        retained = set(self.filenames.values())
        for filenames in self._pinned_versions.values():
            retained.update(filenames.values())
        for session_files in self._session_files.values():
            retained.update(session_files)
        for fn in os.listdir(self.directory):
            path = os.path.join(self.directory, fn)
            if (
                fn in (".zict-manifest.json", ".zict-lock")
                or os.path.isdir(path)
                or fn in retained
            ):
                continue
            if fn.startswith(".zict-tmp-"):
                os.remove(path)
                continue
            try:
                os.remove(path)
            except FileNotFoundError:
                pass

    def _safe_key(self, key: str) -> str:
        """Escape key so that it is usable on all filesystems.

        Append to the filenames a unique suffix that changes every time this method is
        called. This prevents race conditions when another thread accesses the same
        key, e.g. ``__setitem__`` on one thread and ``__getitem__`` on another.
        """
        # `#` is escaped by quote and is supported by most file systems
        key = quote(key, safe="") + f"#{self._inc}"
        self._inc += 1
        return key

    @staticmethod
    def _unsafe_key(key: str) -> str:
        """Undo the escaping done by _safe_key()"""
        key = key.split("#")[0]
        return unquote(key)

    def _read_filename(self, fn: str) -> bytearray | memoryview:
        path = os.path.join(self.directory, fn)
        if self.memmap:
            with open(path, "r+b") as fh:
                return memoryview(mmap.mmap(fh.fileno(), 0))
        with open(path, "rb") as fh:
            size = os.fstat(fh.fileno()).st_size
            buf = bytearray(size)
            nread = fh.readinto(buf)
            assert nread == size
            return buf

    def __str__(self) -> str:
        return f"<File: {self.directory}, {len(self)} elements>"

    __repr__ = __str__

    @locked
    def __getitem__(self, key: str) -> bytearray | memoryview:
        # distributed.protocol.numpy.deserialize_numpy_ndarray makes sure that, if the
        # numpy array was writeable before serialization, remains writeable afterwards.
        # If it receives a read-only buffer (e.g. from fh.read() or from a mmap to a
        # read-only file descriptor), it performs an expensive memcpy.
        # Note that this is a dask-specific feature; vanilla pickle.loads will instead
        # return an array with flags.writeable=False.

        if self.versioned:
            with self._process_lock():
                return self._read_filename(self.filenames[key])
        fn = os.path.join(self.directory, self.filenames[key])
        if self.memmap:
            with open(fn, "r+b") as fh:
                return memoryview(mmap.mmap(fh.fileno(), 0))
        with open(fn, "rb") as fh:
            size = os.fstat(fh.fileno()).st_size
            buf = bytearray(size)
            with self.unlock():
                nread = fh.readinto(buf)
            assert nread == size
            return buf

    @locked
    def __setitem__(
        self,
        key: str,
        value: bytes
        | bytearray
        | memoryview
        | list[bytes | bytearray | memoryview]
        | tuple[bytes | bytearray | memoryview, ...],
    ) -> None:
        if self.versioned:
            with self._process_lock():
                old_fn = self.filenames.get(key)
                fn = self._safe_key(key)
                path = os.path.join(self.directory, fn)
                try:
                    with open(path, "wb") as fh:
                        if isinstance(value, (tuple, list)):
                            fh.writelines(value)
                        else:
                            fh.write(value)
                        fh.flush()
                        os.fsync(fh.fileno())
                except Exception:
                    try:
                        os.remove(path)
                    except FileNotFoundError:
                        pass
                    raise

                self._version += 1
                self.filenames[key] = fn
                self._write_manifest_locked()
                self._reclaim_versioned_files()
            return

        self.discard(key)
        fn = self._safe_key(key)
        with open(os.path.join(self.directory, fn), "wb") as fh, self.unlock():
            if isinstance(value, (tuple, list)):
                fh.writelines(value)
            else:
                fh.write(value)

        if key in self.filenames:
            # Race condition: two calls to __setitem__ from different threads on the
            # same key at the same time
            os.remove(os.path.join(self.directory, fn))
        else:
            self.filenames[key] = fn

    def __contains__(self, key: object) -> bool:
        return key in self.filenames

    def __iter__(self) -> Iterator[str]:
        return iter(list(self.filenames))

    @locked
    def __delitem__(self, key: str) -> None:
        if self.versioned:
            with self._process_lock():
                old_fn = self.filenames.pop(key)
                self._version += 1
                self._write_manifest_locked()
                self._reclaim_versioned_files()
            return
        fn = self.filenames.pop(key)
        os.remove(os.path.join(self.directory, fn))

    def __len__(self) -> int:
        return len(self.filenames)

    def close(self) -> None:
        if self._lock_fh is not None:
            os.close(self._lock_fh)
            self._lock_fh = None
