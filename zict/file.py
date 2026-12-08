from __future__ import annotations

import contextlib
import json
import mmap
import os
import pathlib
import sys
import time
import uuid
from collections.abc import Iterator, Mapping
from typing import Any
from urllib.parse import quote, unquote

from zict.common import ZictBase, locked

_STATE_DIRNAME = ".zict"
_MANIFEST_FILENAME = "manifest.json"
_LOCK_FILENAME = "lock"
_VIEW_DIRNAME = "views"

_ACTIVE_VIEW_PATHS: set[str] = set()
FileHandle = Any


def _lock_file(fh: FileHandle, blocking: bool) -> None:
    if sys.platform == "win32":
        import msvcrt

        fh.seek(0)
        mode = msvcrt.LK_LOCK if blocking else msvcrt.LK_NBLCK
        while True:
            try:
                msvcrt.locking(fh.fileno(), mode, 1)
                return
            except OSError:
                if not blocking:
                    raise
                time.sleep(0.01)
    else:
        import fcntl

        mode = fcntl.LOCK_EX if blocking else fcntl.LOCK_EX | fcntl.LOCK_NB
        fh.seek(0)
        fcntl.lockf(fh.fileno(), mode)


@contextlib.contextmanager
def _locked_file(fh: FileHandle, blocking: bool = True) -> Iterator[None]:
    _lock_file(fh, blocking)
    try:
        yield
    finally:
        if sys.platform == "win32":
            import msvcrt

            fh.seek(0)
            msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
        else:
            import fcntl

            fh.seek(0)
            fcntl.lockf(fh.fileno(), fcntl.LOCK_UN)


@contextlib.contextmanager
def _write_lock(directory: str) -> Iterator[None]:
    path = os.path.join(directory, _STATE_DIRNAME, _LOCK_FILENAME)
    fh = open(path, "a+b")
    try:
        with _locked_file(fh):
            yield
    finally:
        fh.close()


def _fsync_directory(path: str) -> None:
    if sys.platform == "win32":
        return
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _lock_without_release(fh: FileHandle) -> None:
    _lock_file(fh, blocking=True)


def _atomic_write(path: str, data: bytes) -> None:
    temporary = f"{path}.{os.getpid()}.{uuid.uuid4().hex}.tmp"
    with open(temporary, "wb") as fh:
        fh.write(data)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(temporary, path)
    _fsync_directory(os.path.dirname(path))


class File(ZictBase[str, bytes]):
    """Mutable Mapping interface to a directory

    Keys must be strings, values must be buffers

    Parameters
    ----------
    directory: str
        Directory to write to. If it already exists, existing files will be imported as
        mapping elements. If it doesn't exists, it will be created.
    memmap: bool (optional)
        If True, use `mmap` for reading. Defaults to False.

    Consistency
    -----------
    Each ``File`` instance is an independent view. When opened, it takes a snapshot of
    the committed mapping. Reads from that view keep returning the same values, even if
    another process commits updates later. A newly opened view reads the latest
    committed values. Updates by one view never change values visible through another
    view, including values for unrelated keys.

    A value is considered committed only after its spill file is durable and the
    manifest has been replaced atomically. If the updating process terminates earlier,
    reopening the directory therefore selects exactly one committed state. Old spill
    files are retained until every view that can read them is closed; ``gc()`` removes
    the unreferenced files.

    Notes
    -----
    If you call methods of this class from multiple threads, access will be fast as long
    as atomic disk access such as ``open``, ``os.fstat``, and ``os.remove`` is fast.
    This is not always the case, e.g. in case of slow network mounts or spun-down
    magnetic drives.
    Updates and view registration are serialized by a process-wide operating system
    lock. Old spill files are not removed while another active view may read them.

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
    _manifest_version: int
    _view_id: str
    _view_path: str
    _view_lock_path: str
    _view_lock_fh: FileHandle | None
    _closed: bool

    def __init__(self, directory: str | pathlib.Path, memmap: bool = False):
        super().__init__()
        self.directory = str(directory)
        self.memmap = memmap
        self._manifest_version = 0
        self._view_id = uuid.uuid4().hex
        self._view_path = ""
        self._view_lock_path = ""
        self._view_lock_fh = None
        self._closed = False
        self.filenames = {}
        self._inc = 0

        os.makedirs(self.directory, exist_ok=True)
        state_dir = os.path.join(self.directory, _STATE_DIRNAME)
        view_dir = os.path.join(state_dir, _VIEW_DIRNAME)
        os.makedirs(view_dir, exist_ok=True)

        with _write_lock(self.directory):
            manifest = self._load_manifest_locked()
            self._manifest_version = manifest["version"]
            self.filenames = dict(manifest["entries"])
            self._inc = self._manifest_version
            self._register_view_locked()
            self._gc_locked()

    def _load_manifest_locked(self) -> dict[str, Any]:
        state_dir = os.path.join(self.directory, _STATE_DIRNAME)
        manifest_path = os.path.join(state_dir, _MANIFEST_FILENAME)
        if os.path.exists(manifest_path):
            with open(manifest_path, "rb") as fh:
                manifest = json.loads(fh.read().decode("utf-8"))
            return {
                "version": int(manifest["version"]),
                "entries": {
                    str(key): str(value) for key, value in manifest["entries"].items()
                },
            }

        entries = {
            self._unsafe_key(fn): fn
            for fn in os.listdir(self.directory)
            if not fn.startswith(".")
        }
        manifest = {"version": len(entries), "entries": entries}
        self._write_manifest_locked(manifest)
        return manifest

    def _write_manifest_locked(self, manifest: Mapping[str, Any]) -> None:
        path = os.path.join(self.directory, _STATE_DIRNAME, _MANIFEST_FILENAME)
        data = json.dumps(manifest, sort_keys=True).encode("utf-8")
        _atomic_write(path, data)

    def _register_view_locked(self) -> None:
        view_dir = os.path.join(self.directory, _STATE_DIRNAME, _VIEW_DIRNAME)
        self._view_path = os.path.join(view_dir, f"{os.getpid()}-{self._view_id}.json")
        self._view_lock_path = os.path.join(
            view_dir, f"{os.getpid()}-{self._view_id}.lock"
        )
        lock_path = self._view_lock_path
        self._view_lock_fh = open(lock_path, "a+b")
        _lock_without_release(self._view_lock_fh)
        payload = {
            "pid": os.getpid(),
            "version": self._manifest_version,
            "entries": self.filenames,
        }
        _atomic_write(
            self._view_path, json.dumps(payload, sort_keys=True).encode("utf-8")
        )
        _ACTIVE_VIEW_PATHS.add(self._view_path)

    def _update_view_locked(self) -> None:
        payload = {
            "pid": os.getpid(),
            "version": self._manifest_version,
            "entries": self.filenames,
        }
        _atomic_write(
            self._view_path, json.dumps(payload, sort_keys=True).encode("utf-8")
        )

    def _live_views_locked(self) -> list[dict[str, Any]]:
        view_dir = os.path.join(self.directory, _STATE_DIRNAME, _VIEW_DIRNAME)
        live_views: list[dict[str, Any]] = []

        for fn in os.listdir(view_dir):
            if not fn.endswith(".json"):
                continue
            path = os.path.join(view_dir, fn)
            lock_path = os.path.join(view_dir, fn[:-5] + ".lock")
            if path in _ACTIVE_VIEW_PATHS:
                try:
                    with open(path, "rb") as view_fh:
                        live_views.append(json.loads(view_fh.read().decode("utf-8")))
                except (FileNotFoundError, json.JSONDecodeError):
                    pass
                continue
            try:
                with (
                    open(lock_path, "a+b") as lock_fh,
                    _locked_file(lock_fh, blocking=False),
                ):
                    pass
            except FileNotFoundError:
                continue
            except (BlockingIOError, OSError):
                try:
                    with open(path, "rb") as view_fh:
                        live_views.append(json.loads(view_fh.read().decode("utf-8")))
                except (FileNotFoundError, json.JSONDecodeError):
                    pass
                continue
            try:
                with open(path, "rb") as view_fh:
                    view = json.loads(view_fh.read().decode("utf-8"))
            except (FileNotFoundError, json.JSONDecodeError):
                with contextlib.suppress(FileNotFoundError):
                    os.remove(path)
                with contextlib.suppress(FileNotFoundError):
                    os.remove(lock_path)
            else:
                live_views.append(view)
                with contextlib.suppress(FileNotFoundError):
                    os.remove(path)
                with contextlib.suppress(FileNotFoundError):
                    os.remove(lock_path)

        return live_views

    def _gc_locked(self) -> None:
        live_views = self._live_views_locked()
        manifest = self._load_manifest_locked()
        referenced = set(manifest["entries"].values())
        referenced.update(self.filenames.values())
        for view in live_views:
            referenced.update(view["entries"].values())

        for fn in os.listdir(self.directory):
            if fn.startswith(".") or fn in referenced:
                continue
            with contextlib.suppress(FileNotFoundError):
                os.remove(os.path.join(self.directory, fn))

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

    def __str__(self) -> str:
        return f"<File: {self.directory}, {len(self)} elements>"

    __repr__ = __str__

    @locked
    def __getitem__(self, key: str) -> bytearray | memoryview:
        fn = os.path.join(self.directory, self.filenames[key])

        # distributed.protocol.numpy.deserialize_numpy_ndarray makes sure that, if the
        # numpy array was writeable before serialization, remains writeable afterwards.
        # If it receives a read-only buffer (e.g. from fh.read() or from a mmap to a
        # read-only file descriptor), it performs an expensive memcpy.
        # Note that this is a dask-specific feature; vanilla pickle.loads will instead
        # return an array with flags.writeable=False.

        if self.memmap:
            with open(fn, "r+b") as fh:
                return memoryview(mmap.mmap(fh.fileno(), 0))
        else:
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
        value: (
            bytes
            | bytearray
            | memoryview
            | list[bytes | bytearray | memoryview]
            | tuple[bytes | bytearray | memoryview, ...]
        ),
    ) -> None:
        with _write_lock(self.directory):
            manifest = self._load_manifest_locked()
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
                _fsync_directory(self.directory)

                entries = dict(manifest["entries"])
                entries[key] = fn
                next_manifest: dict[str, Any] = {
                    "version": manifest["version"] + 1,
                    "entries": entries,
                }
                self._write_manifest_locked(next_manifest)
            except BaseException:
                with contextlib.suppress(FileNotFoundError):
                    os.remove(path)
                raise

            self._manifest_version = next_manifest["version"]
            self.filenames[key] = fn
            self._update_view_locked()

    def __contains__(self, key: object) -> bool:
        return key in self.filenames

    def __iter__(self) -> Iterator[str]:
        return iter(self.filenames)

    @locked
    def __delitem__(self, key: str) -> None:
        with _write_lock(self.directory):
            manifest = self._load_manifest_locked()
            entries = dict(manifest["entries"])
            fn = entries.pop(key)
            next_manifest: dict[str, Any] = {
                "version": manifest["version"] + 1,
                "entries": entries,
            }
            self._write_manifest_locked(next_manifest)

            self._manifest_version = next_manifest["version"]
            self.filenames.pop(key)
            self._update_view_locked()

    def __len__(self) -> int:
        return len(self.filenames)

    @locked
    def gc(self) -> None:
        """Remove spill files that no active view can read."""
        with _write_lock(self.directory):
            self._gc_locked()

    def close(self) -> None:
        if getattr(self, "_closed", True):
            return
        self._closed = True

        with _write_lock(self.directory):
            view_lock_fh = self._view_lock_fh
            if view_lock_fh is not None:
                with contextlib.suppress(OSError):
                    if sys.platform == "win32":
                        import msvcrt

                        view_lock_fh.seek(0)
                        msvcrt.locking(view_lock_fh.fileno(), msvcrt.LK_UNLCK, 1)
                    else:
                        import fcntl

                        view_lock_fh.seek(0)
                        fcntl.lockf(view_lock_fh.fileno(), fcntl.LOCK_UN)
                view_lock_fh.close()
                self._view_lock_fh = None
            with contextlib.suppress(FileNotFoundError):
                os.remove(self._view_path)
            _ACTIVE_VIEW_PATHS.discard(self._view_path)
            view_dir = os.path.join(self.directory, _STATE_DIRNAME, _VIEW_DIRNAME)
            if not any(
                fn.endswith(".json") and fn.startswith(f"{os.getpid()}-")
                for fn in os.listdir(view_dir)
            ):
                with contextlib.suppress(FileNotFoundError):
                    os.remove(self._view_lock_path)
            self._gc_locked()
