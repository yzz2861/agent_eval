import errno
import fcntl
import os
import time
from pathlib import Path


class DatabaseLockedError(BlockingIOError):
    """Raised when another writer owns a required directory lock."""

    def __init__(self, path, timeout=None):
        self.lock_path = str(path)
        self.timeout = timeout
        message = f"Database directory is locked by another writer: {self.lock_path}"
        super().__init__(errno.EWOULDBLOCK, message)


class DirectoryLock:
    """Advisory cross-process lock stored beside the database files."""

    def __init__(self, path, lock_name="soonerdb.lock"):
        self.path = Path(path) / lock_name
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._fd = os.open(str(self.path), os.O_RDWR | os.O_CREAT, 0o644)
        self._depth = 0

    def acquire(self, blocking=True, timeout=None):
        if self._depth:
            self._depth += 1
            return self

        if not blocking:
            try:
                fcntl.flock(self._fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError as exc:
                if exc.errno in (errno.EAGAIN, errno.EWOULDBLOCK):
                    raise DatabaseLockedError(self.path, 0) from exc
                raise
        else:
            deadline = None if timeout is None else time.monotonic() + timeout
            while True:
                try:
                    fcntl.flock(self._fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except OSError as exc:
                    if exc.errno not in (errno.EAGAIN, errno.EWOULDBLOCK, errno.EINTR):
                        raise
                    if deadline is not None and time.monotonic() >= deadline:
                        raise DatabaseLockedError(self.path, timeout) from exc
                    time.sleep(0.002)

        self._depth = 1
        return self

    def release(self):
        if self._depth == 0:
            return
        self._depth -= 1
        if self._depth:
            return

        try:
            fcntl.flock(self._fd, fcntl.LOCK_UN)
        finally:
            self._depth = 0

    def close(self):
        try:
            self.release()
        finally:
            if self._fd >= 0:
                os.close(self._fd)
                self._fd = -1

    def __enter__(self):
        return self.acquire()

    def __exit__(self, exc_type, exc_value, traceback):
        self.release()
        return False
