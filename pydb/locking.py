"""Advisory inter-process locking for a database directory.

Readers take a shared lock only while they capture a snapshot (open their files
and read the WAL). Writers take an exclusive lock for the log/apply/commit
sequence and for checkpoints. Once a read handle has opened its files, it no
longer holds the lock: the open file descriptors pin the old inodes, so later
checkpoint renames cannot change its view.
"""
import contextlib
import os

try:
    import fcntl
except ImportError:  # pragma: no cover - Windows has no flock
    fcntl = None


@contextlib.contextmanager
def directory_lock(directory, exclusive):
    if fcntl is None:
        yield
        return

    # Locking the directory itself avoids a sidecar lock file and is supported
    # by the local filesystems used for these database directories.
    fd = os.open(directory, os.O_RDONLY)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH)
        yield
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)
