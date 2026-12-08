#
# This file is part of gunicorn released under the MIT license.
# See the NOTICE for more information.

import os
import time
import platform
import tempfile

from gunicorn import util

PLATFORM = platform.system()
IS_CYGWIN = PLATFORM.startswith('CYGWIN')

# A short fixed marker in the heartbeat inode tells the arbiter process that
# the worker has reached its serving loop.  The heartbeat mtime remains the
# liveness clock; the marker is only read by the local control panel.
READY_MARKER = b"gunicorn-worker-ready\n"


class WorkerTmp:

    def __init__(self, cfg):
        old_umask = os.umask(cfg.umask)
        fdir = cfg.worker_tmp_dir
        if fdir and not os.path.isdir(fdir):
            raise RuntimeError("%s doesn't exist. Can't create workertmp." % fdir)
        fd, name = tempfile.mkstemp(prefix="wgunicorn-", dir=fdir)
        os.umask(old_umask)

        # change the owner and group of the file if the worker will run as
        # a different user or group, so that the worker can modify the file
        if cfg.uid != os.geteuid() or cfg.gid != os.getegid():
            util.chown(name, cfg.uid, cfg.gid)

        # unlink the file so we don't leak temporary files
        try:
            if not IS_CYGWIN:
                util.unlink(name)
            # In Python 3.8, open() emits RuntimeWarning if buffering=1 for binary mode.
            # Heartbeat and readiness updates use the raw descriptor below;
            # unbuffered mode avoids mixing Python and os-level file writes.
            self._tmp = os.fdopen(fd, 'w+b', 0)
        except Exception:
            os.close(fd)
            raise

        # The file's initial mtime comes from tempfile and therefore uses the
        # wall clock.  The arbiter compares heartbeat ages with monotonic time,
        # so seed the same monotonic clock used by notify().  Otherwise the
        # first panel read can report a huge negative age and the timeout
        # checker can mistake a slow boot for a stale heartbeat.
        try:
            self.notify()
        except OSError:
            pass

    def notify(self):
        new_time = time.monotonic()
        os.utime(self._tmp.fileno(), (new_time, new_time))

    def last_update(self):
        return os.fstat(self._tmp.fileno()).st_mtime

    def snapshot(self):
        """Return heartbeat monotonic time and ready marker presence."""
        stat_result = os.fstat(self._tmp.fileno())
        return stat_result.st_mtime, stat_result.st_size >= len(READY_MARKER)

    def mark_ready(self):
        """Record that this worker has entered its serving loop."""
        fd = self._tmp.fileno()
        os.pwrite(fd, READY_MARKER, 0)
        self.notify()

    def is_ready(self):
        try:
            return self.snapshot()[1]
        except OSError:
            return False

    def fileno(self):
        return self._tmp.fileno()

    def close(self):
        return self._tmp.close()
