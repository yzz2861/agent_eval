#
# This file is part of gunicorn released under the MIT license.
# See the NOTICE for more information.

import mmap
import struct
import threading


class WorkerStats:
    """Small worker state record shared with the arbiter."""

    _FORMAT = "=qQQQQQQ?"
    SIZE = struct.calcsize(_FORMAT)

    def __init__(self):
        self._mmap = mmap.mmap(-1, self.SIZE)
        self._lock = threading.RLock()
        self._mmap.write(struct.pack(self._FORMAT, 0, 0, 0, 0, 0, 0, 0, False))

    def close(self):
        with self._lock:
            try:
                self._mmap.close()
            except BufferError:
                pass

    def set_pid(self, pid):
        data = self.read()
        self._write((pid,) + data[1:])

    def set_accepting(self, accepting):
        data = self.read()
        self._write(data[:7] + (bool(accepting),))

    def increment(self, field, amount=1):
        with self._lock:
            data = self.read()
            index = self._field_index(field)
            values = list(data)
            values[index] += amount
            self._write(tuple(values))

    def decrement(self, field, amount=1):
        self.increment(field, -amount)

    def read(self):
        with self._lock:
            self._mmap.seek(0)
            return struct.unpack(self._FORMAT, self._mmap.read(self.SIZE))

    def snapshot(self):
        pid, queued, active, pending, keepalive, total_conns, requests, accepting = self.read()
        return {
            "pid": pid,
            "queued": max(queued, 0),
            "active": max(active, 0),
            "pending": pending,
            "keepalive": keepalive,
            "connections": total_conns,
            "requests": requests,
            "accepting": accepting,
            "draining": not accepting,
        }

    def _write(self, values):
        with self._lock:
            self._mmap.seek(0)
            self._mmap.write(struct.pack(self._FORMAT, *values))

    @staticmethod
    def _field_index(field):
        return (
            "pid", "queued", "active", "pending", "keepalive",
            "connections", "requests", "accepting",
        ).index(field)
