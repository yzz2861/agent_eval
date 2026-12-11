"""Write-ahead log.

A WAL segment is a sequence of frames:

    crc32:   4 bytes   (over the record payload that follows)
    rlen:    4 bytes   (length of record payload)
    record:  rlen bytes (a logical record from record.py)

Append-only. On recovery we read frames until EOF or the first bad/short/
CRC-mismatch frame, then truncate the file there — a torn tail-write is the
expected result of a crash and is NOT an error.
"""

import errno
import io
import os
import struct
import sys
import zlib

_FRAME = struct.Struct("<II")  # crc32, rlen
FRAME_HEADER_SIZE = _FRAME.size  # 8


def _full_fsync(fd):
    """Durable fsync. On macOS plain fsync does not guarantee the data has
    reached the platter; F_FULLFSYNC does. Fall back to os.fsync elsewhere."""
    if sys.platform == "darwin":
        try:
            import fcntl

            fcntl.fcntl(fd, fcntl.F_FULLFSYNC)
            return
        except (AttributeError, OSError):
            pass
    os.fsync(fd)


class WALWriter:
    """Append records to a WAL segment, optionally fsync'ing each one."""

    def __init__(self, path, sync=True):
        self.path = path
        self.sync = sync
        # Open for append; create if missing. Binary.
        self._fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o644)
        self._f = os.fdopen(self._fd, "ab", buffering=0)
        # Set when a failed append may have left bytes beyond this offset. The
        # next append repairs the file before adding anything new, so a bad
        # frame can never hide records written after it.
        self._repair_from = None

    def _write_some(self, data):
        """Issue one write attempt, returning the number of bytes accepted.

        ``FileIO.write`` is allowed to return a short count, but it performs
        the syscall directly. Route raw files through ``os.write`` so callers
        (and fault-injection tests) can observe and handle that contract.
        Custom file-like objects are used as-is.
        """
        if type(self._f) is io.FileIO:
            return os.write(self._fd, data)
        return self._f.write(data)

    def _repair(self):
        """Durably truncate any partial frame left by a failed append."""
        offset = self._repair_from
        if offset is None:
            return
        if os.fstat(self._fd).st_size != offset:
            os.ftruncate(self._fd, offset)
        # Make the rollback durable: later acknowledged frames must never sit
        # behind an unacknowledged torn frame that a crash could restore.
        _full_fsync(self._fd)
        self._repair_from = None

    def append(self, record_bytes):
        """Write one frame. Returns the number of bytes written."""
        crc = zlib.crc32(record_bytes) & 0xFFFFFFFF
        frame = _FRAME.pack(crc, len(record_bytes)) + record_bytes
        # If the previous append failed, clean up its partial bytes first.
        # Failure here propagates: we must not append behind a torn frame.
        self._repair()
        start = os.fstat(self._fd).st_size
        written = 0
        try:
            while written < len(frame):
                remaining = len(frame) - written
                n = self._write_some(frame[written:])
                if not isinstance(n, int) or n <= 0 or n > remaining:
                    raise OSError(
                        errno.EIO,
                        "WAL short write made no progress: %r of %d bytes"
                        % (n, remaining),
                    )
                written += n
            if self.sync:
                self.flush_sync()
        except Exception:
            # Roll back this frame. If rollback itself fails, keep the marker
            # so the next append retries the repair instead of writing behind
            # a torn frame.
            self._repair_from = start
            try:
                self._repair()
            except Exception:
                pass
            raise
        return len(frame)

    def flush_sync(self):
        self._f.flush()
        _full_fsync(self._fd)

    def close(self):
        try:
            self._f.flush()
        finally:
            self._f.close()


class WALReader:
    """Replay a WAL segment, stopping cleanly at a torn/corrupt tail."""

    def __init__(self, path):
        self.path = path

    def __iter__(self):
        """Yield (op, seqno, key, value) for each good frame.

        Stops at the first short/corrupt frame. After iteration,
        ``self.good_offset`` holds the byte offset just past the last good
        frame (== where the file should be truncated).
        """
        from .record import decode

        self.good_offset = 0
        with open(self.path, "rb") as f:
            data = f.read()
        pos = 0
        n = len(data)
        while pos < n:
            if pos + FRAME_HEADER_SIZE > n:
                break  # torn header
            crc, rlen = _FRAME.unpack_from(data, pos)
            body_start = pos + FRAME_HEADER_SIZE
            body_end = body_start + rlen
            if body_end > n:
                break  # torn body
            payload = data[body_start:body_end]
            if (zlib.crc32(payload) & 0xFFFFFFFF) != crc:
                break  # corruption / torn write that happened to be full length
            try:
                op, seqno, key, value, _ = decode(payload, 0)
            except ValueError:
                break
            self.good_offset = body_end
            pos = body_end
            yield op, seqno, key, value

    @staticmethod
    def truncate(path, offset):
        """Truncate a WAL segment to `offset` bytes (drop the torn tail)."""
        fd = os.open(path, os.O_RDWR)
        try:
            os.ftruncate(fd, offset)
            _full_fsync(fd)
        finally:
            os.close(fd)
