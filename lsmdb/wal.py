"""Write-ahead log.

A WAL segment is a sequence of frames:

    crc32:   4 bytes   (over the record payload that follows)
    rlen:    4 bytes   (length of record payload)
    record:  rlen bytes (a logical record from record.py)

Append-only. On recovery we read frames until EOF or the first bad/short/
CRC-mismatch frame, then truncate the file there — a torn tail-write is the
expected result of a crash and is NOT an error.
"""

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
        self._durable_offset = os.fstat(self._fd).st_size
        self._queued_offset = self._durable_offset

    def _write_frame(self, record_bytes):
        crc = zlib.crc32(record_bytes) & 0xFFFFFFFF
        frame = _FRAME.pack(crc, len(record_bytes)) + record_bytes
        self._f.write(frame)
        self._queued_offset += len(frame)
        return len(frame)

    def append(self, record_bytes):
        """Write one frame. Returns the number of bytes written."""
        written = self._write_frame(record_bytes)
        if self.sync:
            try:
                self.flush_sync()
            except Exception:
                self.rollback_unsynced()
                raise
        return written

    def append_many(self, record_bytes_list, sync=None):
        """Append multiple frames and perform at most one fsync for the batch."""
        do_sync = self.sync if sync is None else sync
        total = 0
        try:
            for record_bytes in record_bytes_list:
                total += self._write_frame(record_bytes)
            if do_sync:
                self.flush_sync()
        except Exception:
            try:
                self.rollback_unsynced()
            except Exception:
                self.sync = False
                raise
            raise
        return total

    def rollback_unsynced(self):
        """Remove bytes written after the last confirmed durable offset."""
        if self._queued_offset <= self._durable_offset:
            return
        self._f.flush()
        os.ftruncate(self._fd, self._durable_offset)
        self._queued_offset = self._durable_offset

    def flush_sync(self):
        self._f.flush()
        _full_fsync(self._f.fileno())
        self._durable_offset = os.fstat(self._fd).st_size
        self._queued_offset = self._durable_offset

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
