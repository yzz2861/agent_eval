"""Block-bounded byte reader used by the streaming projector."""

from __future__ import annotations

from dataclasses import dataclass
from typing import BinaryIO

DEFAULT_BLOCK_SIZE = 64 * 1024
MAX_BLOCKS_PER_READ = 2


@dataclass
class ReadStats:
    read_calls: int = 0
    bytes_read: int = 0
    max_blocks_per_read: int = 0


class BlockedFile:
    """Binary file wrapper whose low-level reads never span two blocks.

    Every physical read is block aligned and covers one or two blocks. A
    small LRU-ish cache of the most recent aligned span prevents blocks that
    are revisited by record seeks from being read twice.
    """

    def __init__(self, stream: BinaryIO, block_size: int = DEFAULT_BLOCK_SIZE):
        if block_size <= 0:
            msg = "block_size must be positive"
            raise ValueError(msg)
        self._stream = stream
        self.block_size = block_size
        self.stats = ReadStats()
        self._cache_start = -1
        self._cache = b""

    def read_range(self, offset: int, count: int) -> bytes:
        if count <= 0:
            return b""
        max_bytes = MAX_BLOCKS_PER_READ * self.block_size
        if count > max_bytes:
            msg = (
                f"single read of {count} bytes exceeds the two-block limit "
                f"({max_bytes} bytes)"
            )
            raise ValueError(msg)
        first_block = offset // self.block_size
        last_block = (offset + count - 1) // self.block_size
        span = last_block - first_block + 1
        if span > MAX_BLOCKS_PER_READ:
            msg = "read spans more than two blocks"
            raise ValueError(msg)
        aligned_start = first_block * self.block_size
        aligned_end = (last_block + 1) * self.block_size
        cache_valid = (
            self._cache_start == aligned_start
            and len(self._cache) >= aligned_end - aligned_start
        )
        if not cache_valid:
            self._stream.seek(aligned_start)
            raw = self._stream.read(aligned_end - aligned_start)
            self.stats.read_calls += 1
            self.stats.bytes_read += len(raw)
            self.stats.max_blocks_per_read = max(
                self.stats.max_blocks_per_read, span
            )
            self._cache_start = aligned_start
            self._cache = raw
        start_in_block = offset - aligned_start
        return self._cache[start_in_block : start_in_block + count]


class WindowReader:
    """Cursor-based reader over :class:`BlockedFile` with O(block) memory."""

    def __init__(
        self,
        blocked: BlockedFile,
        window_bytes: int | None = None,
    ):
        self._blocked = blocked
        self.block_size = blocked.block_size
        self.window_bytes = window_bytes or (MAX_BLOCKS_PER_READ * self.block_size)
        self._cursor = 0

    @property
    def cursor(self) -> int:
        return self._cursor

    def seek(self, offset: int) -> None:
        if offset < 0:
            msg = "negative seek offset"
            raise ValueError(msg)
        self._cursor = offset

    def read(self, count: int) -> bytes:
        """Read up to ``count`` bytes starting at the current cursor."""
        if count <= 0:
            return b""
        parts: list[bytes] = []
        remaining = count
        while remaining > 0:
            window_end = (
                self._cursor // self.block_size + MAX_BLOCKS_PER_READ
            ) * self.block_size
            chunk_size = min(remaining, self.window_bytes, window_end - self._cursor)
            piece = self._blocked.read_range(self._cursor, chunk_size)
            if not piece:
                break
            parts.append(piece)
            self._cursor += len(piece)
            remaining -= len(piece)
        return b"".join(parts)

    def read_exact(self, count: int) -> tuple[bytes, bool]:
        """Return ``(data, complete)``; ``complete`` is False at truncation."""
        data = self.read(count)
        return data, len(data) == count
