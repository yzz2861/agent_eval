"""Windowed, single-pass streaming of (possibly compressed) block bytes.

A block is not decompressed up front. Instead, compressed bytes are pulled from
the underlying stream only as much as is needed to refill a window of plain
bytes. This keeps the cost of reading the first record independent of the
total block size while still validating the block's sync marker once the whole
block has been consumed.
"""

import zlib
from io import BytesIO, RawIOBase

from .._read_common import SYNC_SIZE


class WindowedBlockStream(RawIOBase):
    """A readable, single-pass view over one avro block.

    Parameters
    ----------
    fo
        Input stream positioned right after the block's size prefix
    compressed_size
        Number of compressed block bytes that follow
    codec
        ``"null"`` or ``"deflate"``
    sync_marker
        The 16-byte marker that must follow the block bytes
    window
        Maximum number of plain bytes buffered at any time
    """

    def __init__(self, fo, compressed_size, codec, sync_marker, window):
        self._fo = fo
        self._remaining = compressed_size
        self._sync_marker = sync_marker
        self._window = window
        self._buffer = bytearray()
        self._compressed = b""
        self._consumed_bytes = bytearray()
        self._finished = False
        self._verified = False
        if codec == "deflate":
            # -15 is the log of the window size; negative indicates "raw"
            # (no zlib headers) decompression. See zlib.h.
            self._decompressor = zlib.decompressobj(-15)
        elif codec == "null":
            self._decompressor = None
        else:
            raise ValueError(f"windowed reading is not available for {codec}")

    def tell_source(self):
        """Position of the underlying stream."""
        tell = getattr(self._fo, "tell", None)
        if tell is None:
            return None
        return tell()

    def readable(self):
        return True

    def _fill(self):
        while len(self._buffer) < self._window and not self._finished:
            if self._decompressor is None:
                if self._remaining == 0:
                    break
                amount = min(self._window, self._remaining)
                chunk = self._fo.read(amount)
                if len(chunk) != amount:
                    raise EOFError(
                        "block ended before the expected number of bytes"
                    )
                self._remaining -= len(chunk)
                self._buffer.extend(chunk)
            else:
                if len(self._buffer) >= self._window:
                    break

                if not self._compressed and self._remaining:
                    amount = min(self._window, self._remaining)
                    compressed = self._fo.read(amount)
                    if len(compressed) != amount:
                        raise EOFError(
                            "block ended before the expected number of bytes"
                        )
                    self._remaining -= len(compressed)
                    self._compressed = compressed

                if self._compressed:
                    room = self._window - len(self._buffer)
                    plain = self._decompressor.decompress(
                        self._compressed, room
                    )
                    self._compressed = self._decompressor.unconsumed_tail
                    self._buffer.extend(plain)
                    if plain:
                        continue
                    if self._compressed:
                        # Output buffer is full; drain it before retrying.
                        break

                if self._remaining:
                    continue

                if self._compressed:
                    # All declared bytes were fed in but the decompressor
                    # still holds input without producing the stream end.
                    raise EOFError("decompressed block is truncated")
                if not self._decompressor.eof:
                    self._buffer.extend(
                        self._decompressor.flush(self._window)
                    )
                if not self._decompressor.eof:
                    raise EOFError("decompressed block is truncated")
                if self._decompressor.unused_data:
                    raise ValueError("unexpected trailing bytes in block")
                break

    def _finish(self):
        if self._verified:
            return
        marker = self._fo.read(SYNC_SIZE)
        if len(marker) != SYNC_SIZE or marker != self._sync_marker:
            raise ValueError("expected sync marker not found")
        self._finished = True
        self._verified = True

    def readinto(self, b):
        chunk = self.read(len(b))
        count = len(chunk)
        b[:count] = chunk
        return count

    def read(self, size=-1, /):
        if size is None or size < 0:
            chunks = []
            while True:
                chunk = self.read(self._window)
                if not chunk:
                    return b"".join(chunks)
                chunks.append(chunk)
        if size == 0:
            return b""
        out = bytearray()
        while len(out) < size:
            if not self._buffer:
                if self._finished:
                    break
                self._fill()
                if not self._buffer:
                    self._finish()
                    if self._finished and not self._buffer:
                        break
            take = min(size - len(out), len(self._buffer))
            out.extend(self._buffer[:take])
            self._consumed_bytes.extend(self._buffer[:take])
            del self._buffer[:take]
        return bytes(out)

    def getvalue(self):
        """Materialize the full plain block (used when re-writing a block)."""
        remaining = self.read()
        if remaining:
            self._consumed_bytes.extend(remaining)
        return bytes(self._consumed_bytes)

    def verify_end(self):
        """Consume any remaining bytes and validate the trailing sync marker."""
        while self.read(self._window):
            pass
        self._finish()


class EagerBlockStream(BytesIO):
    """A plain bytes buffer for codecs without an incremental decoder."""

    def verify_end(self):
        return None

    def tell_source(self):
        return self.tell()

    def reset(self):
        self.seek(0)
