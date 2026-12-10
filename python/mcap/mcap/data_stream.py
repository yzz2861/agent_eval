import struct
import zlib
from typing import IO, Optional, Union

from .exceptions import EndOfFile
from .opcode import Opcode

_U8 = struct.Struct("<B")
_U16 = struct.Struct("<H")
_U32 = struct.Struct("<I")
_U64 = struct.Struct("<Q")
_RECORD_PREFIX = struct.Struct("<BQ")

# Skipped records are discarded a block at a time so that a large record never has to
# be resident just to advance past it.
_DISCARD_CHUNK_SIZE = 512


class ReadDataStream:
    def __init__(self, stream: IO[bytes], calculate_crc: bool = False):
        self._count = 0
        self._stream = stream
        try:
            self._start_offset = int(stream.tell())
        except (AttributeError, OSError, TypeError, ValueError):
            # Pipes and other forward-only sources do not have a position to report.
            self._start_offset = 0
        self._crc: Optional[int] = None
        if calculate_crc:
            self._crc = 0

    @property
    def count(self) -> int:
        """Bytes consumed since this stream was created."""
        return self._count

    @property
    def offset(self) -> int:
        """Absolute input position of the next byte to read, when the source can tell."""
        return self._start_offset + self._count

    def read(self, length: int) -> bytes:
        """Reads exactly ``length`` bytes, or raises :class:`EndOfFile`.

        Sources such as pipes and sockets are allowed to return fewer bytes than asked
        for, so a single ``read`` is not enough: short reads are accumulated until the
        request is satisfied. This also means a record that claims to extend past the end
        of the input is reported as truncation even when it is being skipped.
        """
        if length < 0:
            raise ValueError("read length cannot be negative")
        if length == 0:
            return b""

        start = self.offset
        remaining = length
        chunks = []
        while remaining > 0:
            data = self._stream.read(remaining)
            if data is None:
                data = b""
            if not data:
                break
            chunks.append(data)
            got = len(data)
            remaining -= got
            self._count += got
            if self._crc is not None:
                self._crc = zlib.crc32(data, self._crc)
        if remaining != 0:
            raise EndOfFile(
                offset=start,
                requested=length,
                received=length - remaining,
            )
        if len(chunks) == 1:
            return chunks[0]
        return b"".join(chunks)

    def skip(self, length: int) -> None:
        """Consumes and validates ``length`` bytes without retaining them."""
        if length < 0:
            raise ValueError("skip length cannot be negative")
        start = self.offset
        remaining = length
        while remaining > 0:
            data = self._stream.read(min(remaining, _DISCARD_CHUNK_SIZE))
            if data is None:
                data = b""
            if not data:
                raise EndOfFile(
                    offset=start,
                    requested=length,
                    received=length - remaining,
                )
            remaining -= len(data)
            self._count += len(data)
            if self._crc is not None:
                self._crc = zlib.crc32(data, self._crc)

    def checksum(self) -> int:
        if self._crc is not None:
            return self._crc
        else:
            raise RuntimeError("requested checksum where calculate_crc == false")

    def read1(self) -> int:
        return _U8.unpack(self.read(1))[0]

    def read2(self) -> int:
        return _U16.unpack(self.read(2))[0]

    def read4(self) -> int:
        return _U32.unpack(self.read(4))[0]

    def read8(self) -> int:
        return _U64.unpack(self.read(8))[0]

    def read_prefixed_string(self) -> str:
        length = self.read4()
        return str(self.read(length), "utf-8")


class RecordBuilder:
    """Accumulates serialized records in a bytearray: appends are amortized O(1) and
    a record's length is patched in with a slice assignment.
    """

    def __init__(self) -> None:
        self.buffer = bytearray()
        self._record_start_offset = 0

    @property
    def count(self) -> int:
        return len(self.buffer)

    def start_record(self, opcode: Opcode):
        self._record_start_offset = len(self.buffer)
        self.buffer += _RECORD_PREFIX.pack(opcode, 0)  # placeholder size

    def finish_record(self):
        start = self._record_start_offset
        length = len(self.buffer) - start - 9
        self.buffer[start + 1 : start + 9] = _U64.pack(length)

    def end(self) -> bytearray:
        """Hands over the buffer and starts a new one."""
        buf = self.buffer
        self.buffer = bytearray()
        return buf

    def write(self, data: Union[bytes, bytearray, memoryview]):
        self.buffer += data

    def write_prefixed_string(self, value: str):
        bytes = value.encode()
        self.write4(len(bytes))
        self.buffer += bytes

    def write1(self, value: int):
        self.buffer += _U8.pack(value)

    def write2(self, value: int):
        self.buffer += _U16.pack(value)

    def write4(self, value: int):
        self.buffer += _U32.pack(value)

    def write8(self, value: int):
        self.buffer += _U64.pack(value)
