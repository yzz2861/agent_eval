import tempfile

import pcapng.blocks as blocks
from pcapng.constants.block_types import BLK_RESERVED, BLK_RESERVED_CORRUPTED
from pcapng.exceptions import (
    CorruptedFile,
    PcapngLoadError,
    StreamEmpty,
    TruncatedFile,
    annotate_parse_error,
)
from pcapng.structs import (
    MAX_READ_SIZE,
    SECTION_HEADER_MAGIC,
    LazyBytes,
    _stream_can_seek,
    read_int,
    read_section_header,
)


class _RecordStream(object):
    """A bounded view over a block payload.

    The stream never asks the underlying input for more than a fixed number of
    bytes.  Large packet bodies can be skipped and represented by a
    :class:`~pcapng.structs.LazyBytes` object which refers back to the same
    input; no second file handle is opened.
    """

    __slots__ = [
        "_stream",
        "_remaining",
        "_length",
        "_max_read_size",
        "_seekable",
        "_inline_limit",
        "_start_position",
        "_consumed",
    ]

    def __init__(
        self, stream, length, max_read_size=MAX_READ_SIZE, inline_limit=MAX_READ_SIZE
    ):
        self._stream = stream
        self._remaining = length
        self._length = length
        self._max_read_size = max(1, min(int(max_read_size), MAX_READ_SIZE))
        self._seekable = _stream_can_seek(stream)
        if inline_limit is None:
            self._inline_limit = None
        else:
            self._inline_limit = max(0, min(int(inline_limit), MAX_READ_SIZE))
        self._consumed = 0
        try:
            self._start_position = stream.tell()
        except (AttributeError, IOError, OSError, TypeError, ValueError):
            self._start_position = 0

    def tell(self):
        if self._seekable:
            try:
                return self._stream.tell()
            except (AttributeError, IOError, OSError, TypeError, ValueError):
                pass
        return self._start_position + self._consumed

    def read(self, size=-1):
        if size is None or size < 0:
            size = self._remaining
        size = min(size, self._remaining)
        if size == 0:
            return b""

        chunks = []
        total = 0
        while total < size:
            request = min(self._max_read_size, size - total)
            data = self._stream.read(request)
            if not data:
                break
            chunks.append(data)
            total += len(data)

        self._remaining -= total
        self._consumed += total
        if total == 0:
            return b""
        return b"".join(chunks)

    def skip(self, size):
        size = min(max(0, size), self._remaining)
        if size == 0:
            return

        if self._seekable:
            try:
                self._stream.seek(self._stream.tell() + size)
                self._remaining -= size
                self._consumed += size
                return
            except (AttributeError, IOError, OSError, TypeError, ValueError):
                self._seekable = False

        while size > 0:
            request = min(self._max_read_size, size)
            data = self._stream.read(request)
            if not data:
                break
            consumed = min(len(data), size)
            size -= consumed
            self._remaining -= consumed
            self._consumed += consumed

    def skip_padding(self, size):
        self.skip(size)

    def read_lazy(self, size):
        """Consume ``size`` bytes, but return a deferred view for large data."""
        if size > self._remaining:
            raise TruncatedFile(
                "Trying to read {0} bytes, only {1} left in record".format(
                    size, self._remaining
                )
            )

        if self._inline_limit is None or size <= self._inline_limit:
            data = self.read(size)
            if len(data) != size:
                raise TruncatedFile(
                    "Trying to read {0} bytes, only got {1}".format(size, len(data))
                )
            return data

        if self._seekable:
            start = self.tell()
            try:
                self._stream.seek(start + size)
                self._remaining -= size
                self._consumed += size
                return LazyBytes(self._stream, start, size, self._max_read_size)
            except (AttributeError, IOError, OSError, TypeError, ValueError):
                self._seekable = False

        # Non-seekable inputs cannot be revisited after the scanner advances.
        # Spool the body outside Python memory so a caller can still consume it
        # after inspecting the metadata.
        spool = tempfile.SpooledTemporaryFile(max_size=self._max_read_size)
        remaining = size
        while remaining > 0:
            data = self.read(min(self._max_read_size, remaining))
            if not data:
                spool.close()
                raise TruncatedFile(
                    "Trying to read {0} bytes, only got {1}".format(
                        size, size - remaining
                    )
                )
            spool.write(data)
            remaining -= len(data)
        spool.seek(0)
        return LazyBytes(spool, 0, size, self._max_read_size)

    def drain(self):
        self.skip(self._remaining)


def _skip_raw(stream, size, max_read_size, seekable):
    if size <= 0:
        return
    if seekable:
        try:
            stream.seek(stream.tell() + size)
            return
        except (AttributeError, IOError, OSError, TypeError, ValueError):
            pass
    while size > 0:
        request = min(max_read_size, size)
        data = stream.read(request)
        if not data:
            return
        consumed = min(len(data), size)
        size -= consumed


class FileScanner(object):
    """
    pcap-ng file scanner.

    This object can be iterated to get blocks out of a pcap-ng
    stream (a file or file-like object providing a .read() method).

    Records are decoded incrementally.  Their metadata (length, timestamp,
    captured length, etc.) is available without reading a potentially large
    packet body.  Packet bodies larger than ``max_read_size`` are represented
    by a deferred view and are read from the same input when accessed.

    Example usage:

        .. code-block:: python

            from pcapng import FileScanner

            with open('/tmp/mycapture.pcap', 'rb') as fp:
                scanner = FileScanner(fp)
                for block in scanner:
                    print(block.record_length, getattr(block, 'timestamp', None))

    :param stream:
        a file-like object from which to read the data.
        If you need to parse data from some string you have entirely in-memory,
        just wrap it in a :py:class:`io.BytesIO` object.
    :param metadata_only:
        when true, even small packet bodies are left deferred.  The record
        boundary is still checked before the block is returned.
    :param max_read_size:
        maximum number of bytes requested in one underlying read.  Values
        above 32 KiB are capped.
    """

    __slots__ = [
        "stream",
        "current_section",
        "endianness",
        "metadata_only",
        "max_read_size",
        "_inline_payload_limit",
    ]

    def __init__(
        self,
        stream,
        metadata_only=False,
        max_read_size=MAX_READ_SIZE,
        lazy_payload=True,
    ):
        self.stream = stream
        self.current_section = None
        self.endianness = "="
        self.metadata_only = bool(metadata_only)
        self.max_read_size = max(1, min(int(max_read_size), MAX_READ_SIZE))
        if metadata_only:
            self._inline_payload_limit = 0
        elif not lazy_payload:
            self._inline_payload_limit = None
        else:
            self._inline_payload_limit = self.max_read_size

    def __iter__(self):
        while True:
            try:
                yield self._read_next_block()
            except StreamEmpty:
                return

    def iter_blocks(self):
        return iter(self)

    def iter_records(self):
        return iter(self)

    def read_next_block(self):
        """Return the next record, allowing a caller to continue after an
        annotated boundary error (the scanner has already advanced to the next
        header).  Raises ``StopIteration`` at end of input.
        """
        try:
            return self._read_next_block()
        except StreamEmpty:
            raise StopIteration

    next_record = read_next_block
    read_record = read_next_block

    def _tell(self):
        try:
            return self.stream.tell()
        except (AttributeError, IOError, OSError, TypeError, ValueError):
            return None

    def _read_next_block(self):
        record_start = self._tell()
        block_type = self._read_int(32, False)

        if block_type == SECTION_HEADER_MAGIC:
            block = self._read_section_header(record_start)
            self.current_section = block
            self.endianness = block.endianness
            return block

        if self.current_section is None:
            raise ValueError("File not starting with a proper section header")

        return self._read_block(block_type, record_start)

    def _read_section_header(self, record_start):
        """
        Section information headers are special blocks in that they
        modify the state of the FileScanner instance (to change current
        section / endianness)
        """

        section_info = read_section_header(self.stream)
        self.endianness = section_info["endianness"]  # todo: use property?

        # todo: make this use the standard schema facilities as well!
        block = blocks.SectionHeader(
            raw=section_info["data"], endianness=section_info["endianness"]
        )
        block._record_start = record_start
        block._record_length = section_info.get("block_length")
        block._payload_length = section_info.get("payload_length")
        block._record_end = self._tell()
        block._fields_read = True
        block._boundary_confirmed = True
        return block

    def _read_block(self, block_type, record_start):
        """Read one record without materialising its body."""
        block_length = self._read_int(32, False)
        if block_length < 12:
            raise CorruptedFile("Invalid block length: {0}".format(block_length))

        payload_length = block_length - 12
        payload = _RecordStream(
            self.stream,
            payload_length,
            max_read_size=self.max_read_size,
            inline_limit=self._inline_payload_limit,
        )

        try:
            block = self._decode_block(block_type, payload)
        except PcapngLoadError as error:
            annotate_parse_error(error, fields=getattr(error, "fields", None))
            raise

        block._record_start = record_start
        block._record_length = block_length
        block._payload_length = payload_length
        block._fields_read = True

        try:
            payload.drain()
            outer_padding = (4 - (payload_length % 4)) % 4
            _skip_raw(
                self.stream,
                outer_padding,
                self.max_read_size,
                payload._seekable,
            )
            try:
                block_length2 = read_int(
                    self.stream, 32, signed=False, endianness=self.endianness
                )
            except StreamEmpty:
                raise TruncatedFile(
                    "Stream ended before block trailer (expected {0})".format(
                        block_length
                    )
                )
        except PcapngLoadError as error:
            annotate_parse_error(error, block=block)
            raise

        if block_length != block_length2:
            error = CorruptedFile(
                "Mismatching block lengths: {0} and {1}".format(
                    block_length, block_length2
                )
            )
            annotate_parse_error(error, block=block)
            raise error

        block._record_end = self._tell()
        block._boundary_confirmed = True
        return block

    def _decode_block(self, block_type, payload):
        if block_type in blocks.KNOWN_BLOCKS:
            return self.current_section.new_member(
                blocks.KNOWN_BLOCKS[block_type], raw=payload
            )

        if block_type == BLK_RESERVED:
            raise CorruptedFile(
                "Block type 0x{0:08X} is reserved and should not be used "
                "in capture files!".format(block_type)
            )

        for low, high in BLK_RESERVED_CORRUPTED:
            if low <= block_type <= high:
                raise CorruptedFile(
                    "Block type 0x{0:08X} is reserved to detect a corrupted "
                    "file".format(block_type)
                )

        data = payload.read_lazy(payload._remaining)
        return blocks.UnknownBlock(block_type, data)

    def _read_int(self, size, signed=False):
        """
        Read an integer from the stream, using current endianness
        """
        return read_int(self.stream, size, signed=signed, endianness=self.endianness)
