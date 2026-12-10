import struct
import zlib
from io import BufferedReader, BytesIO, RawIOBase
from typing import IO, Iterable, Iterator, List, Optional, Tuple, Union

try:
    import lz4.frame as lz4
except ImportError:
    lz4 = None

try:
    import zstandard
except ImportError:
    zstandard = None

from .data_stream import ReadDataStream
from .exceptions import (
    EndOfFile,
    InvalidMagic,
    McapError,
    RecordLengthLimitExceeded,
    UnsupportedCompressionError,
)
from .opcode import Opcode
from .records import (
    MESSAGE_FIELDS,
    MESSAGE_FIELDS_SIZE,
    Attachment,
    AttachmentIndex,
    Channel,
    Chunk,
    ChunkIndex,
    DataEnd,
    Footer,
    Header,
    McapRecord,
    Message,
    MessageIndex,
    Metadata,
    MetadataIndex,
    Schema,
    Statistics,
    SummaryOffset,
)

MAGIC_SIZE = 8

# Opcode and record length. Every record starts with this prefix.
_RECORD_PREFIX = struct.Struct("<BQ")
_RECORD_PREFIX_SIZE = _RECORD_PREFIX.size
# Plain ints: Enum.__eq__ is too slow for a per-record comparison.
_OPCODE_CHANNEL = int(Opcode.CHANNEL)
_OPCODE_MESSAGE = int(Opcode.MESSAGE)
_OPCODE_SCHEMA = int(Opcode.SCHEMA)


class CRCValidationError(ValueError):
    def __init__(self, expected: int, actual: int, record: McapRecord):
        self.expected = expected
        self.actual = actual
        self.record = record

    def __str__(self):
        return (
            f"crc validation failed in {type(self.record).__name__}, "
            f"expected: {self.expected}, calculated: {self.actual}"
        )


def breakup_chunk(chunk: Chunk, validate_crc: bool = False) -> List[McapRecord]:
    """Parses the records inside a chunk."""
    return _parse_chunk_records(_get_chunk_data(chunk, validate_crc=validate_crc))


def _parse_chunk_records(data: bytes) -> List[McapRecord]:
    """Parses a chunk's decompressed contents into a list."""
    return list(_iter_chunk_records(data))


def _iter_chunk_records(data: bytes) -> Iterator[McapRecord]:
    """Parses a chunk's decompressed contents one record at a time."""
    prefix_unpack = _RECORD_PREFIX.unpack_from
    fields_unpack = MESSAGE_FIELDS.unpack_from
    pos = 0
    end = len(data)
    while pos < end:
        if end - pos < _RECORD_PREFIX_SIZE:
            raise EndOfFile()
        opcode, length = prefix_unpack(data, pos)
        pos += _RECORD_PREFIX_SIZE
        record_end = pos + length
        if record_end > end:
            raise EndOfFile()
        if opcode == _OPCODE_MESSAGE:
            channel_id, sequence, log_time, publish_time = fields_unpack(data, pos)
            yield Message(
                channel_id,
                log_time,
                data[pos + MESSAGE_FIELDS_SIZE : record_end],
                publish_time,
                sequence,
            )
        elif opcode == _OPCODE_CHANNEL:
            yield Channel.read(ReadDataStream(BytesIO(data[pos:record_end])))
        elif opcode == _OPCODE_SCHEMA:
            yield Schema.read(ReadDataStream(BytesIO(data[pos:record_end])))
        # Unknown chunk record types are skipped.
        pos = record_end


def _get_chunk_data(chunk: Chunk, validate_crc: bool = False) -> bytes:
    """Returns the decompressed contents of a chunk, validating the CRC if requested."""
    if chunk.compression == "zstd":
        if zstandard is None:
            raise UnsupportedCompressionError("zstandard")
        data: bytes = zstandard.decompress(chunk.data, chunk.uncompressed_size)
    elif chunk.compression == "lz4":
        if lz4 is None:
            raise UnsupportedCompressionError("lz4")
        data: bytes = lz4.decompress(chunk.data)  # type: ignore
    else:
        data = chunk.data

    if validate_crc and chunk.uncompressed_crc != 0:
        calculated_crc = zlib.crc32(data)
        if calculated_crc != chunk.uncompressed_crc:
            raise CRCValidationError(
                expected=chunk.uncompressed_crc,
                actual=calculated_crc,
                record=chunk,
            )
    return data


def get_chunk_data_stream(
    chunk: Chunk, validate_crc: bool = False
) -> Tuple[ReadDataStream, int]:
    data = _get_chunk_data(chunk, validate_crc=validate_crc)
    return ReadDataStream(BytesIO(data)), len(data)


def read_magic(stream: ReadDataStream) -> bool:
    magic = struct.unpack("<8B", stream.read(MAGIC_SIZE))
    if magic != (137, 77, 67, 65, 80, 48, 13, 10):
        raise InvalidMagic(magic)
    return True


class StreamReader:
    """
    Reads MCAP data sequentially from an input stream.

    :param input: a file-like object for reading the source data from.
    :param skip_magic: if ``True``, will not expect MCAP magic at start or end of stream.
    :param emit_chunks: if ``True``, will return Chunk records directly and do not parse out the
        records inside.
    :param validate_crcs: if ``True``, will validate chunk and data section CRC values.
    :param record_size_limit: An upper bound to the size of MCAP records that this reader will
        attempt to load in bytes, defaulting to 4 GiB. If this reader encounters a record with a
        greater length, it will throw an :py:class:`~mcap.exceptions.RecordLengthLimitExceeded`
        error.  Setting to ``None`` removes the limit, but can allow corrupted MCAP files to trigger
        a `MemoryError` exception.
    """

    def __init__(
        self,
        input: Union[str, BytesIO, RawIOBase, BufferedReader, IO[bytes]],
        skip_magic: bool = False,
        emit_chunks: bool = False,
        validate_crcs: bool = False,
        record_size_limit: Optional[int] = (4 * 2**30),  # 4 Gib
    ):
        """
        input: The input stream from which to read records.
        """
        if isinstance(input, str):
            self._stream = ReadDataStream(
                open(input, "rb"), calculate_crc=validate_crcs
            )
        else:
            self._stream = ReadDataStream(input, calculate_crc=validate_crcs)
        self._footer: Optional[Footer] = None
        self._skip_magic: bool = skip_magic
        self._emit_chunks: bool = emit_chunks
        self._validate_crcs: bool = validate_crcs
        self._calculated_data_section_crc = None
        self._record_size_limit = record_size_limit
        self._last_record_start_offset = self._stream.offset
        self._last_record_offset = self._stream.offset
        self._records_iter: Optional[Iterator[McapRecord]] = None
        self._skip_opcodes: Optional[set] = None

    def set_skip_opcodes(self, opcodes: Optional[Iterable[int]]) -> None:
        """Selects record types whose bodies may be discarded without parsing.

        The header, footer, and data-end records are always parsed: the header is the
        archive identity, the footer ends the stream, and the data-end record carries the
        data-section checksum. Skipped bodies are still read to their declared end, so
        truncation remains an error.
        """
        if opcodes is None:
            self._skip_opcodes = None
            return
        skipped = {int(opcode) for opcode in opcodes}
        skipped.discard(int(Opcode.HEADER))
        skipped.discard(int(Opcode.FOOTER))
        skipped.discard(int(Opcode.DATA_END))
        self._skip_opcodes = skipped

    @property
    def offset(self) -> int:
        """Absolute position of the next byte to read from the input."""
        return self._stream.offset

    @property
    def last_record_offset(self) -> int:
        """Absolute position immediately after the last record that was delivered."""
        return self._last_record_offset

    @property
    def last_record_end(self) -> int:
        """Alias for :attr:`last_record_offset`."""
        return self._last_record_offset

    @property
    def last_record_start_offset(self) -> int:
        """Absolute position where the last delivered record began."""
        return self._last_record_start_offset

    @property
    def records(self) -> Iterator[McapRecord]:
        """
        Returns records encountered in the MCAP in order.

        The iterator is created once and then reused, so stopping after a record and
        asking for the next one does not re-read or re-parse anything already consumed.
        """
        if self._records_iter is None:
            self._records_iter = self._iter_records()
        return self._records_iter

    def read_record(self) -> Optional[McapRecord]:
        """Returns the next record, or ``None`` at the end of the input."""
        try:
            return next(self.records)
        except StopIteration:
            return None

    def skip_record(self) -> bool:
        """Reads and discards one record, returning whether one was available."""
        try:
            next(self.records)
            return True
        except StopIteration:
            return False

    def _annotate_end_of_file(self, error: EndOfFile, record_start: int) -> None:
        if error.offset is None:
            error.offset = record_start
        if error.last_record_offset is None:
            error.last_record_offset = self._last_record_offset
        if error.record_start_offset is None:
            error.record_start_offset = record_start

    def _iter_records(self) -> Iterator[McapRecord]:
        if not self._skip_magic:
            try:
                read_magic(self._stream)
            except EndOfFile as error:
                self._annotate_end_of_file(error, self._last_record_offset)
                raise

        checksum_before_read: int = 0

        while self._footer is None:
            # Can't validate the data_end crc if we skip magic.
            if self._validate_crcs and not self._skip_magic:
                checksum_before_read = self._stream.checksum()
            record_start = self._stream.offset
            try:
                opcode, length = _RECORD_PREFIX.unpack(
                    self._stream.read(_RECORD_PREFIX_SIZE)
                )
                if self._skip_opcodes is not None and opcode in self._skip_opcodes:
                    self._stream.skip(length)
                    continue
                if (
                    self._record_size_limit is not None
                    and length > self._record_size_limit
                ):
                    raise RecordLengthLimitExceeded(
                        opcode, length, self._record_size_limit
                    )
                count = self._stream.count
                record = self._read_record(opcode, length)
                padding = length - (self._stream.count - count)
                if padding < 0:
                    raise McapError(
                        f"record at offset {record_start} is longer than its declared "
                        f"length {length}"
                    )
                if padding > 0:
                    self._stream.read(padding)
            except EndOfFile as error:
                self._annotate_end_of_file(error, record_start)
                raise
            if (
                self._validate_crcs
                and not self._skip_magic
                and isinstance(record, DataEnd)
                and record.data_section_crc != 0
                and record.data_section_crc != checksum_before_read
            ):
                raise CRCValidationError(
                    expected=record.data_section_crc,
                    actual=checksum_before_read,
                    record=record,
                )
            if isinstance(record, Chunk) and not self._emit_chunks:
                chunk_data = _get_chunk_data(
                    record, validate_crc=self._validate_crcs
                )
                delivered = False
                try:
                    for chunk_record in _iter_chunk_records(chunk_data):
                        if not delivered:
                            delivered = True
                            self._last_record_start_offset = record_start
                            self._last_record_offset = self._stream.offset
                        yield chunk_record
                except EndOfFile as error:
                    self._annotate_end_of_file(error, record_start)
                    raise
            elif record:
                self._last_record_start_offset = record_start
                self._last_record_offset = self._stream.offset
                yield record
            if isinstance(record, Footer):
                self._footer = record
                magic_start = self._stream.offset
                try:
                    read_magic(self._stream)
                except EndOfFile as error:
                    self._annotate_end_of_file(error, magic_start)
                    raise

    def _read_record(self, opcode: int, length: int) -> Optional[McapRecord]:
        # Messages first: in an unchunked file they are almost every record.
        if opcode == _OPCODE_MESSAGE:
            body = self._stream.read(length)
            if len(body) < MESSAGE_FIELDS_SIZE:
                raise EndOfFile()
            channel_id, sequence, log_time, publish_time = MESSAGE_FIELDS.unpack_from(
                body
            )
            return Message(
                channel_id, log_time, body[MESSAGE_FIELDS_SIZE:], publish_time, sequence
            )
        if opcode == Opcode.ATTACHMENT:
            return Attachment.read(self._stream)
        if opcode == Opcode.ATTACHMENT_INDEX:
            return AttachmentIndex.read(self._stream)
        if opcode == Opcode.CHANNEL:
            return Channel.read(self._stream)
        if opcode == Opcode.CHUNK:
            return Chunk.read(self._stream)
        if opcode == Opcode.CHUNK_INDEX:
            return ChunkIndex.read(self._stream)
        if opcode == Opcode.DATA_END:
            return DataEnd.read(self._stream)
        if opcode == Opcode.FOOTER:
            return Footer.read(self._stream)
        if opcode == Opcode.HEADER:
            return Header.read(self._stream)
        if opcode == Opcode.MESSAGE_INDEX:
            return MessageIndex.read(self._stream)
        if opcode == Opcode.METADATA:
            return Metadata.read(self._stream)
        if opcode == Opcode.METADATA_INDEX:
            return MetadataIndex.read(self._stream)
        if opcode == Opcode.SCHEMA:
            return Schema.read(self._stream)
        if opcode == Opcode.STATISTICS:
            return Statistics.read(self._stream)
        if opcode == Opcode.SUMMARY_OFFSET:
            return SummaryOffset.read(self._stream)

        # Skip unknown record types without retaining their payload.
        self._stream.skip(length)


__all__ = ["StreamReader"]
