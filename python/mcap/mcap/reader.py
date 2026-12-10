"""High-level classes for reading content out of MCAP data sources."""

import io
import warnings
from abc import ABC, abstractmethod
from typing import (
    IO,
    Any,
    Callable,
    Dict,
    Iterable,
    Iterator,
    List,
    NamedTuple,
    Optional,
    Tuple,
    Union,
)

from ._message_queue import KeyedMessage, LogTimeOrderQueue
from .data_stream import ReadDataStream, RecordBuilder
from .decoder import DecoderFactory
from .exceptions import DecoderNotFoundError, EndOfFile, McapError
from .opcode import Opcode
from .records import (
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
from .stream_reader import (
    _RECORD_PREFIX,
    _RECORD_PREFIX_SIZE,
    MAGIC_SIZE,
    StreamReader,
    _get_chunk_data,
    _parse_chunk_records,
    read_magic,
)
from .summary import Summary


def _resolve_time_range(
    start_time: Optional[int],
    end_time: Optional[int],
    starting_at: Optional[int],
    starting_after: Optional[int],
    ending_at: Optional[int],
    ending_before: Optional[int],
) -> Tuple[Optional[int], Optional[int]]:
    """Resolve the explicit and deprecated time bounds to an inclusive-start /
    exclusive-end pair, warning on deprecated names and rejecting conflicting bounds
    and crossed ranges. A start bound past every possible end bound (for example
    ``starting_after`` at the maximum timestamp) is an empty query, not an error,
    unless an end bound is also given below it.
    """
    if start_time is not None:
        warnings.warn(
            "start_time is deprecated; use starting_at (inclusive) or starting_after"
            " (exclusive) instead",
            DeprecationWarning,
            stacklevel=3,
        )
    if end_time is not None:
        warnings.warn(
            "end_time is deprecated; use ending_before (exclusive) or ending_at"
            " (inclusive) instead",
            DeprecationWarning,
            stacklevel=3,
        )
    if (
        sum(bound is not None for bound in (start_time, starting_at, starting_after))
        > 1
    ):
        raise ValueError(
            "provide at most one of start_time, starting_at, starting_after"
        )
    if sum(bound is not None for bound in (end_time, ending_at, ending_before)) > 1:
        raise ValueError("provide at most one of end_time, ending_at, ending_before")
    start = starting_at if starting_at is not None else start_time
    if starting_after is not None:
        start = starting_after + 1
    end = ending_before if ending_before is not None else end_time
    if ending_at is not None:
        end = ending_at + 1
    if start is not None and end is not None and start > end:
        raise ValueError("end time cannot come before start time")
    return start, end


def _get_record_size(record: McapRecord):
    """utility for counting the number of bytes a given record occupies in an MCAP."""
    rb = RecordBuilder()
    record.write(rb)
    return rb.count


FOOTER_SIZE = _get_record_size(Footer(0, 0, 0))


def _read_summary_from_stream_reader(stream_reader: StreamReader) -> Optional[Summary]:
    """read summary records from an MCAP stream reader, collecting them into a Summary."""
    summary = Summary()
    records = getattr(stream_reader, "records", stream_reader)
    for record in records:
        if isinstance(record, Statistics):
            summary.statistics = record
        elif isinstance(record, Schema):
            summary.schemas[record.id] = record
        elif isinstance(record, Channel):
            summary.channels[record.id] = record
        elif isinstance(record, AttachmentIndex):
            summary.attachment_indexes.append(record)
        elif isinstance(record, ChunkIndex):
            summary.chunk_indexes.append(record)
        elif isinstance(record, MetadataIndex):
            summary.metadata_indexes.append(record)
        elif isinstance(record, Footer):
            # There is no summary!
            if record.summary_start == 0:
                return None
            else:
                return summary
    return summary


_RECORD_OPCODES = {
    Header: Opcode.HEADER,
    Footer: Opcode.FOOTER,
    Schema: Opcode.SCHEMA,
    Channel: Opcode.CHANNEL,
    Message: Opcode.MESSAGE,
    Chunk: Opcode.CHUNK,
    MessageIndex: Opcode.MESSAGE_INDEX,
    ChunkIndex: Opcode.CHUNK_INDEX,
    Attachment: Opcode.ATTACHMENT,
    AttachmentIndex: Opcode.ATTACHMENT_INDEX,
    Statistics: Opcode.STATISTICS,
    Metadata: Opcode.METADATA,
    MetadataIndex: Opcode.METADATA_INDEX,
    SummaryOffset: Opcode.SUMMARY_OFFSET,
    DataEnd: Opcode.DATA_END,
}


def _record_matches(record: McapRecord, selector: Any) -> bool:
    """Returns whether a record matches a type, opcode, collection, or predicate."""
    if selector is None:
        return True
    if callable(selector) and not isinstance(selector, type):
        return bool(selector(record))
    if isinstance(selector, (type, Opcode, int)):
        choices = (selector,)
    else:
        choices = selector
    record_opcode = _RECORD_OPCODES.get(type(record))
    for choice in choices:
        if isinstance(choice, type):
            if isinstance(record, choice):
                return True
        elif isinstance(choice, Opcode):
            if record_opcode == choice:
                return True
        elif isinstance(choice, int):
            if record_opcode is not None and int(record_opcode) == choice:
                return True
        elif callable(choice) and choice(record):
            return True
    return False


def _materialize_selector(selector: Any) -> Any:
    """Consumes a one-shot selector once so selecting and filtering see the same values."""
    if selector is None or isinstance(selector, (type, Opcode, int)):
        return selector
    if callable(selector) and not isinstance(selector, type):
        return selector
    if isinstance(selector, (list, tuple, set, frozenset)):
        return selector
    try:
        return tuple(selector)
    except TypeError:
        return selector


def _selector_opcodes(selector: Any) -> Optional[set]:
    """Maps a pure type/opcode selector to opcodes, or returns None when it cannot."""
    if selector is None:
        return None
    if callable(selector) and not isinstance(selector, type):
        return None
    if isinstance(selector, (type, Opcode, int)):
        choices = (selector,)
    else:
        try:
            choices = tuple(selector)
        except TypeError:
            return None
    opcodes = set()
    for choice in choices:
        if isinstance(choice, type):
            opcode = _RECORD_OPCODES.get(choice)
            if opcode is None:
                return None
            opcodes.add(int(opcode))
        elif isinstance(choice, Opcode):
            opcodes.add(int(choice))
        elif isinstance(choice, int):
            opcodes.add(choice)
        else:
            return None
    return opcodes


def _skip_opcodes_for(record_types: Any, skip_types: Any) -> Optional[set]:
    """Chooses opcodes whose bodies can be discarded for a record-type filter."""
    skipped = _selector_opcodes(skip_types)
    if skipped is None:
        skipped = set()
    selected = _selector_opcodes(record_types)
    if selected is not None:
        keep = set(selected)
        keep.update((int(Opcode.HEADER), int(Opcode.FOOTER), int(Opcode.DATA_END)))
        # Chunks contain message, schema, and channel records, so they cannot be
        # discarded when one of those inner types is wanted.
        if selected.intersection(
            (int(Opcode.MESSAGE), int(Opcode.SCHEMA), int(Opcode.CHANNEL))
        ):
            keep.add(int(Opcode.CHUNK))
        skipped.update({int(opcode) for opcode in Opcode} - keep)
    return skipped or None


def _chunks_matching_topics(
    summary: Summary,
    topics: Optional[Iterable[str]],
    starting_at: Optional[float],
    ending_before: Optional[float],
) -> List[ChunkIndex]:
    """returns candidate ChunkIndex records that may include messages of the given topics.

    :param summary: the summary of this MCAP.
    :param topics: topics to match. If None, all chunk indices in the summary are returned.
    :param starting_at: if not None, messages from before this unix timestamp are not included.
    :param ending_before: if not None, messages at or after this unix timestamp are not included.
    """
    out: List[ChunkIndex] = []
    for chunk_index in summary.chunk_indexes:
        if starting_at is not None and chunk_index.message_end_time < starting_at:
            continue
        if (
            ending_before is not None
            and chunk_index.message_start_time >= ending_before
        ):
            continue
        if topics is None:
            out.append(chunk_index)
            continue
        if len(chunk_index.message_index_offsets) == 0:
            # Without message indexes, topic membership is unknown until the chunk is scanned.
            out.append(chunk_index)
            continue
        for channel_id in chunk_index.message_index_offsets.keys():
            if summary.channels[channel_id].topic in topics:
                out.append(chunk_index)
                break
    return out


class DecodedMessageTuple(NamedTuple):
    """Yielded from every iteration of :py:meth:`~mcap.reader.McapReader.iter_decoded_messages`."""

    schema: Optional[Schema]
    channel: Channel
    message: Message
    decoded_message: Any


class McapReader(ABC):
    """Reads data out of an MCAP file, using the summary section where available to efficiently
    read only the parts of the file that are needed.

    :param decoder_factories: An iterable of :py:class:`~mcap.decoder.DecoderFactory`
        instances which can provide decoding functionality to
        :py:meth:`~mcap.reader.McapReader.iter_decoded_messages`.
    """

    def __init__(
        self,
        decoder_factories: Iterable[DecoderFactory] = (),
    ):
        self._decoder_factories = decoder_factories
        self._decoders: dict[int, Callable[[bytes], Any]] = {}

    @abstractmethod
    def iter_messages(
        self,
        topics: Union[Iterable[str], str, None] = None,
        start_time: Optional[int] = None,
        end_time: Optional[int] = None,
        log_time_order: bool = True,
        reverse: bool = False,
        *,
        starting_at: Optional[int] = None,
        starting_after: Optional[int] = None,
        ending_at: Optional[int] = None,
        ending_before: Optional[int] = None,
    ) -> Iterator[Tuple[Optional[Schema], Channel, Message]]:
        """iterates through the messages in an MCAP.

        :param topics: if not None, only messages from these topics will be returned.
        :param start_time: deprecated alias for ``starting_at``; use ``starting_at`` or
            ``starting_after`` instead.
        :param end_time: deprecated alias for ``ending_before``; use ``ending_before`` or
            ``ending_at`` instead.
        :param log_time_order: if True, messages will be yielded in ascending log time order. If
            False, messages will be yielded in the order they appear in the MCAP file.
        :param reverse: if both ``log_time_order`` and ``reverse`` are True, messages will be
            yielded in descending log time order.
        :param starting_at: an integer nanosecond timestamp. if provided, messages logged before
            this timestamp are not included (inclusive lower bound).
        :param starting_after: an integer nanosecond timestamp. if provided, messages logged at or
            before this timestamp are not included (exclusive lower bound).
        :param ending_at: an integer nanosecond timestamp. if provided, messages logged after this
            timestamp are not included (inclusive upper bound).
        :param ending_before: an integer nanosecond timestamp. if provided, messages logged at or
            after this timestamp are not included (exclusive upper bound).

        At most one lower bound (``start_time``, ``starting_at``, ``starting_after``) and one upper
        bound (``end_time``, ``ending_at``, ``ending_before``) may be provided. The bounds
        resolve to a half-open range ``[start, end)``. ``start > end`` raises ``ValueError``;
        ``start == end`` is a valid empty range.
        """
        raise NotImplementedError()

    def iter_decoded_messages(
        self,
        topics: Union[Iterable[str], str, None] = None,
        start_time: Optional[int] = None,
        end_time: Optional[int] = None,
        log_time_order: bool = True,
        reverse: bool = False,
        *,
        starting_at: Optional[int] = None,
        starting_after: Optional[int] = None,
        ending_at: Optional[int] = None,
        ending_before: Optional[int] = None,
    ) -> Iterator[DecodedMessageTuple]:
        """iterates through messages in an MCAP, decoding their contents.

        Accepts the same arguments as :py:meth:`iter_messages`.
        """
        # Resolve the bounds here rather than in iter_messages so that a deprecation
        # warning is attributed to the caller of this generator, not to the loop below.
        starting_at, ending_before = _resolve_time_range(
            start_time, end_time, starting_at, starting_after, ending_at, ending_before
        )
        message_iterator = self.iter_messages(
            topics,
            log_time_order=log_time_order,
            reverse=reverse,
            starting_at=starting_at,
            ending_before=ending_before,
        )

        def decoded_message(
            schema: Optional[Schema], channel: Channel, message: Message
        ) -> Any:
            decoder = self._decoders.get(message.channel_id)
            if decoder is not None:
                return decoder(message.data)
            for factory in self._decoder_factories:
                decoder = factory.decoder_for(channel.message_encoding, schema)
                if decoder is not None:
                    self._decoders[message.channel_id] = decoder
                    return decoder(message.data)

            raise DecoderNotFoundError(
                f"no decoder factory supplied for message encoding {channel.message_encoding}, "
                f"schema {schema}"
            )

        for schema, channel, message in message_iterator:
            yield DecodedMessageTuple(
                schema, channel, message, decoded_message(schema, channel, message)
            )

    @abstractmethod
    def get_header(self) -> Header:
        """Reads the Header records from the beginning of the MCAP file."""
        raise NotImplementedError()

    @abstractmethod
    def get_summary(self) -> Optional[Summary]:
        """Reads the (optional) summary section from the MCAP file."""
        raise NotImplementedError()

    def iter_records(
        self,
        record_types: Any = None,
        *,
        skip_types: Any = None,
        types: Any = None,
        skip: Any = None,
    ) -> Iterator[McapRecord]:
        """Iterates through records in file order, including records inside chunks.

        This is the single-pass entry point for sources that can only be read once. A
        caller can take the Header first with :meth:`get_header`, then use this iterator
        to consume messages, metadata, attachments, and the other record types in the
        order they appear in the file.

        :param record_types: an optional type, opcode, collection of either, or predicate
            selecting which records to yield. Records that do not match are still read and
            validated, then skipped.
        :param skip_types: like ``record_types``, but records matching it are skipped.
        """
        raise NotImplementedError()

    def iter_all_records(
        self,
        record_types: Any = None,
        *,
        skip_types: Any = None,
        types: Any = None,
        skip: Any = None,
    ) -> Iterator[McapRecord]:
        """Alias for :meth:`iter_records`."""
        return self.iter_records(
            record_types,
            skip_types=skip_types,
            types=types,
            skip=skip,
        )

    @abstractmethod
    def iter_attachments(self) -> Iterator[Attachment]:
        """Iterates through attachment records in the MCAP."""
        raise NotImplementedError()

    @abstractmethod
    def iter_metadata(self) -> Iterator[Metadata]:
        """Iterates through metadata records in the MCAP."""
        raise NotImplementedError()


def make_reader(
    stream: IO[bytes],
    validate_crcs: bool = False,
    decoder_factories: Iterable[DecoderFactory] = (),
) -> McapReader:
    """constructs the appropriate McapReader implementation for this data source."""
    if stream.seekable():
        return SeekingReader(
            stream, validate_crcs=validate_crcs, decoder_factories=decoder_factories
        )
    return NonSeekingReader(
        stream, validate_crcs=validate_crcs, decoder_factories=decoder_factories
    )


class SeekingReader(McapReader):
    """an McapReader for reading out of seekable data sources.

    :param stream: a file-like object for reading the source data from.
    :param validate_crcs: if ``True``, will validate Chunk CRCs for any chunks read. This class
        does not validate the data section CRC in the DataEnd record because it is designed not to
        read the entire data section when reading messages. To read messages while validating the
        data section CRC, use :py:class:`NonSeekingReader`.
    :param decoder_factories: An iterable of :py:class:`~mcap.decoder.DecoderFactory`
        instances which can provide decoding functionality to
        :py:meth:`~mcap.reader.McapReader.iter_decoded_messages`.
    :param record_size_limit: An upper bound to the size of MCAP records that this reader will
        attempt to load in bytes, defaulting to 4 GiB. If this reader encounters a record with a
        greater length, it will throw an :py:class:`~mcap.exceptions.RecordLengthLimitExceeded`
        error.  Setting to ``None`` removes the limit, but can allow corrupted MCAP files to trigger
        a `MemoryError` exception.
    """

    def __init__(
        self,
        stream: IO[bytes],
        validate_crcs: bool = False,
        decoder_factories: Iterable[DecoderFactory] = (),
        record_size_limit: Optional[int] = 4 * 2**30,
    ):
        super().__init__(decoder_factories=decoder_factories)
        read_magic(ReadDataStream(stream, calculate_crc=False))
        self._stream = stream
        self._validate_crcs = validate_crcs
        self._summary: Optional[Summary] = None
        self._record_size_limit = record_size_limit
        self._records_iter: Optional[Iterator[McapRecord]] = None
        self._last_stream_reader: Optional[StreamReader] = None

    @property
    def offset(self) -> int:
        """Position of the underlying seekable source, if it has one."""
        if self._last_stream_reader is not None:
            return self._last_stream_reader.offset
        try:
            return int(self._stream.tell())
        except (AttributeError, OSError, TypeError, ValueError):
            return 0

    @property
    def last_record_offset(self) -> int:
        """Position immediately after the last record delivered by ``iter_records``."""
        if self._last_stream_reader is None:
            return 0
        return self._last_stream_reader.last_record_offset

    @property
    def last_record_end(self) -> int:
        """Alias for :attr:`last_record_offset`."""
        return self.last_record_offset

    @property
    def last_record_start_offset(self) -> int:
        """Position where the last delivered record began."""
        if self._last_stream_reader is None:
            return 0
        return self._last_stream_reader.last_record_start_offset

    @property
    def records(self) -> Iterator[McapRecord]:
        """Iterates over all records in file order, with the same semantics as
        :meth:`iter_records`."""
        if self._records_iter is None:
            self._records_iter = self.iter_records()
        return self._records_iter

    def iter_records(
        self,
        record_types: Any = None,
        *,
        skip_types: Any = None,
        types: Any = None,
        skip: Any = None,
    ) -> Iterator[McapRecord]:
        """Iterates through records in file order, including records inside chunks."""
        if record_types is None:
            record_types = types
        if skip_types is None:
            skip_types = skip
        record_types = _materialize_selector(record_types)
        skip_types = _materialize_selector(skip_types)
        self._stream.seek(0)
        stream_reader = StreamReader(
            self._stream,
            validate_crcs=self._validate_crcs,
            record_size_limit=self._record_size_limit,
        )
        stream_reader.set_skip_opcodes(_skip_opcodes_for(record_types, skip_types))
        self._last_stream_reader = stream_reader
        for record in stream_reader.records:
            if not _record_matches(record, record_types):
                continue
            if skip_types is not None and _record_matches(record, skip_types):
                continue
            yield record

    def iter_messages(
        self,
        topics: Union[Iterable[str], str, None] = None,
        start_time: Optional[int] = None,
        end_time: Optional[int] = None,
        log_time_order: bool = True,
        reverse: bool = False,
        *,
        starting_at: Optional[int] = None,
        starting_after: Optional[int] = None,
        ending_at: Optional[int] = None,
        ending_before: Optional[int] = None,
    ) -> Iterator[Tuple[Optional[Schema], Channel, Message]]:
        """iterates through the messages in an MCAP.

        See :py:meth:`McapReader.iter_messages` for a description of the arguments.
        """
        starting_at, ending_before = _resolve_time_range(
            start_time, end_time, starting_at, starting_after, ending_at, ending_before
        )
        if isinstance(topics, str):
            topics = [topics]
        if topics is not None:
            topics = set(topics)
        summary = self.get_summary()
        if summary is None or len(summary.chunk_indexes) == 0:
            # No chunk indices available, so there is no index to search for messages.
            # Read linearly through the stream. Log-time ordering is still possible here
            # because the source is seekable but has no index; it costs memory, as it did
            # before this fallback existed. A truly forward-only reader never does this.
            self._stream.seek(0, io.SEEK_SET)
            messages = NonSeekingReader(
                self._stream,
                validate_crcs=self._validate_crcs,
                record_size_limit=self._record_size_limit,
            ).iter_messages(
                topics,
                log_time_order=False,
                starting_at=starting_at,
                ending_before=ending_before,
            )
            if not log_time_order:
                if reverse:
                    raise ValueError("reverse is only valid with log_time_order=True")
                yield from messages
                return
            ordered = list(messages)
            ordered.sort(key=lambda tup: tup[2].log_time)
            if reverse:
                ordered.reverse()
            yield from ordered
            return

        chunk_indexes = _chunks_matching_topics(
            summary, topics, starting_at, ending_before
        )
        if not log_time_order:
            if reverse:
                raise ValueError("reverse is only valid with log_time_order=True")
            # `held` keeps the previous chunk alive, see _read_chunk_messages.
            for chunk_index in chunk_indexes:
                items, held = self._read_chunk_messages(
                    chunk_index, summary, topics, starting_at, ending_before, False
                )
                for keyed in items:
                    yield keyed[3]
            return

        # Each chunk's messages go into the queue as one run sorted by (log time, chunk
        # offset, record index), and the queue merges the runs of chunks that overlap
        # in time. The messages at the head of the queue that sort before everything
        # else in it come back out as one list, which is a whole run at a time for a
        # file whose chunks do not overlap.
        queue = LogTimeOrderQueue(reverse)
        for chunk_index in chunk_indexes:
            queue.push(chunk_index)
        # `held` keeps the previous chunk alive, see _read_chunk_messages.
        while queue:
            run = queue.take_leading_run()
            if run is not None:
                for keyed in run:
                    yield keyed[3]
                continue
            item = queue.pop()
            if isinstance(item, ChunkIndex):
                items, held = self._read_chunk_messages(
                    item, summary, topics, starting_at, ending_before, reverse
                )
                queue.push_chunk_messages(items)
            else:
                yield item

    def _read_chunk_messages(
        self,
        chunk_index: ChunkIndex,
        summary: Summary,
        topics: Optional[Iterable[str]],
        starting_at: Optional[int],
        ending_before: Optional[int],
        reverse: bool,
    ) -> Tuple[List[KeyedMessage], bytes]:
        """Reads one chunk and returns its matching messages in file order, each under a
        sort key of (log time, chunk offset, record index), negated when reversed, so that
        a plain tuple sort orders them the way ``iter_messages`` promises.

        The chunk's buffer is returned too so the caller can keep it alive until the
        next chunk is read. Freeing it before the next buffer is allocated let glibc's
        allocator return the memory to the system, and every chunk read then faulted
        its buffer back in page by page, which doubled the time of a chunked read."""
        self._stream.seek(chunk_index.chunk_start_offset + 1 + 8, io.SEEK_SET)
        chunk = Chunk.read(ReadDataStream(self._stream))
        data = _get_chunk_data(chunk, validate_crc=self._validate_crcs)
        records = _parse_chunk_records(data)
        channels = summary.channels
        schemas = summary.schemas
        # Per channel: the (schema, channel) pair, or False when the topic is filtered out.
        resolved: Dict[int, Any] = {}
        chunk_offset = chunk_index.chunk_start_offset
        if reverse:
            chunk_offset = -chunk_offset
        out: List[KeyedMessage] = []
        append = out.append
        for index, record in enumerate(records):
            if not isinstance(record, Message):
                continue
            log_time = record.log_time
            if starting_at is not None and log_time < starting_at:
                continue
            if ending_before is not None and log_time >= ending_before:
                continue
            channel_id = record.channel_id
            pair = resolved.get(channel_id)
            if pair is None:
                channel = channels[channel_id]
                if topics is not None and channel.topic not in topics:
                    resolved[channel_id] = False
                    continue
                if channel.schema_id == 0:
                    schema = None
                else:
                    schema = schemas[channel.schema_id]
                pair = resolved[channel_id] = (schema, channel)
            elif pair is False:
                continue
            if reverse:
                append((-log_time, chunk_offset, -index, (pair[0], pair[1], record)))
            else:
                append((log_time, chunk_offset, index, (pair[0], pair[1], record)))
        return out, data

    def get_header(self) -> Header:
        """Reads the Header record from the beginning of the MCAP file."""
        self._stream.seek(0)
        header = next(
            StreamReader(
                self._stream,
                skip_magic=False,
                record_size_limit=self._record_size_limit,
            ).records
        )
        if not isinstance(header, Header):
            raise McapError(
                f"expected header at beginning of MCAP file, found {type(header)}"
            )
        return header

    def get_summary(self) -> Optional[Summary]:
        """Reads the (optional) summary section from the MCAP file."""
        if self._summary is not None:
            return self._summary
        self._stream.seek(-(FOOTER_SIZE + MAGIC_SIZE), io.SEEK_END)
        footer = next(
            StreamReader(
                self._stream,
                skip_magic=True,
                record_size_limit=self._record_size_limit,
            ).records
        )
        if not isinstance(footer, Footer):
            raise McapError(
                f"expected footer at end of MCAP file, found {type(footer)}"
            )
        if footer.summary_start == 0:
            return None
        self._stream.seek(footer.summary_start, io.SEEK_SET)
        self._summary = _read_summary_from_stream_reader(
            StreamReader(
                self._stream, skip_magic=True, record_size_limit=self._record_size_limit
            )
        )
        return self._summary

    def _scan_data_section(self, opcode: Opcode) -> Iterator[McapRecord]:
        """Yields the records with the given opcode from the data section, in file order.

        Reads each record's opcode and length and seeks over the ones it does not want, so
        chunks are skipped without being read. Only suitable for records that are never inside
        a chunk, such as attachments and metadata. Stops at the DataEnd or Footer record, and
        raises EndOfFile if the stream ends before that.
        """
        self._stream.seek(0, io.SEEK_SET)
        read_magic(ReadDataStream(self._stream))
        offset = MAGIC_SIZE
        while True:
            # Seek on every pass: the caller may move the stream between yields.
            self._stream.seek(offset, io.SEEK_SET)
            prefix = self._stream.read(_RECORD_PREFIX_SIZE)
            while len(prefix) < _RECORD_PREFIX_SIZE:
                more = self._stream.read(_RECORD_PREFIX_SIZE - len(prefix))
                if not more:
                    raise EndOfFile(offset=offset + len(prefix))
                prefix += more
            found, length = _RECORD_PREFIX.unpack(prefix)
            if found == Opcode.DATA_END or found == Opcode.FOOTER:
                return
            if found == opcode:
                self._stream.seek(offset, io.SEEK_SET)
                yield next(
                    StreamReader(
                        self._stream,
                        skip_magic=True,
                        record_size_limit=self._record_size_limit,
                    ).records
                )
            offset += _RECORD_PREFIX_SIZE + length

    def iter_attachments(self) -> Iterator[Attachment]:
        """Iterates through attachment records in the MCAP."""
        summary = self.get_summary()
        if summary is None or (
            summary.statistics.attachment_count > len(summary.attachment_indexes)
            if summary.statistics is not None
            else len(summary.attachment_indexes) == 0
        ):
            # no usable index: walk the data section, skipping every record we do not want.
            for record in self._scan_data_section(Opcode.ATTACHMENT):
                if isinstance(record, Attachment):
                    yield record
            return
        for attachment_index in summary.attachment_indexes:
            self._stream.seek(attachment_index.offset)
            record = next(
                StreamReader(
                    self._stream,
                    skip_magic=True,
                    record_size_limit=self._record_size_limit,
                ).records
            )
            if isinstance(record, Attachment):
                yield record
            else:
                raise McapError(f"expected attachment record, got {type(record)}")

    def iter_metadata(self) -> Iterator[Metadata]:
        """Iterates through metadata records in the MCAP."""
        summary = self.get_summary()
        if summary is None or (
            summary.statistics.metadata_count > len(summary.metadata_indexes)
            if summary.statistics is not None
            else len(summary.metadata_indexes) == 0
        ):
            # no usable index: walk the data section, skipping every record we do not want.
            for record in self._scan_data_section(Opcode.METADATA):
                if isinstance(record, Metadata):
                    yield record
            return
        for metadata_index in summary.metadata_indexes:
            self._stream.seek(metadata_index.offset)
            record = next(
                StreamReader(
                    self._stream,
                    skip_magic=True,
                    record_size_limit=self._record_size_limit,
                ).records
            )
            if isinstance(record, Metadata):
                yield record
            else:
                raise McapError(f"expected attachment record, got {type(record)}")


class NonSeekingReader(McapReader):
    """an McapReader for reading out of non-seekable data sources, such as a pipe or socket.

    :param stream: a file-like object for reading the source data from.
    :param validate_crcs: if ``True``, will validate chunk and data section CRC values.
    :param decoder_factories: An iterable of :py:class:`~mcap.decoder.DecoderFactory`
        instances which can provide decoding functionality to
        :py:meth:`~mcap.reader.McapReader.iter_decoded_messages`.
    :param record_size_limit: An upper bound to the size of MCAP records that this reader will
        attempt to load in bytes, defaulting to 4 GiB. If this reader encounters a record with a
        greater length, it will throw an :py:class:`~mcap.exceptions.RecordLengthLimitExceeded`
        error.  Setting to ``None`` removes the limit, but can allow corrupted MCAP files to trigger
        a `MemoryError` exception.
    """

    def __init__(
        self,
        stream: IO[bytes],
        validate_crcs: bool = False,
        decoder_factories: Iterable[DecoderFactory] = (),
        record_size_limit: Optional[int] = 4 * 2**30,
    ):
        super().__init__(decoder_factories=decoder_factories)
        self._stream_reader = StreamReader(
            stream,
            validate_crcs=validate_crcs,
            record_size_limit=record_size_limit,
        )
        self._validate_crcs = validate_crcs
        self._schemas: Dict[int, Schema] = {}
        self._channels: Dict[int, Channel] = {}
        self._header: Optional[Header] = None
        self._header_requested = False
        self._spent: bool = False
        self._records_iter: Optional[Iterator[McapRecord]] = None
        self._records_public: Optional[Iterator[McapRecord]] = None

    @property
    def offset(self) -> int:
        """Absolute position of the next byte to read from the source."""
        return self._stream_reader.offset

    @property
    def last_record_offset(self) -> int:
        """Position immediately after the last record that was delivered."""
        return self._stream_reader.last_record_offset

    @property
    def last_record_end(self) -> int:
        """Alias for :attr:`last_record_offset`."""
        return self.last_record_offset

    @property
    def last_record_start_offset(self) -> int:
        """Position where the last delivered record began."""
        return self._stream_reader.last_record_start_offset

    def _source_records(self) -> Iterator[McapRecord]:
        """The one underlying record iterator this reader is allowed to consume."""
        if self._records_iter is None:
            self._records_iter = self._remember_header(self._stream_reader.records)
        return self._records_iter

    def _remember_header(
        self, records: Iterator[McapRecord]
    ) -> Iterator[McapRecord]:
        for record in records:
            if self._header is None and isinstance(record, Header):
                self._header = record
            yield record

    @staticmethod
    def _skip_except(keep: Iterable[Opcode]) -> set:
        """Opcode set that discards everything except the named record types."""
        skipped = {int(opcode) for opcode in Opcode}
        skipped.difference_update(int(opcode) for opcode in keep)
        return skipped

    def _check_spent(self):
        if self._spent:
            raise RuntimeError(
                "cannot use more than one query against a non-seeking data source"
            )
        self._spent = True

    def get_header(self) -> Header:
        """Reads the Header record without ending the single allowed pass.

        The header is the first record on the source. Taking it here leaves the source
        positioned at the following record, so a later ``iter_messages`` or
        ``iter_records`` call continues from that point instead of reopening the source.
        """
        if self._header_requested and self._header is not None:
            return self._header
        if self._spent:
            raise RuntimeError(
                "cannot use more than one query against a non-seeking data source"
            )
        header = next(self._source_records())
        if not isinstance(header, Header):
            raise McapError(
                f"expected header at beginning of MCAP file, found {type(header)}"
            )
        self._header = header
        self._header_requested = True
        return header

    def iter_records(
        self,
        record_types: Any = None,
        *,
        skip_types: Any = None,
        types: Any = None,
        skip: Any = None,
    ) -> Iterator[McapRecord]:
        """Iterates through records in file order, including records inside chunks.

        Records matching ``record_types`` are yielded; records matching ``skip_types``
        are read and validated but not yielded. Either may be a record class, an
        :class:`~mcap.opcode.Opcode`, a collection of those, or a callable predicate.
        """
        if record_types is None:
            record_types = types
        if skip_types is None:
            skip_types = skip
        record_types = _materialize_selector(record_types)
        skip_types = _materialize_selector(skip_types)
        self._check_spent()
        self._stream_reader.set_skip_opcodes(
            _skip_opcodes_for(record_types, skip_types)
        )
        for record in self._source_records():
            if not _record_matches(record, record_types):
                continue
            if skip_types is not None and _record_matches(record, skip_types):
                continue
            yield record

    def _all_records(self) -> Iterator[McapRecord]:
        if self._records_public is None:
            self._records_public = self.iter_records()
        return self._records_public

    @property
    def records(self) -> Iterator[McapRecord]:
        """Iterates over every record in file order, resuming where it left off."""
        return self._all_records()

    def read_record(self) -> Optional[McapRecord]:
        """Returns the next record in file order, or ``None`` at the end.

        Repeated calls share one cursor, so bytes already read are never read again.
        """
        try:
            return next(self._all_records())
        except StopIteration:
            return None

    def next_record(self) -> Optional[McapRecord]:
        """Alias for :meth:`read_record`."""
        return self.read_record()

    def iter_messages(
        self,
        topics: Union[Iterable[str], str, None] = None,
        start_time: Optional[int] = None,
        end_time: Optional[int] = None,
        log_time_order: bool = True,
        reverse: bool = False,
        *,
        starting_at: Optional[int] = None,
        starting_after: Optional[int] = None,
        ending_at: Optional[int] = None,
        ending_before: Optional[int] = None,
    ) -> Iterator[Tuple[Optional[Schema], Channel, Message]]:
        """Iterates through the messages in an MCAP.

        See :py:meth:`McapReader.iter_messages` for a description of the arguments.

        A non-seekable source cannot be rewound or merged across chunks, so messages are
        yielded in file order. ``reverse`` is rejected rather than buffering the whole
        file to reverse it.
        """
        starting_at, ending_before = _resolve_time_range(
            start_time, end_time, starting_at, starting_after, ending_at, ending_before
        )
        if isinstance(topics, str):
            topics = [topics]
        if topics is not None:
            topics = set(topics)
        if reverse:
            if not log_time_order:
                raise ValueError("reverse is only valid with log_time_order=True")
            raise ValueError(
                "reverse is not supported on a non-seeking data source because it "
                "would require buffering the whole file"
            )
        yield from self._iter_messages_internal(topics, starting_at, ending_before)

    def _iter_messages_internal(
        self,
        topics: Optional[Iterable[str]] = None,
        starting_at: Optional[int] = None,
        ending_before: Optional[int] = None,
    ) -> Iterator[Tuple[Optional[Schema], Channel, Message]]:
        self._check_spent()
        channels = self._channels
        schemas = self._schemas
        self._stream_reader.set_skip_opcodes(
            self._skip_except(
                (
                    Opcode.HEADER,
                    Opcode.SCHEMA,
                    Opcode.CHANNEL,
                    Opcode.MESSAGE,
                    Opcode.CHUNK,
                )
            )
        )
        for record in self._source_records():
            if isinstance(record, Message):
                channel = channels.get(record.channel_id)
                if channel is None:
                    raise McapError(
                        f"no channel record found with id {record.channel_id}"
                    )
                if topics is not None and channel.topic not in topics:
                    continue
                if starting_at is not None and record.log_time < starting_at:
                    continue
                if ending_before is not None and record.log_time >= ending_before:
                    continue
                if channel.schema_id == 0:
                    schema = None
                else:
                    schema = schemas[channel.schema_id]
                yield (schema, channel, record)
            elif isinstance(record, Schema):
                schemas[record.id] = record
            elif isinstance(record, Channel):
                if record.schema_id != 0 and record.schema_id not in schemas:
                    raise McapError(
                        f"no schema record found with id {record.schema_id}"
                    )
                channels[record.id] = record

    def get_summary(self) -> Optional[Summary]:
        """Returns a Summary object containing records from the (optional) summary section."""
        self._check_spent()
        return _read_summary_from_stream_reader(self._source_records())

    def iter_attachments(self) -> Iterator[Attachment]:
        """Iterates through attachment records in the MCAP."""
        self._check_spent()
        keep = [
            Opcode.HEADER,
            Opcode.SCHEMA,
            Opcode.CHANNEL,
            Opcode.ATTACHMENT,
            Opcode.ATTACHMENT_INDEX,
        ]
        if self._validate_crcs:
            keep.append(Opcode.CHUNK)
        self._stream_reader.set_skip_opcodes(self._skip_except(keep))
        for record in self._source_records():
            if isinstance(record, Attachment):
                yield record

    def iter_metadata(self) -> Iterator[Metadata]:
        """Iterates through metadata records in the MCAP."""
        self._check_spent()
        keep = [
            Opcode.HEADER,
            Opcode.SCHEMA,
            Opcode.CHANNEL,
            Opcode.METADATA,
            Opcode.METADATA_INDEX,
        ]
        if self._validate_crcs:
            keep.append(Opcode.CHUNK)
        self._stream_reader.set_skip_opcodes(self._skip_except(keep))
        for record in self._source_records():
            if isinstance(record, Metadata):
                yield record
