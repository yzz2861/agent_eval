#!/usr/bin/env python3

##
# Licensed to the Apache Software Foundation (ASF) under one
# or more contributor license agreements.  See the NOTICE file
# distributed with this work for additional information
# regarding copyright ownership.  The ASF licenses this file
# to you under the Apache License, Version 2.0 (the
# "License"); you may not use this file except in compliance
# with the License.  You may obtain a copy of the License at
#
# https://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""
Read/Write Avro File Object Containers.

https://avro.apache.org/docs/current/spec.html#Object+Container+Files
"""

import io
import json
import warnings
from types import TracebackType
from typing import IO, AnyStr, Generator, List, MutableMapping, NamedTuple, Optional, Tuple, Type, cast

import avro.codecs
import avro.errors
import avro.io
import avro.schema
from avro.utils import TypedDict, randbytes

VERSION = 1
MAGIC = bytes(b"Obj" + bytearray([VERSION]))
MAGIC_SIZE = len(MAGIC)
SYNC_SIZE = 16
SYNC_INTERVAL = 4000 * SYNC_SIZE  # TODO(hammer): make configurable
META_SCHEMA = cast(
    avro.schema.RecordSchema,
    avro.schema.parse(
        json.dumps(
            {
                "type": "record",
                "name": "org.apache.avro.file.Header",
                "fields": [
                    {"name": "magic", "type": {"type": "fixed", "name": "magic", "size": MAGIC_SIZE}},
                    {"name": "meta", "type": {"type": "map", "values": "bytes"}},
                    {"name": "sync", "type": {"type": "fixed", "name": "sync", "size": SYNC_SIZE}},
                ],
            }
        )
    ),
)

NULL_CODEC = "null"
VALID_CODECS = avro.codecs.KNOWN_CODECS.keys()
VALID_ENCODINGS = ["binary"]  # not used yet

CODEC_KEY = "avro.codec"
SCHEMA_KEY = "avro.schema"


class HeaderType(TypedDict):
    magic: bytes
    meta: MutableMapping[str, bytes]
    sync: bytes


class BlockStatus:
    """Outcome of verifying a single block of an Avro object container file.

    Every block checked by :meth:`DataFileReader.verify_blocks` ends in exactly
    one of these states, so an offline audit can tell precisely which blocks
    matched their declared byte length and which did not.
    """

    OK = "ok"
    """The declared length was exactly consumed by the block's items. This is
    also the expected result for zero-byte types such as null, where any
    number of items legitimately decode from zero bytes."""

    LENGTH_MISMATCH = "length_mismatch"
    """All items decoded, but the bytes they consumed do not match the length
    declared in the block header (e.g. a crash shortened the length field)."""

    TRUNCATED = "truncated"
    """An item, typically the last one, ends before it is fully encoded."""


class BlockVerification(NamedTuple):
    """The result of verifying one block of an Avro object container file.

    Offsets are absolute byte positions in the underlying stream, so the
    ranges reported here remain meaningful after the verification pass and
    may be re-checked later. `header_offset` and `next_block_offset` may
    be passed to :meth:`DataFileReader.read_block_at` to re-read this block
    or to read a later, independently verifiable block on its own.
    """

    index: int
    """Zero-based position of the block in the file."""

    header_offset: int
    """Offset of the block header (the item-count field)."""

    data_offset: int
    """Offset of the first byte of the block's serialized data."""

    declared_length: int
    """Block data length in bytes, as recorded in the block header."""

    consumed_length: int
    """Bytes actually consumed decoding the block's items. For compressed
    blocks this is measured in the decompressed byte space."""

    item_count: int
    """Item count declared in the block header."""

    items_verified: int
    """Items successfully decoded (or skipped) during verification."""

    status: str
    """One of the :class:`BlockStatus` values."""

    next_block_offset: Optional[int]
    """Offset of the following block header, located via the sync marker, or
    None when no sync marker could be found after this block."""

    samples: Tuple[object, ...] = ()
    """The first items of the block, decoded in order, when a nonzero
    `sample_items` was requested."""

    @property
    def byte_range(self) -> Tuple[int, int]:
        """The half-open byte range [start, end) the block header declares for this block's data."""
        return (self.data_offset, self.data_offset + self.declared_length)


class _DataFileMetadata:
    """
    Mixin for meta properties.

    Files may include arbitrary user-specified metadata.
    File metadata is written as if defined by the following map schema:

    `{"type": "map", "values": "bytes"}`

    All metadata properties that start with "avro." are reserved.
    The following file metadata properties are currently used:

    - `avro.schema` contains the schema of objects stored in the file, as JSON data (required).
    - `avro.codec`, the name of the compression codec used to compress blocks, as a string.
      Implementations are required to support the following codecs: "null" and "deflate".
      If codec is absent, it is assumed to be "null". See avro.codecs for implementation details.
    """

    __slots__ = ("_meta",)

    _meta: MutableMapping[str, bytes]

    def get_meta(self, key: str) -> Optional[bytes]:
        """Get the metadata property at `key`."""
        return self.meta.get(key)

    def set_meta(self, key: str, val: bytes) -> None:
        """Set the metadata property at `key`."""
        self.meta[key] = val

    def del_meta(self, key: str) -> None:
        """Unset the metadata property at `key`."""
        del self.meta[key]

    @property
    def meta(self) -> MutableMapping[str, bytes]:
        """Get the dictionary of metadata for this datafile."""
        if not hasattr(self, "_meta"):
            self._meta = {}
        return self._meta

    @property
    def schema(self) -> str:
        """Get the schema of objects stored in the file from the file's metadata."""
        schema_str = self.get_meta(SCHEMA_KEY)
        if schema_str:
            return schema_str.decode()
        raise avro.errors.DataFileException("Missing required schema metadata.")

    @schema.setter
    def schema(self, value: str) -> None:
        """Set the schema of objects stored in the file's metadata."""
        self.set_meta(SCHEMA_KEY, value.encode())

    @property
    def codec(self) -> str:
        """Get the file's compression codec algorithm from the file's metadata."""
        codec = self.get_meta(CODEC_KEY)
        return "null" if codec is None else codec.decode()

    @codec.setter
    def codec(self, value: str) -> None:
        """Set the file's compression codec algorithm in the file's metadata."""
        if value not in VALID_CODECS:
            raise avro.errors.DataFileException(f"Unknown codec: {value!r}")
        self.set_meta(CODEC_KEY, value.encode())

    @codec.deleter
    def codec(self) -> None:
        """Unset the file's compression codec algorithm from the file's metadata."""
        self.del_meta(CODEC_KEY)


class DataFileWriter(_DataFileMetadata):
    __slots__ = (
        "_buffer_encoder",
        "_buffer_writer",
        "_datum_writer",
        "_encoder",
        "_header_written",
        "_writer",
        "block_count",
        "sync_marker",
    )

    _buffer_encoder: avro.io.BinaryEncoder
    _buffer_writer: io.BytesIO  # BinaryIO would have better compatibility, but we use getvalue right now.
    _datum_writer: avro.io.DatumWriter
    _encoder: avro.io.BinaryEncoder
    _header_written: bool
    _writer: IO[bytes]
    block_count: int
    sync_marker: bytes

    def __init__(
        self, writer: IO[AnyStr], datum_writer: avro.io.DatumWriter, writers_schema: Optional[avro.schema.Schema] = None, codec: str = NULL_CODEC
    ) -> None:
        """If the schema is not present, presume we're appending."""
        if hasattr(writer, "mode") and "b" not in writer.mode:
            warnings.warn(avro.errors.AvroWarning(f"Writing binary data to a writer {writer!r} that's opened for text"))
        bytes_writer = cast(IO[bytes], getattr(writer, "buffer", writer))
        self._writer = bytes_writer
        self._encoder = avro.io.BinaryEncoder(bytes_writer)
        self._datum_writer = datum_writer
        self._buffer_writer = io.BytesIO()
        self._buffer_encoder = avro.io.BinaryEncoder(self._buffer_writer)
        self.block_count = 0
        self._header_written = False

        if writers_schema is None:
            # open writer for reading to collect metadata
            dfr = DataFileReader(writer, avro.io.DatumReader())

            # TODO(hammer): collect arbitrary metadata
            # collect metadata
            self.sync_marker = dfr.sync_marker
            self.codec = dfr.codec

            # get schema used to write existing file
            self.schema = schema_from_file = dfr.schema
            self.datum_writer.writers_schema = avro.schema.parse(schema_from_file)

            # seek to the end of the file and prepare for writing
            writer.seek(0, 2)
            self._header_written = True
            return
        self.sync_marker = randbytes(16)
        self.codec = codec
        self.schema = str(writers_schema)
        self.datum_writer.writers_schema = writers_schema

    @property
    def writer(self) -> IO[bytes]:
        return self._writer

    @property
    def encoder(self) -> avro.io.BinaryEncoder:
        return self._encoder

    @property
    def datum_writer(self) -> avro.io.DatumWriter:
        return self._datum_writer

    @property
    def buffer_writer(self) -> io.BytesIO:
        return self._buffer_writer

    @property
    def buffer_encoder(self) -> avro.io.BinaryEncoder:
        return self._buffer_encoder

    def _write_header(self) -> None:
        header = {"magic": MAGIC, "meta": self.meta, "sync": self.sync_marker}
        self.datum_writer.write_data(META_SCHEMA, header, self.encoder)
        self._header_written = True

    # TODO(hammer): make a schema for blocks and use datum_writer
    def _write_block(self) -> None:
        if not self._header_written:
            self._write_header()

        if self.block_count > 0:
            # write number of items in block
            self.encoder.write_long(self.block_count)

            # write block contents
            uncompressed_data = self.buffer_writer.getvalue()
            codec = avro.codecs.get_codec(self.codec)
            compressed_data, compressed_data_length = codec.compress(uncompressed_data)

            # Write length of block
            self.encoder.write_long(compressed_data_length)

            # Write block
            self.writer.write(compressed_data)

            # write sync marker
            self.writer.write(self.sync_marker)

            # reset buffer
            self.buffer_writer.truncate(0)
            self.buffer_writer.seek(0)
            self.block_count = 0

    def append(self, datum: object) -> None:
        """Append a datum to the file."""
        self.datum_writer.write(datum, self.buffer_encoder)
        self.block_count += 1

        # if the data to write is larger than the sync interval, write the block
        if self.buffer_writer.tell() >= SYNC_INTERVAL:
            self._write_block()

    def sync(self) -> int:
        """
        Return the current position as a value that may be passed to
        DataFileReader.seek(long). Forces the end of the current block,
        emitting a synchronization marker.
        """
        self._write_block()
        return self.writer.tell()

    def flush(self) -> None:
        """Flush the current state of the file, including metadata."""
        self._write_block()
        self.writer.flush()

    def close(self) -> None:
        """Close the file."""
        self.flush()
        self.writer.close()

    def __enter__(self) -> "DataFileWriter":
        return self

    def __exit__(self, type_: Optional[Type[BaseException]], value: Optional[BaseException], traceback: Optional[TracebackType]) -> None:
        """Perform a close if there's no exception."""
        if type_ is None:
            self.close()


class DataFileReader(_DataFileMetadata):
    """Read files written by DataFileWriter."""

    __slots__ = (
        "_blocks_start",
        "_datum_decoder",
        "_datum_reader",
        "_file_length",
        "_raw_decoder",
        "_reader",
        "block_count",
        "sync_marker",
    )
    _blocks_start: int
    _datum_decoder: Optional[avro.io.BinaryDecoder]
    _datum_reader: avro.io.DatumReader
    _file_length: int
    _raw_decoder: avro.io.BinaryDecoder
    _reader: IO[bytes]
    block_count: int
    sync_marker: bytes

    # TODO(hammer): allow user to specify expected schema?
    # TODO(hammer): allow user to specify the encoder

    def __init__(self, reader: IO[AnyStr], datum_reader: avro.io.DatumReader) -> None:
        if hasattr(reader, "mode") and "b" not in reader.mode:
            warnings.warn(avro.errors.AvroWarning(f"Reader binary data from a reader {reader!r} that's opened for text"))
        bytes_reader = cast(IO[bytes], getattr(reader, "buffer", reader))
        self._reader = bytes_reader
        self._raw_decoder = avro.io.BinaryDecoder(bytes_reader)
        self._datum_decoder = None  # Maybe reset at every block.
        self._datum_reader = datum_reader

        # read the header: magic, meta, sync
        self._read_header()

        # blocks start right after the header; remember the offset so a
        # verification pass can restart from the first block at any time
        self._blocks_start = self.reader.tell()

        # get file length
        self._file_length = self.determine_file_length()

        # get ready to read
        self.block_count = 0
        self.datum_reader.writers_schema = avro.schema.parse(self.schema)

    def __iter__(self) -> "DataFileReader":
        return self

    @property
    def reader(self) -> IO[bytes]:
        return self._reader

    @property
    def raw_decoder(self) -> avro.io.BinaryDecoder:
        return self._raw_decoder

    @property
    def datum_decoder(self) -> Optional[avro.io.BinaryDecoder]:
        return self._datum_decoder

    @property
    def datum_reader(self) -> avro.io.DatumReader:
        return self._datum_reader

    @property
    def file_length(self) -> int:
        return self._file_length

    def determine_file_length(self) -> int:
        """
        Get file length and leave file cursor where we found it.
        """
        remember_pos = self.reader.tell()
        self.reader.seek(0, 2)
        file_length = self.reader.tell()
        self.reader.seek(remember_pos)
        return file_length

    def is_EOF(self) -> bool:
        return self.reader.tell() == self.file_length

    def _read_header(self) -> None:
        # seek to the beginning of the file to get magic block
        self.reader.seek(0, 0)

        # read header into a dict
        header = cast(HeaderType, self.datum_reader.read_data(META_SCHEMA, META_SCHEMA, self.raw_decoder))
        if header.get("magic") != MAGIC:
            raise avro.errors.AvroException(f"Not an Avro data file: {header.get('magic')!r} doesn't match {MAGIC!r}.")
        self._meta = header["meta"]
        self.sync_marker = header["sync"]

    def _read_block_header(self) -> None:
        self.block_count = self.raw_decoder.read_long()
        codec = avro.codecs.get_codec(self.codec)
        self._datum_decoder = codec.decompress(self.raw_decoder)

    def _skip_sync(self) -> bool:
        """
        Check if the next bytes match the sync marker.
        If not, rewind the read position.
        """
        pos = self.reader.tell()
        if self.reader.read(SYNC_SIZE) == self.sync_marker:
            return True
        self.reader.seek(pos)  # Reset position if sync doesn't match
        return False

    def verify_blocks(self, sample_items: int = 0) -> Generator[BlockVerification, None, None]:
        """Verify each block's declared byte length against its decoded content.

        Streams through the file from the first block without buffering a whole
        block on the Python heap: items past the first `sample_items` of each
        block are skipped rather than materialized, so peak memory stays
        bounded even for multi-megabyte uncompressed blocks. The first
        `sample_items` items of each block are decoded in order and returned
        in :attr:`BlockVerification.samples`.

        Each yielded :class:`BlockVerification` carries the block's byte
        ranges and a status of :attr:`BlockStatus.OK` (the declared length
        was exactly consumed, including zero-byte types such as null),
        :attr:`BlockStatus.LENGTH_MISMATCH` (the decoded content does not
        match the declared length) or :attr:`BlockStatus.TRUNCATED` (an
        item, typically the last, ends before it is fully encoded).

        Verification repositions the stream; afterwards sequential iteration
        continues from the last verified block boundary.
        """
        if sample_items < 0:
            raise ValueError(f"sample_items must be >= 0, got {sample_items}")
        writers_schema = self.datum_reader.writers_schema
        if writers_schema is None:
            raise avro.errors.DataFileException("DataFile is not ready to verify because it has no writer's schema")
        codec = avro.codecs.get_codec(self.codec)
        uncompressed = self.codec == NULL_CODEC
        # Verification re-reads from the first block; reset iteration state.
        self.block_count = 0
        self._datum_decoder = None
        self.reader.seek(self._blocks_start)
        index = 0
        while self.reader.tell() < self.file_length:
            if self._skip_sync() and self.is_EOF():
                break
            header_offset = self.reader.tell()
            count = self.raw_decoder.read_long()
            length_offset = self.reader.tell()
            declared = self.raw_decoder.read_long()
            data_offset = self.reader.tell()
            if uncompressed:
                datum_decoder = self.raw_decoder
                expected = declared
                available = self.file_length - data_offset
            else:
                # Compressed blocks are decoded from their decompressed form,
                # so let the codec re-read the declared (compressed) length
                # and measure consumption against the decompressed size.
                self.reader.seek(length_offset)
                try:
                    datum_decoder = codec.decompress(self.raw_decoder)
                except (avro.errors.AvroException, EOFError, UnicodeDecodeError):
                    yield BlockVerification(index, header_offset, data_offset, declared, 0, count, 0, BlockStatus.TRUNCATED, None, ())
                    return
                expected = datum_decoder.bytes_remaining() or 0
                available = expected
            samples: List[object] = []
            items_verified = 0
            status = BlockStatus.OK
            try:
                for _ in range(count):
                    if len(samples) < sample_items:
                        samples.append(self.datum_reader.read(datum_decoder))
                    else:
                        self.datum_reader.skip_data(writers_schema, datum_decoder)
                    items_verified += 1
            except (avro.errors.AvroException, EOFError, UnicodeDecodeError):
                # Typically the final item of a power-cut file ends early.
                status = BlockStatus.TRUNCATED
            consumed = (self.reader.tell() - data_offset) if uncompressed else datum_decoder.reader.tell()
            if status == BlockStatus.OK:
                if consumed > available:
                    # Decoding ran past the end of the available data.
                    status = BlockStatus.TRUNCATED
                    items_verified -= 1  # the final item ran past the available bytes
                elif consumed != expected:
                    status = BlockStatus.LENGTH_MISMATCH
            # Locate the sync marker terminating the block data, preferring the
            # end of the decoded content and falling back to the declared end.
            next_block_offset: Optional[int] = None
            if self._skip_sync():
                next_block_offset = self.reader.tell()
            elif uncompressed:
                self.reader.seek(data_offset + max(declared, 0))
                if self._skip_sync():
                    next_block_offset = self.reader.tell()
            yield BlockVerification(
                index, header_offset, data_offset, declared, consumed, count, items_verified, status, next_block_offset, tuple(samples)
            )
            if next_block_offset is None:
                return
            index += 1

    def read_block_at(self, offset: int, limit: Optional[int] = None) -> List[object]:
        """Read items from the single block whose header starts at `offset`.

        `offset` is an absolute block-header offset as reported by
        :attr:`BlockVerification.header_offset` or
        :attr:`BlockVerification.next_block_offset`, so a known-good later
        block can be read independently of any corrupt block before it. With
        `limit` set, only the first `limit` items are decoded, in order,
        which samples a large uncompressed block without copying the whole
        block onto the Python heap.

        The stream is left inside or just past the block; the next sequential
        read re-reads a block header from the new position.
        """
        self.reader.seek(offset)
        count = self.raw_decoder.read_long()
        codec = avro.codecs.get_codec(self.codec)
        datum_decoder = codec.decompress(self.raw_decoder)
        to_read = count if limit is None else min(limit, count)
        items = [self.datum_reader.read(datum_decoder) for _ in range(to_read)]
        # Force the next sequential read to start from a fresh block header.
        self.block_count = 0
        self._datum_decoder = None
        return items

    def __next__(self) -> object:
        """Return the next datum in the file."""
        while self.block_count == 0:
            if self.is_EOF() or (self._skip_sync() and self.is_EOF()):
                raise StopIteration
            self._read_block_header()

        if self.datum_decoder is None:
            raise avro.errors.DataFileException("DataFile is not ready to read because it has no decoder")
        datum = self.datum_reader.read(self.datum_decoder)
        self.block_count -= 1
        return datum

    def close(self) -> None:
        """Close this reader."""
        self.reader.close()

    def __enter__(self) -> "DataFileReader":
        return self

    def __exit__(self, type_: Optional[Type[BaseException]], value: Optional[BaseException], traceback: Optional[TracebackType]) -> None:
        """Perform a close if there's no exception."""
        if type_ is None:
            self.close()
