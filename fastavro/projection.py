"""Bounded, forward-only projection reads for Avro container files.

The regular fastavro.reader path materializes every decompressed block and
reads skipped values in full.  That is harmless for ordinary records, but a
single skipped multi-MiB text field inside a compressed block can push the
traced Python peak to several times the field size even when the caller only
wants a short sequence number.

read_projection implements a bounded projection reader:

* the source is consumed in one forward pass (no seeking, no re-reading);
* deflate blocks are decompressed through a small output window using
  max_length, so a highly compressible large field never materializes the
  whole decompressed block;
* projected-away values are skipped in fixed-size chunks after validating
  their length prefix, while the compressed stream is still consumed and
  verified;
* malformed lengths, broken framing/sync markers and damaged compressed
  blocks raise precise, catchable status errors;
* selecting the full schema through the same entry point still delivers the
  original large text together with the sequence numbers that follow.
"""

from __future__ import annotations

import json
import zlib
from dataclasses import dataclass, field
from typing import Any, Dict, Iterator, List, Optional, Sequence

from ._read_common import HEADER_SCHEMA, SYNC_SIZE
from .io.binary_decoder import BinaryDecoder
from .schema import extract_record_type, parse_schema

from . import _read_py as _read_py

#: Maximum decompressed bytes produced by one inflation call / held in the
#: window buffer.  Kept far below the 640 KiB projection budget.
DEFAULT_WINDOW = 1 << 15  # 32 KiB
#: Maximum compressed bytes pulled from the source per read.
DEFAULT_INPUT_CHUNK = 1 << 16  # 64 KiB
#: Chunk size used when discarding a skipped value's payload.
DISCARD_CHUNK = 1 << 16  # 64 KiB

_RECORD_TYPES = ("record", "error", "request")


class ProjectionError(Exception):
    """Base class for failures while reading a bounded projection."""


class ProjectionTruncated(EOFError, ProjectionError):
    """The forward source ended before a declared value, block or sync."""


class ProjectionFormatError(ValueError, ProjectionError):
    """A length, frame or schema invariant is invalid."""


class CompressedBlockError(zlib.error, ProjectionError):
    """A compressed block could not be decompressed or verified."""


@dataclass
class BlockProjection:
    """Status of one container block from ProjectionReader.blocks.

    records holds the projected records confirmed before any failure (or all
    records when status is "ok").  A damaged block does not prevent the next
    legal adjacent block from being reached because the remaining frame
    payload and sync marker are consumed.
    """

    index: int
    num_records: int
    records: List[Dict[str, Any]] = field(default_factory=list)
    status: str = "ok"
    error: Optional[BaseException] = None
    source_bytes: int = 0
    sync_valid: bool = True


class _ForwardSource:
    """Binary file-like wrapper that only reads forward and counts I/O."""

    def __init__(self, fo: Any):
        self.fo = fo
        self.bytes_read = 0
        self.read_calls = 0

    def read(self, n: int = -1) -> bytes:
        self.read_calls += 1
        if n is None or n < 0:
            data = self.fo.read()
            if not data:
                return b""
            self.bytes_read += len(data)
            return data
        # Present regular file semantics: fill the request unless the source
        # reaches EOF.  This keeps the Avro length-prefixed decoder working
        # over chunked/short-read archive streams.
        parts: List[bytes] = []
        remaining = n
        while remaining > 0:
            chunk = self.fo.read(remaining)
            if not chunk:
                break
            parts.append(chunk)
            self.bytes_read += len(chunk)
            remaining -= len(chunk)
        return b"".join(parts)

    def read_exact(self, n: int, *, what: str = "bytes") -> bytes:
        parts: List[bytes] = []
        remaining = n
        while remaining > 0:
            chunk = self.read(remaining)
            if not chunk:
                raise ProjectionTruncated(
                    f"short read while reading {what}: wanted {n} bytes"
                )
            parts.append(chunk)
            remaining -= len(chunk)
        return b"".join(parts)


class _WindowedBlockStream:
    """Bounded window over one block's decompressed byte stream.

    read has file-like semantics (it may return fewer bytes than requested
    only at end of stream).  Inflation is driven with an output cap so a
    single hugely compressible field cannot allocate the whole decompressed
    block.
    """

    def __init__(
        self,
        source: _ForwardSource,
        codec: str,
        compressed_size: int,
        *,
        window: int = DEFAULT_WINDOW,
        input_chunk: int = DEFAULT_INPUT_CHUNK,
    ):
        self._source = source
        self.codec = codec
        self._remaining_input = compressed_size
        self._window = window
        self._input_chunk = input_chunk
        self._buffer = b""
        self._eof = False
        self.decompressed_bytes = 0
        self.compressed_bytes = 0
        if codec == "deflate":
            # Avro's deflate codec is raw DEFLATE (negative window bits),
            # matching fastavro's own block reader.
            self._decompressor: Optional[zlib.Decompress] = zlib.decompressobj(
                -zlib.MAX_WBITS
            )
        elif codec == "null":
            self._decompressor = None
        else:
            raise ProjectionFormatError(
                f"bounded projection does not support codec {codec!r}"
            )

    def _take_input(self) -> bytes:
        if self._remaining_input <= 0:
            return b""
        wanted = min(self._input_chunk, self._remaining_input)
        data = self._source.read(wanted)
        if data:
            self._remaining_input -= len(data)
            self.compressed_bytes += len(data)
        return data

    def _pump(self) -> bool:
        if self._buffer:
            return True
        if self._eof:
            return False
        try:
            if self._decompressor is not None:
                tail = self._decompressor.unconsumed_tail
                data = tail if tail else self._take_input()
                if not data:
                    self._eof = True
                    return False
                output = self._decompressor.decompress(data, self._window)
                if output:
                    self._buffer += output
                    self.decompressed_bytes += len(output)
                if self._decompressor.eof and not self._decompressor.unconsumed_tail:
                    # End-of-stream marker processed; a wrapper checksum error
                    # would have been raised by decompress() above.
                    self._eof = True
            else:
                output = self._take_input()
                if not output:
                    self._eof = True
                    return False
                self._buffer += output
                self.decompressed_bytes += len(output)
        except zlib.error as exc:
            raise CompressedBlockError(
                f"compressed block integrity failure ({self.codec}): {exc}"
            ) from exc
        return bool(self._buffer)

    def read(self, n: int = -1) -> bytes:
        if n is None or n < 0:
            chunks: List[bytes] = []
            while self._pump():
                chunks.append(self._buffer)
                self._buffer = b""
            return b"".join(chunks)
        result = bytearray()
        while len(result) < n:
            if not self._buffer and not self._pump():
                break
            take = min(n - len(result), len(self._buffer))
            result.extend(self._buffer[:take])
            self._buffer = self._buffer[take:]
        return bytes(result)

    def discard(self, size: int, *, what: str = "skipped value") -> None:
        """Consume size decompressed bytes without retaining them."""
        if size < 0:
            raise ProjectionFormatError(f"invalid negative length for {what}: {size}")
        remaining = size
        while remaining > 0:
            chunk = self.read(min(remaining, DISCARD_CHUNK))
            if not chunk:
                raise ProjectionTruncated(
                    f"truncated {what}: {remaining} byte(s) missing before block end"
                )
            remaining -= len(chunk)

    def drain_input(self) -> int:
        """Consume any not-yet-pulled compressed payload of this block."""
        drained = 0
        while self._remaining_input > 0:
            data = self._take_input()
            if not data:
                break
            drained += len(data)
        return drained


def _discard_value(
    decoder: BinaryDecoder,
    stream: Any,
    writer_schema: Any,
    named_schemas: Dict[str, Dict[str, Any]],
    path: str = "",
) -> None:
    """Skip one Avro value using bounded, validated consumption."""
    if isinstance(writer_schema, list):
        index = decoder.read_index()
        if index < 0 or index >= len(writer_schema):
            raise ProjectionFormatError(
                f"union index {index} is out of range for {path or 'union'}"
            )
        _discard_value(
            decoder, stream, writer_schema[index], named_schemas, f"{path}[{index}]"
        )
        return

    record_type = extract_record_type(writer_schema)

    if record_type == "null":
        return
    if record_type == "boolean":
        decoder.read_boolean()
        return
    if record_type in ("int", "long", "enum"):
        decoder.read_long()
        return
    if record_type == "float":
        decoder.read_float()
        return
    if record_type == "double":
        decoder.read_double()
        return
    if record_type in ("string", "bytes"):
        length = decoder.read_long()
        stream.discard(length, what=f"{path or record_type} length")
        return
    if record_type == "fixed":
        stream.discard(int(writer_schema["size"]), what=f"{path} fixed")
        return
    if record_type == "array":
        while True:
            count = decoder.read_long()
            if count == 0:
                break
            if count < 0:
                count = -count
                decoder.read_long()  # declared byte size of the block (unused)
            for _ in range(count):
                _discard_value(
                    decoder,
                    stream,
                    writer_schema["items"],
                    named_schemas,
                    path + "[]",
                )
        return
    if record_type == "map":
        while True:
            count = decoder.read_long()
            if count == 0:
                break
            if count < 0:
                count = -count
                decoder.read_long()
            for _ in range(count):
                key_length = decoder.read_long()
                stream.discard(key_length, what=f"{path} map key")
                _discard_value(
                    decoder,
                    stream,
                    writer_schema["values"],
                    named_schemas,
                    path + "{}",
                )
        return
    if record_type in _RECORD_TYPES:
        for field in writer_schema["fields"]:
            field_path = f"{path}.{field['name']}" if path else field["name"]
            _discard_value(decoder, stream, field["type"], named_schemas, field_path)
        return

    resolved = named_schemas.get("writer", {}).get(record_type)
    if resolved is not None and resolved is not writer_schema:
        _discard_value(decoder, stream, resolved, named_schemas, path)
        return

    raise ProjectionFormatError(
        f"bounded projection cannot skip unsupported Avro type {record_type!r}"
        + (f" at {path}" if path else "")
    )


class ProjectionReader:
    """Iterator over projected records of an Avro container file.

    source is a binary file-like object opened for reading; it is only read
    forward and is never seeked.  projection is a reader/projection schema
    with the same shape as reader_schema for fastavro.reader.  fields is a
    convenience list of top-level record field names to keep (for example
    ["seq"]).  With neither projection nor fields, the complete writer
    schema is delivered.
    """

    def __init__(
        self,
        source: Any,
        projection: Optional[Any] = None,
        fields: Optional[Sequence[str]] = None,
        *,
        handle_unicode_errors: str = "strict",
        **options: Any,
    ):
        if projection is not None and fields is not None:
            raise ValueError("pass either projection or fields, not both")
        self.options: Dict[str, Any] = {
            "handle_unicode_errors": handle_unicode_errors,
            **options,
        }
        self._source = _ForwardSource(source)
        self._named_schemas: Dict[str, Dict[str, Any]] = {"writer": {}, "reader": {}}

        header_decoder = BinaryDecoder(self._source)
        try:
            self._header = _read_py.read_data(
                header_decoder,
                HEADER_SCHEMA,
                self._named_schemas,
                None,
                self.options,
            )
        except EOFError as exc:
            raise ProjectionFormatError(
                "cannot read Avro header - is it an Avro file?"
            ) from exc

        self.metadata: Dict[str, str] = {
            key: value.decode("utf-8") for key, value in self._header["meta"].items()
        }
        try:
            raw_writer_schema = json.loads(self.metadata["avro.schema"])
        except (KeyError, json.JSONDecodeError) as exc:
            raise ProjectionFormatError(
                "Avro header is missing a valid avro.schema"
            ) from exc
        self.codec: str = self.metadata.get("avro.codec", "null")
        self.sync_marker: bytes = self._header["sync"]
        has_projection = projection is not None or fields is not None
        self.writer_schema = parse_schema(
            raw_writer_schema,
            self._named_schemas["writer"],
            _write_hint=False,
            _force=True,
            # Match fastavro.reader: a supplied reader schema lets the writer
            # schema carry defaults that would otherwise be rejected.
            _ignore_default_error=has_projection,
        )

        self.projection_schema: Optional[Dict[str, Any]] = self._build_projection(
            projection, fields
        )
        self._records = self._iterate_records()

    def _build_projection(
        self, projection: Optional[Any], fields: Optional[Sequence[str]]
    ) -> Optional[Dict[str, Any]]:
        if projection is not None:
            parsed = parse_schema(
                projection, self._named_schemas["reader"], _write_hint=False
            )
            if not isinstance(parsed, dict):
                raise ProjectionFormatError(
                    "projection schema must be a record schema, got union/primitive"
                )
            return parsed
        if fields is not None:
            if extract_record_type(self.writer_schema) not in _RECORD_TYPES:
                raise ProjectionFormatError("fields= requires a record writer schema")
            writer_fields = self.writer_schema["fields"]
            by_name = {field["name"]: field for field in writer_fields}
            missing = [name for name in fields if name not in by_name]
            if missing:
                raise ProjectionFormatError(
                    f"projected field(s) not present in writer schema: {missing}"
                )
            projected: Dict[str, Any] = {
                "type": "record",
                "name": self.writer_schema.get("name", "Projection"),
                "fields": [dict(by_name[name]) for name in fields],
            }
            namespace = self.writer_schema.get("namespace")
            if namespace is not None:
                projected["namespace"] = namespace
            return parse_schema(
                projected, self._named_schemas["reader"], _write_hint=False
            )
        return None

    @property
    def schema(self) -> Dict[str, Any]:
        """Parsed writer schema from the Avro header."""
        return self.writer_schema

    def __iter__(self) -> "ProjectionReader":
        return self

    def __next__(self) -> Dict[str, Any]:
        return next(self._records)

    def close(self) -> None:
        """Close the underlying source when it exposes close."""
        close = getattr(self._source.fo, "close", None)
        if callable(close):
            close()

    def _read_frame_count(self, frame_decoder: BinaryDecoder) -> Optional[int]:
        try:
            return frame_decoder.read_long()
        except EOFError:
            return None

    def _make_stream(self, block_size: int) -> Any:
        if self.codec in ("null", "deflate"):
            return _WindowedBlockStream(self._source, self.codec, block_size)
        payload = self._source.read_exact(block_size, what="compressed block payload")
        return _MaterializedBlockStream(self.codec, payload, self._named_schemas)

    def _verify_sync(self) -> bool:
        marker = self._source.read(SYNC_SIZE)
        if marker != self.sync_marker:
            raise ProjectionFormatError("expected sync marker not found")
        return True

    def _project_record(self, decoder: BinaryDecoder, stream: Any) -> Dict[str, Any]:
        writer_record = self.writer_schema
        projection_record = self.projection_schema
        if (
            projection_record is None
            or extract_record_type(writer_record) not in _RECORD_TYPES
        ):
            return _read_py.read_data(
                decoder,
                writer_record,
                self._named_schemas,
                projection_record,
                self.options,
            )
        if extract_record_type(projection_record) not in _RECORD_TYPES:
            return _read_py.read_data(
                decoder,
                writer_record,
                self._named_schemas,
                projection_record,
                self.options,
            )

        # Preserve fastavro's top-level schema resolution (record names and
        # aliases) before doing field-by-field projection.
        _read_py.match_schemas(writer_record, projection_record, self._named_schemas)

        reader_fields = {field["name"]: field for field in projection_record["fields"]}
        alias_fields: Dict[str, Dict[str, Any]] = {}
        for field in projection_record["fields"]:
            for alias in field.get("aliases", []) or []:
                alias_fields[alias] = field

        record: Dict[str, Any] = {}
        matched: set = set()
        for writer_field in writer_record["fields"]:
            reader_field = reader_fields.get(writer_field["name"]) or alias_fields.get(
                writer_field["name"]
            )
            if reader_field is not None:
                matched.add(reader_field["name"])
                record[reader_field["name"]] = _read_py.read_data(
                    decoder,
                    writer_field["type"],
                    self._named_schemas,
                    reader_field["type"],
                    self.options,
                )
            else:
                _discard_value(
                    decoder,
                    stream,
                    writer_field["type"],
                    self._named_schemas,
                    path=writer_field["name"],
                )
        for reader_field in projection_record["fields"]:
            if reader_field["name"] not in matched:
                if "default" in reader_field:
                    record[reader_field["name"]] = _read_py._read_default_value(
                        reader_field["type"],
                        reader_field["default"],
                        self._named_schemas["reader"],
                    )
                else:
                    raise _read_py.SchemaResolutionError(
                        f"No default value for field {reader_field['name']} in "
                        f"{projection_record.get('name')}"
                    )
        return record

    def _iterate_records(self) -> Iterator[Dict[str, Any]]:
        frame_decoder = BinaryDecoder(self._source)
        while True:
            count = self._read_frame_count(frame_decoder)
            if count is None:
                return
            block_size = frame_decoder.read_long()
            stream = self._make_stream(block_size)
            block_decoder = BinaryDecoder(stream)
            for _ in range(count):
                yield self._project_record(block_decoder, stream)
            self._verify_sync()

    def blocks(self) -> Iterator[BlockProjection]:
        """Iterate blocks with an explicit per-block status.

        A failure inside one block is captured on the BlockProjection and the
        pass recovers the frame and continues with the next legal adjacent
        block.
        """
        frame_decoder = BinaryDecoder(self._source)
        block_index = 0
        while True:
            count = self._read_frame_count(frame_decoder)
            if count is None:
                return
            block = BlockProjection(index=block_index, num_records=count)
            stream: Any = None
            try:
                block_size = frame_decoder.read_long()
                stream = self._make_stream(block_size)
                block.source_bytes = self._source.bytes_read
                block_decoder = BinaryDecoder(stream)
                for _ in range(count):
                    block.records.append(self._project_record(block_decoder, stream))
            except (EOFError, ValueError, zlib.error, ProjectionError) as exc:
                block.status = "error"
                block.error = exc
                try:
                    if isinstance(stream, _WindowedBlockStream):
                        stream.drain_input()
                except Exception:
                    pass
            try:
                block.sync_valid = self._verify_sync()
            except (EOFError, ValueError, ProjectionError) as exc:
                block.status = "error"
                if block.error is None:
                    block.error = exc
                block.sync_valid = False
            yield block
            block_index += 1


class _MaterializedBlockStream:
    """Fallback stream backed by a fully decompressed block (rare codecs)."""

    def __init__(
        self, codec: str, payload: bytes, named_schemas: Dict[str, Dict[str, Any]]
    ):
        import bz2
        import lzma
        from io import BytesIO

        if codec == "bzip2":
            decompressed = bz2.decompress(payload)
        elif codec == "xz":
            decompressed = lzma.decompress(payload)
        else:
            framed = _encode_varint(len(payload)) + payload
            decoder = BinaryDecoder(BytesIO(framed))
            block_reader = _read_py.BLOCK_READERS.get(codec)
            if block_reader is None:
                raise ProjectionFormatError(f"unsupported Avro codec {codec!r}")
            decompressed = block_reader(decoder).read()
        self._fo = BytesIO(decompressed)

    def read(self, n: int = -1) -> bytes:
        return self._fo.read(n)

    def discard(self, size: int, *, what: str = "skipped value") -> None:
        self._fo.read(size)


def _encode_varint(value: int) -> bytes:
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def read_projection(
    source: Any,
    projection: Optional[Any] = None,
    fields: Optional[Sequence[str]] = None,
    **options: Any,
) -> ProjectionReader:
    """Read an Avro container with bounded field projection.

    projection is a reader schema (as accepted by fastavro.reader); fields is
    a convenience list of top-level field names.  With neither, the full
    schema is returned.  The returned ProjectionReader is an iterator of
    record dictionaries.
    """
    return ProjectionReader(source, projection=projection, fields=fields, **options)


def try_bounded_projection(
    source: Any,
    reader_schema: Any,
    options: Optional[Dict[str, Any]] = None,
) -> Optional[ProjectionReader]:
    """Return a bounded reader when reader_schema is a record projection.

    Integration hook used by fastavro._read_py.reader so the existing entry
    point gains bounded projection without changing unprojected reads or
    unsupported schema shapes.
    """
    if reader_schema is None:
        return None
    try:
        record_type = extract_record_type(reader_schema)
    except Exception:
        return None
    if record_type not in _RECORD_TYPES:
        return None
    return ProjectionReader(source, projection=reader_schema, **(options or {}))
