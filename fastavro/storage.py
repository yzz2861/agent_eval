"""Streaming Avro delivery for outputs with short writes or sudden failures.

The regular fastavro.writer entry point is byte-compatible with ordinary file
objects.  This module adds an explicit delivery layer for controlled remote
sinks which confirm only a small number of bytes per call and may fail in the
middle of an Avro block.

The writer never accumulates the complete archive.  Its only large buffers are
the normal Avro block buffer and small transport chunks.  Checkpoint state is
kept at block granularity; after a failure, the persisted prefix can be
verified directly from the output without rereading the record source.
"""

from __future__ import annotations

from binascii import crc32
from dataclasses import dataclass, field
from io import BytesIO
from typing import Any, Dict, List, Optional

from ._write_py import Writer as PurePythonWriter
from .io.short_write import ShortWriteError, ShortWriteOutput
from .read import SYNC_SIZE, block_reader

__all__ = [
    "BlockRange",
    "ControlledShortWriteOutput",
    "PrefixVerification",
    "ShortWriteError",
    "ShortWriteOutput",
    "VerifiedBlockRange",
    "WriteCheckpoint",
    "inspect_failed_delivery",
    "verify_avro_prefix",
    "write_checked_avro",
    "write_resilient_avro",
]


def durable_size(output: Any) -> Optional[int]:
    """Return the number of bytes demonstrably present in output."""
    for attribute in (
        "durable_size",
        "confirmed_size",
        "written_size",
        "accepted_byte_count",
    ):
        value = getattr(output, attribute, None)
        if callable(value):
            try:
                value = value()
            except Exception:
                continue
        if isinstance(value, int) and not isinstance(value, bool) and value >= 0:
            return value

    getvalue = getattr(output, "getvalue", None)
    if callable(getvalue):
        try:
            return len(getvalue())
        except Exception:
            pass

    tell = getattr(output, "tell", None)
    if callable(tell):
        try:
            return tell()
        except Exception:
            pass

    return None


@dataclass
class BlockRange:
    """A block frame range in the delivered Avro byte stream."""

    index: int
    record_count: int
    start: int
    end: Optional[int] = None
    size: Optional[int] = None
    crc32: Optional[int] = None
    durable_end: Optional[int] = None
    valid: bool = True
    error: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "index": self.index,
            "record_count": self.record_count,
            "start": self.start,
            "end": self.end,
            "size": self.size,
            "crc32": self.crc32,
            "durable_end": self.durable_end,
            "valid": self.valid,
            "error": self.error,
        }


@dataclass
class WriteCheckpoint:
    """Mutable block-level progress for one archive delivery."""

    status: str = "new"
    header_end: Optional[int] = None
    completed_block_count: int = 0
    confirmed_offset: int = 0
    durable_offset: Optional[int] = None
    last_completed_block: Optional[BlockRange] = None
    active_block: Optional[BlockRange] = None
    error_type: Optional[str] = None
    error_message: Optional[str] = None
    failure_detail: Optional[Dict[str, Any]] = None
    active_crc: int = field(default=0, init=False, repr=False)
    sink: Optional[ShortWriteOutput] = field(default=None, init=False, repr=False)

    def attach(self, sink: ShortWriteOutput) -> None:
        self.sink = sink

    def observe(self, chunk: memoryview) -> None:
        if self.active_block is not None:
            self.active_crc = crc32(chunk, self.active_crc) & 0xFFFFFFFF

    def begin_block(self, index: int, record_count: int, start: int) -> None:
        self.active_block = BlockRange(
            index=index,
            record_count=record_count,
            start=start,
            durable_end=start,
        )
        self.active_crc = 0
        self.status = "writing"

    def complete_block(self, end: int) -> None:
        block = self.active_block
        if block is None:
            raise RuntimeError("cannot complete a block without an active block")
        block.end = end
        block.size = end - block.start
        block.crc32 = self.active_crc
        block.durable_end = end
        block.valid = True
        self.last_completed_block = block
        self.completed_block_count += 1
        self.active_block = None
        self.active_crc = 0
        self.confirmed_offset = end

    def fail(
        self, exc: BaseException, sink: Optional[ShortWriteOutput] = None
    ) -> "WriteCheckpoint":
        self.status = "failed"
        self.error_type = type(exc).__name__
        self.error_message = str(exc)
        self.failure_detail = {
            "exception_type": self.error_type,
            "message": self.error_message,
        }
        if sink is not None:
            self.confirmed_offset = sink.confirmed_offset
            observed = durable_size(sink)
            self.durable_offset = (
                observed if observed is not None else sink.confirmed_offset
            )
        elif self.durable_offset is None:
            self.durable_offset = self.confirmed_offset

        if self.active_block is not None:
            self.active_block.durable_end = self.durable_offset
            self.active_block.valid = False
            self.active_block.error = self.error_type
        if sink is not None and sink.last_error is not None:
            self.failure_detail["adapter_error_type"] = type(sink.last_error).__name__
        return self

    def mark_complete(
        self, sink: Optional[ShortWriteOutput] = None
    ) -> "WriteCheckpoint":
        self.status = "complete"
        if sink is not None:
            self.confirmed_offset = sink.confirmed_offset
            self.durable_offset = sink.confirmed_offset
        if self.header_end is None:
            self.header_end = self.confirmed_offset
        return self

    def to_dict(self) -> Dict[str, Any]:
        return {
            "status": self.status,
            "header_end": self.header_end,
            "completed_block_count": self.completed_block_count,
            "confirmed_offset": self.confirmed_offset,
            "durable_offset": self.durable_offset,
            "last_completed_block": (
                self.last_completed_block.to_dict()
                if self.last_completed_block is not None
                else None
            ),
            "active_block": (
                self.active_block.to_dict() if self.active_block is not None else None
            ),
            "error_type": self.error_type,
            "error_message": self.error_message,
            "failure_detail": self.failure_detail,
        }


@dataclass
class VerifiedBlockRange:
    """A block range recovered from a persisted Avro prefix."""

    index: int
    offset: int
    end: int
    size: int
    record_count: int
    records_decoded: int
    crc32: Optional[int] = None
    valid: bool = True
    error: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "index": self.index,
            "offset": self.offset,
            "end": self.end,
            "size": self.size,
            "record_count": self.record_count,
            "records_decoded": self.records_decoded,
            "crc32": self.crc32,
            "valid": self.valid,
            "error": self.error,
        }


@dataclass
class PrefixVerification:
    """Result of independently checking the bytes already on the medium."""

    blocks: List[VerifiedBlockRange]
    complete_block_count: int
    verified_end: Optional[int]
    durable_offset: Optional[int]
    tail_size: Optional[int]
    reader_error: Optional[Dict[str, str]] = None
    checkpoint_match: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return {
            "blocks": [block.to_dict() for block in self.blocks],
            "complete_block_count": self.complete_block_count,
            "verified_end": self.verified_end,
            "durable_offset": self.durable_offset,
            "tail_size": self.tail_size,
            "reader_error": self.reader_error,
            "checkpoint_match": self.checkpoint_match,
        }


class ControlledShortWriteOutput(BytesIO):
    """Deterministic model of a medium granting at most grant bytes per call."""

    def __init__(
        self,
        grant: int = 27,
        *,
        fail_at_offset: Optional[int] = None,
        fail_on_call: Optional[int] = None,
        error: Optional[BaseException] = None,
    ) -> None:
        super().__init__()
        if grant <= 0:
            raise ValueError("grant must be positive")
        self.grant = grant
        self.fail_at_offset = fail_at_offset
        self.fail_on_call = fail_on_call
        self.error = error or ConnectionError("controlled short-write output failed")
        self.call_count = 0
        self.max_request_size = 0
        self.accepted_byte_count = 0
        self._failure_raised = False

    @property
    def durable_size(self) -> int:
        return len(self.getvalue())

    def write(self, data: Any) -> int:
        chunk = memoryview(data)
        requested_size = len(chunk)
        self.call_count += 1
        self.max_request_size = max(self.max_request_size, requested_size)

        if (
            self.fail_on_call is not None
            and self.call_count == self.fail_on_call
            and not self._failure_raised
        ):
            self._failure_raised = True
            raise self.error

        accepted_chunk = chunk[: self.grant]

        if self.fail_at_offset is not None and not self._failure_raised:
            remaining = self.fail_at_offset - self.accepted_byte_count
            if remaining <= len(accepted_chunk):
                accepted_chunk = accepted_chunk[: max(0, remaining)]
                accepted_size = super().write(accepted_chunk)
                self.accepted_byte_count += accepted_size
                self._failure_raised = True
                raise self.error

        accepted_size = super().write(accepted_chunk)
        self.accepted_byte_count += accepted_size
        return accepted_size


class CheckpointedAvroWriter(PurePythonWriter):
    """Pure-Python Avro Writer that records exact completed block frames."""

    def __init__(
        self,
        sink: ShortWriteOutput,
        schema: Any,
        *,
        checkpoint: WriteCheckpoint,
        codec: str = "null",
        sync_interval: int = 1000 * SYNC_SIZE,
        metadata: Optional[Dict[str, str]] = None,
        validator: bool = False,
        sync_marker: bytes = b"",
        codec_compression_level: Optional[int] = None,
        options: Optional[Dict[str, bool]] = None,
    ) -> None:
        self._checkpoint = checkpoint
        checkpoint.attach(sink)
        super().__init__(
            sink,
            schema,
            codec=codec,
            sync_interval=sync_interval,
            metadata=metadata,
            validator=validator,
            sync_marker=sync_marker,
            compression_level=codec_compression_level,
            options=options or {},
        )
        checkpoint.header_end = sink.confirmed_offset
        checkpoint.status = "writing"

    def dump(self) -> None:
        checkpoint = self._checkpoint
        output = self.encoder._fo
        start = (
            output.confirmed_offset
            if isinstance(output, ShortWriteOutput)
            else output.tell()
        )
        checkpoint.begin_block(
            checkpoint.completed_block_count + 1,
            self.block_count,
            start,
        )
        try:
            super().dump()
        except Exception as exc:
            checkpoint.fail(
                exc, output if isinstance(output, ShortWriteOutput) else None
            )
            raise

        end = (
            output.confirmed_offset
            if isinstance(output, ShortWriteOutput)
            else output.tell()
        )
        checkpoint.complete_block(end)


def _range_crc32(source: Any, offset: int, size: int) -> Optional[int]:
    try:
        source.seek(offset)
        crc = 0
        remaining = size
        while remaining > 0:
            chunk = source.read(min(remaining, 65536))
            if not chunk:
                break
            crc = crc32(chunk, crc) & 0xFFFFFFFF
            remaining -= len(chunk)
        source.seek(offset + size)
        return crc
    except Exception:
        return None


def verify_avro_prefix(
    source: Any,
    checkpoint: Optional[WriteCheckpoint] = None,
    *,
    verify_records: bool = True,
    compute_crc: bool = True,
) -> PrefixVerification:
    """Verify complete Avro blocks already present in source.

    This reads only the delivered prefix.  It does not consume or require the
    original record generator.  A truncated final block is reported through
    reader_error and tail_size rather than being counted as complete.
    """
    if hasattr(source, "seek"):
        try:
            source.seek(0)
        except Exception:
            pass

    blocks: List[VerifiedBlockRange] = []
    reader_error: Optional[Dict[str, str]] = None

    try:
        reader = block_reader(source)
        for index, block in enumerate(reader, start=1):
            records_decoded = 0
            valid = True
            error: Optional[str] = None
            block_crc: Optional[int] = None

            try:
                if verify_records:
                    for _record in block:
                        records_decoded += 1
                if compute_crc:
                    block_crc = _range_crc32(source, block.offset, block.size)
            except Exception as exc:
                valid = False
                error = f"{type(exc).__name__}: {exc}"

            end = block.offset + block.size
            blocks.append(
                VerifiedBlockRange(
                    index=index,
                    offset=block.offset,
                    end=end,
                    size=block.size,
                    record_count=block.num_records,
                    records_decoded=records_decoded,
                    crc32=block_crc,
                    valid=valid,
                    error=error,
                )
            )

            if not valid:
                reader_error = {
                    "stage": "block_records",
                    "index": str(index),
                    "type": type(exc).__name__,
                    "message": str(exc),
                }
                break
    except Exception as exc:
        reader_error = {
            "stage": "block_framing",
            "type": type(exc).__name__,
            "message": str(exc),
        }

    valid_blocks = [block for block in blocks if block.valid]
    complete_block_count = len(valid_blocks)
    verified_end = valid_blocks[-1].end if valid_blocks else None
    if verified_end is None and checkpoint is not None:
        verified_end = checkpoint.header_end

    durable_offset = durable_size(source)
    tail_size = None
    if durable_offset is not None and verified_end is not None:
        tail_size = max(0, durable_offset - verified_end)

    checkpoint_match = False
    if (
        checkpoint is not None
        and checkpoint.last_completed_block is not None
        and valid_blocks
    ):
        last_verified = valid_blocks[-1]
        last_checkpoint = checkpoint.last_completed_block
        checkpoint_match = (
            last_verified.offset == last_checkpoint.start
            and last_verified.end == last_checkpoint.end
            and last_verified.record_count == last_checkpoint.record_count
        )

    return PrefixVerification(
        blocks=blocks,
        complete_block_count=complete_block_count,
        verified_end=verified_end,
        durable_offset=durable_offset,
        tail_size=tail_size,
        reader_error=reader_error,
        checkpoint_match=checkpoint_match,
    )


def inspect_failed_delivery(source: Any, checkpoint: WriteCheckpoint) -> Dict[str, Any]:
    """Return a JSON-serializable failure and prefix verification report."""
    verification = verify_avro_prefix(source, checkpoint)
    return {
        "checkpoint": checkpoint.to_dict(),
        "verification": verification.to_dict(),
    }


def write_resilient_avro(
    output: Any,
    schema: Any,
    records: Any,
    *,
    max_write_size: Optional[int] = 27,
    checkpoint: Optional[WriteCheckpoint] = None,
    codec: str = "null",
    sync_interval: int = 1000 * SYNC_SIZE,
    metadata: Optional[Dict[str, str]] = None,
    validator: bool = False,
    sync_marker: bytes = b"",
    codec_compression_level: Optional[int] = None,
    strict: bool = False,
    strict_allow_default: bool = False,
    disable_tuple_notation: bool = False,
) -> WriteCheckpoint:
    """Write an Avro archive to a short-writing controlled output.

    On success the bytes and block boundaries are identical to calling the
    regular fastavro.writer function with the same schema and options.  The
    returned checkpoint contains the exact final block range and streaming CRC.

    If the output raises, the same exception is re-raised with an
    avro_checkpoint attribute.  The checkpoint identifies the partial last
    block, while verify_avro_prefix checks all complete preceding blocks from
    the persisted output.
    """
    delivery_checkpoint = checkpoint or WriteCheckpoint()

    if isinstance(output, ShortWriteOutput):
        sink = output
        if sink._observer is None:
            sink._observer = delivery_checkpoint.observe
    else:
        sink = ShortWriteOutput(
            output,
            max_write_size=max_write_size,
            observer=delivery_checkpoint.observe,
        )

    options = {
        "strict": strict,
        "strict_allow_default": strict_allow_default,
        "disable_tuple_notation": disable_tuple_notation,
    }
    writer = CheckpointedAvroWriter(
        sink,
        schema,
        checkpoint=delivery_checkpoint,
        codec=codec,
        sync_interval=sync_interval,
        metadata=metadata,
        validator=validator,
        sync_marker=sync_marker,
        codec_compression_level=codec_compression_level,
        options=options,
    )

    try:
        for record in records:
            writer.write(record)
        writer.flush()
    except Exception as exc:
        delivery_checkpoint.fail(exc, sink)
        try:
            setattr(exc, "avro_checkpoint", delivery_checkpoint)
        except Exception:
            pass
        raise

    delivery_checkpoint.mark_complete(sink)
    return delivery_checkpoint


write_checked_avro = write_resilient_avro
deliver_avro_archive = write_resilient_avro
