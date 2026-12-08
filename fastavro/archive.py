"""Versioned, recoverable append archive built on Avro containers.

The first generation is an existing Avro file and is treated as an immutable
prefix.  New batches are written as complete Avro generations at the current
commit boundary.  A small JSONL journal records batch identity, sequence range,
byte range and digest so an interrupted batch can be retried without duplicating
or exposing an uncommitted batch.
"""

from __future__ import annotations

import copy
import hashlib
import json
import os
import uuid
from dataclasses import asdict, dataclass, field
from io import BytesIO
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Sequence, Tuple

from ._read_common import MAGIC, SYNC_SIZE
from ._read_py import reader as avro_reader
from ._write_py import writer as avro_writer

HISTORY_READ_LIMIT = 256 * 1024
JOURNAL_VERSION = 1
DEFAULT_SEQUENCE_FIELD = "sequence"
ORIGIN_FIELD = "origin"


class ArchiveError(Exception):
    """Base class for archive contract failures."""


class HistoryReadBudgetExceeded(ArchiveError):
    """Preparing or recovering the legacy prefix would read too many bytes."""


class ArchiveFidelityError(ArchiveError):
    """A batch cannot be encoded while preserving its requested fields."""


@dataclass(frozen=True)
class LegacyPrefixInfo:
    prefix_size: int
    record_count: int
    block_count: int
    bytes_read: int
    codec: str
    writer_schema: Any


@dataclass
class AppendResult:
    committed: bool
    batch_id: str
    status: str
    sequence_values: List[Any] = field(default_factory=list)
    origins: List[Optional[str]] = field(default_factory=list)
    visible: bool = False
    generation: int = 0
    offset: Optional[int] = None
    length: Optional[int] = None
    digest: Optional[str] = None
    reason: Optional[str] = None
    retryable: bool = False
    history_bytes_read: int = 0
    legacy_prefix_size: Optional[int] = None

    @property
    def ok(self) -> bool:
        return self.committed

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class ArchiveEntry:
    sequence: Any
    origin: Optional[str]
    batch_id: Optional[str]
    generation: int
    record: Dict[str, Any]
    source: str
    visible: bool = True
    offset: Optional[int] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "sequence": self.sequence,
            "origin": self.origin,
            "batch_id": self.batch_id,
            "generation": self.generation,
            "record": self.record,
            "source": self.source,
            "visible": self.visible,
            "offset": self.offset,
        }


@dataclass
class ArchiveReadResult:
    entries: List[ArchiveEntry]

    @property
    def records(self) -> List[Dict[str, Any]]:
        return [entry.record for entry in self.entries]

    def to_dict(self) -> Dict[str, Any]:
        return {"entries": [entry.to_dict() for entry in self.entries]}


class _CountingReader:
    def __init__(self, path: Path, read_limit: int):
        self._file = open(path, "rb", buffering=0)
        self.read_limit = read_limit
        self.bytes_read = 0

    def read(self, n: int = -1) -> bytes:
        if n is None or n < 0:
            data = self._file.read()
        else:
            data = self._file.read(n)
        self.bytes_read += len(data)
        if self.bytes_read > self.read_limit:
            raise HistoryReadBudgetExceeded(
                f"legacy history read {self.bytes_read} bytes exceeds {self.read_limit}"
            )
        return data

    def seekable(self) -> bool:
        return True

    def seek(self, offset: int, whence: int = os.SEEK_SET) -> int:
        return self._file.seek(offset, whence)

    def tell(self) -> int:
        return self._file.tell()

    def close(self) -> None:
        self._file.close()

    def __enter__(self) -> "_CountingReader":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()


class _BoundedReader:
    def __init__(self, raw: Any, limit: int):
        self.raw = raw
        self.remaining = limit

    def read(self, n: int = -1) -> bytes:
        if self.remaining <= 0:
            return b""
        if n is None or n < 0:
            n = self.remaining
        n = min(n, self.remaining)
        data = self.raw.read(n)
        self.remaining -= len(data)
        return data

    def seekable(self) -> bool:
        return getattr(self.raw, "seekable", lambda: True)()

    def seek(self, offset: int, whence: int = os.SEEK_SET) -> int:
        return self.raw.seek(offset, whence)

    def tell(self) -> int:
        return self.raw.tell()


def _json_default(value: Any) -> Any:
    if isinstance(value, bytes):
        return {"__fastavro_bytes_hex__": value.hex()}
    if isinstance(value, (set, tuple)):
        return list(value)
    if hasattr(value, "isoformat"):
        return value.isoformat()
    raise TypeError(f"Object of type {type(value).__name__} is not JSON serializable")


def canonical_digest(value: Any) -> str:
    payload = json.dumps(
        value,
        sort_keys=True,
        ensure_ascii=False,
        separators=(",", ":"),
        default=_json_default,
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def digest_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _write_all(file_obj: Any, data: bytes) -> None:
    view = memoryview(data)
    while view:
        written = file_obj.write(view)
        if not written:
            raise OSError("short write while appending archive generation")
        view = view[written:]


def scan_legacy_prefix(
    path: os.PathLike[str] | str,
    *,
    read_limit: int = HISTORY_READ_LIMIT,
) -> LegacyPrefixInfo:
    """Scan Avro block framing without decoding or copying record bodies.

    Block payloads and sync markers are skipped with seeks.  Only block header
    varints and a small boundary probe are read.
    """
    archive_path = Path(path)
    with _CountingReader(archive_path, read_limit) as meter:
        reader = avro_reader(meter)
        decoder = reader.decoder
        record_count = 0
        block_count = 0
        prefix_size = archive_path.stat().st_size

        while True:
            try:
                block_records = decoder.read_long()
            except EOFError:
                break
            try:
                block_bytes = decoder.read_long()
            except EOFError:
                break

            if block_records < 0 or block_bytes < 0:
                raise ArchiveError("negative Avro block framing in legacy prefix")

            record_count += block_records
            block_count += 1
            decoder.fo.seek(block_bytes + SYNC_SIZE, os.SEEK_CUR)
            after_sync = decoder.fo.tell()
            probe = meter.read(len(MAGIC))
            if probe == MAGIC:
                prefix_size = after_sync
                break
            decoder.fo.seek(after_sync, os.SEEK_SET)
            prefix_size = after_sync
            if not probe:
                break

        return LegacyPrefixInfo(
            prefix_size=prefix_size,
            record_count=record_count,
            block_count=block_count,
            bytes_read=meter.bytes_read,
            codec=reader.codec,
            writer_schema=reader.writer_schema,
        )


def _avro_type(value: Any) -> str | Dict[str, Any]:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, int):
        return "long"
    if isinstance(value, float):
        return "double"
    if isinstance(value, str):
        return "string"
    if isinstance(value, bytes):
        return "bytes"
    if isinstance(value, list):
        item_types = [_avro_type(item) for item in value]
        item_type = _merge_types(item_types) if item_types else "null"
        return {"type": "array", "items": item_type}
    if isinstance(value, dict):
        if not value:
            return {"type": "map", "values": "null"}
        value_types = [_avro_type(item) for item in value.values()]
        return {"type": "map", "values": _merge_types(value_types)}
    raise ArchiveFidelityError(f"unsupported Avro value type: {type(value).__name__}")


def _merge_types(types: Sequence[Any]) -> Any:
    unique: List[Any] = []
    for item_type in types:
        if item_type not in unique:
            unique.append(item_type)
    if len(unique) == 1:
        return unique[0]
    if "null" in unique:
        ordered = ["null"] + [item for item in unique if item != "null"]
    else:
        ordered = unique
    return ordered


def infer_batch_schema(
    records: Sequence[Dict[str, Any]],
    *,
    name: str = "VersionedSampleBatch",
    sequence_field: str = DEFAULT_SEQUENCE_FIELD,
) -> Dict[str, Any]:
    keys: List[str] = []
    for record in records:
        for key in record:
            if key not in keys:
                keys.append(key)

    fields: List[Dict[str, Any]] = []
    for key in keys:
        observed = [_avro_type(record[key]) for record in records if key in record]
        if len(observed) < len(records):
            observed.append("null")
        field_type = _merge_types(observed)
        field: Dict[str, Any] = {"name": key, "type": field_type}
        if isinstance(field_type, list) and "null" in field_type:
            field["default"] = None
        fields.append(field)

    if sequence_field not in keys:
        fields.append({"name": sequence_field, "type": "long"})

    return {
        "type": "record",
        "name": name,
        "namespace": "fastavro.archive",
        "fields": fields,
    }


def ensure_batch_schema(
    schema: Optional[Dict[str, Any]],
    records: Sequence[Dict[str, Any]],
) -> Dict[str, Any]:
    """Return a record schema containing every encoded batch field."""

    if schema is None:
        return infer_batch_schema(records)
    if not isinstance(schema, dict) or schema.get("type") != "record":
        raise ArchiveFidelityError("a batch schema must describe an Avro record")

    effective_schema = copy.deepcopy(schema)
    fields = effective_schema.setdefault("fields", [])
    field_names = {
        field["name"] for field in fields if isinstance(field, dict) and "name" in field
    }

    missing_keys: List[str] = []
    for record in records:
        for key in record:
            if key not in field_names and key not in missing_keys:
                missing_keys.append(key)

    for key in missing_keys:
        observed = [_avro_type(record[key]) for record in records if key in record]
        if len(observed) < len(records):
            observed.append("null")
        field_type = _merge_types(observed)
        field: Dict[str, Any] = {"name": key, "type": field_type}
        if isinstance(field_type, list) and "null" in field_type:
            field["default"] = None
        fields.append(field)
        field_names.add(key)

    return effective_schema


class VersionedArchive:
    """Append-only archive with explicit generation and batch commit semantics."""

    def __init__(
        self,
        path: os.PathLike[str] | str,
        *,
        journal_path: Optional[os.PathLike[str] | str] = None,
        history_read_limit: int = HISTORY_READ_LIMIT,
    ):
        self.path = Path(path)
        self.journal_path = (
            Path(journal_path)
            if journal_path
            else Path(str(self.path) + ".journal.jsonl")
        )
        self.history_read_limit = history_read_limit
        self.history_bytes_read = 0

    def _append_journal(self, event: Dict[str, Any]) -> None:
        self.journal_path.parent.mkdir(parents=True, exist_ok=True)
        with open(self.journal_path, "a", encoding="utf-8") as journal:
            journal.write(
                json.dumps(
                    event, ensure_ascii=False, sort_keys=True, separators=(",", ":")
                )
                + "\n"
            )
            journal.flush()
            os.fsync(journal.fileno())

    def _replay_journal(self) -> Dict[str, Any]:
        events: List[Dict[str, Any]] = []
        if self.journal_path.exists():
            with open(self.journal_path, "r", encoding="utf-8") as journal:
                for line in journal:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        event = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    if isinstance(event, dict):
                        events.append(event)

        latest: Dict[str, Dict[str, Any]] = {}
        for event in events:
            batch_id = event.get("batch_id")
            if batch_id:
                latest[batch_id] = event

        committed = {
            batch_id: event
            for batch_id, event in latest.items()
            if event.get("type") == "committed"
        }
        base = None
        for event in reversed(events):
            if isinstance(event.get("base"), dict):
                base = event["base"]
                break

        committed_end = None
        for event in reversed(events):
            if event.get("type") == "committed" and event.get(("offset")) is not None:
                committed_end = event["offset"] + event["length"]
                break

        return {
            "events": events,
            "latest": latest,
            "committed": committed,
            "base": base,
            "committed_end": committed_end,
        }

    def _legacy_info(self, state: Optional[Dict[str, Any]] = None) -> LegacyPrefixInfo:
        if state and state.get("base"):
            base = state["base"]
            return LegacyPrefixInfo(
                prefix_size=int(base["prefix_size"]),
                record_count=int(base["record_count"]),
                block_count=int(base.get("block_count", 0)),
                bytes_read=int(base.get("bytes_read", 0)),
                codec=base.get("codec", "null"),
                writer_schema=base.get(("writer_schema")),
            )
        info = scan_legacy_prefix(self.path, read_limit=self.history_read_limit)
        return info

    def _read_region(self, offset: int, length: int) -> bytes:
        with open(self.path, "rb") as archive:
            archive.seek(offset)
            data = archive.read(length)
        if len(data) != length:
            raise ArchiveError(
                f"archive region at {offset} is short: {len(data)}/{length}"
            )
        return data

    def _valid_generation(self, data: bytes) -> bool:
        try:
            list(avro_reader(BytesIO(data)))
            return True
        except Exception:
            return False

    def _repair_pending(self, state: Dict[str, Any]) -> Dict[str, Any]:
        for batch_id, event in list(state["latest"].items()):
            if event.get("type") != "prepared":
                continue

            offset = int(event["offset"])
            length = int(event["length"])
            expected_digest = event["segment_sha256"]
            actual_size = self.path.stat().st_size if self.path.exists() else 0

            if actual_size >= offset + length:
                region = self._read_region(offset, length)
                if digest_bytes(region) == expected_digest and self._valid_generation(
                    region
                ):
                    committed = dict(event)
                    committed["type"] = "committed"
                    committed["recovered"] = True
                    self._append_journal(committed)
                    continue

            if self.path.exists() and actual_size > offset:
                with open(self.path, "r+b") as archive:
                    archive.truncate(offset)
                    archive.flush()
                    os.fsync(archive.fileno())
            elif not self.path.exists():
                raise ArchiveError(
                    f"archive path is missing while recovering {batch_id}"
                )

            self._append_journal(
                {
                    "type": "aborted",
                    "version": JOURNAL_VERSION,
                    "batch_id": batch_id,
                    "reason": "incomplete_or_invalid_generation",
                    "offset": offset,
                }
            )

        return self._replay_journal()

    def _prepare_records(
        self,
        records: Sequence[Dict[str, Any]],
        schema: Optional[Dict[str, Any]],
        sequence_field: Optional[str],
    ) -> Tuple[Dict[str, Any], List[Any], List[Optional[str]], Dict[str, Any]]:
        if isinstance(records, dict) or not isinstance(records, Sequence):
            raise ArchiveFidelityError(
                "records must be a sequence of record dictionaries"
            )
        if not records:
            raise ArchiveFidelityError("a batch must contain at least one record")
        if any(not isinstance(record, dict) for record in records):
            raise ArchiveFidelityError("every batch record must be a dictionary")

        request_records_digest = canonical_digest(records)
        state = self._replay_journal()
        base_info = self._legacy_info(state)
        committed_record_count = sum(
            int(event.get("record_count", 0))
            for event in state["events"]
            if event.get("type") == "committed"
        )
        auto_sequence_field = sequence_field or (
            DEFAULT_SEQUENCE_FIELD
            if any(DEFAULT_SEQUENCE_FIELD in record for record in records)
            else (
                "seq"
                if any("seq" in record for record in records)
                else DEFAULT_SEQUENCE_FIELD
            )
        )

        encoded_records: List[Dict[str, Any]] = []
        sequence_values: List[Any] = []
        origins: List[Optional[str]] = []
        next_sequence = base_info.record_count + committed_record_count + 1

        schema_fields = None
        if schema is not None:
            schema_fields = {field["name"] for field in schema.get("fields", [])}

        for index, record in enumerate(records):
            encoded = dict(record)
            if auto_sequence_field in encoded:
                sequence_value = encoded[auto_sequence_field]
            elif schema is None or (
                schema_fields is not None and auto_sequence_field in schema_fields
            ):
                sequence_value = next_sequence + index
                encoded[auto_sequence_field] = sequence_value
            else:
                sequence_value = next_sequence + index

            sequence_values.append(sequence_value)
            origin = encoded.get(ORIGIN_FIELD)
            origins.append(origin if isinstance(origin, str) else None)
            encoded_records.append(encoded)

        if schema is None:
            effective_schema = infer_batch_schema(
                encoded_records,
                sequence_field=auto_sequence_field,
            )
        else:
            effective_schema = ensure_batch_schema(schema, encoded_records)

        records_digest = canonical_digest(encoded_records)
        batch_id = ""
        plan = {
            "version": JOURNAL_VERSION,
            "request_records_sha256": request_records_digest,
            "records_sha256": records_digest,
            "sequence_field": auto_sequence_field,
            "sequence_values": sequence_values,
            "origin_field": ORIGIN_FIELD,
            "record_count": len(encoded_records),
            "schema": effective_schema,
            "origins": origins,
            "base": {
                "prefix_size": base_info.prefix_size,
                "record_count": base_info.record_count,
                "block_count": base_info.block_count,
                "bytes_read": base_info.bytes_read,
                "codec": base_info.codec,
            },
            "history_bytes_read": base_info.bytes_read,
        }
        return plan, encoded_records, sequence_values, origins

    def append_batch(
        self,
        records: Sequence[Dict[str, Any]],
        *,
        batch_id: Optional[str] = None,
        schema: Optional[Dict[str, Any]] = None,
        sequence_field: Optional[str] = None,
        codec: str = "null",
        strict: bool = False,
    ) -> AppendResult:
        """Commit one idempotent batch at a single archive boundary."""
        requested_batch_id = str(batch_id or uuid.uuid4().hex)
        try:
            state = self._repair_pending(self._replay_journal())
            existing = state["latest"].get(requested_batch_id)
            if existing and existing.get("type") == "committed":
                plan, _, _, _ = self._prepare_records(records, schema, sequence_field)
                existing_request_digest = existing.get(
                    "request_records_sha256", existing.get("records_sha256")
                )
                if existing_request_digest != plan["request_records_sha256"]:
                    result = AppendResult(
                        committed=False,
                        batch_id=requested_batch_id,
                        status="conflict",
                        reason="batch_id was already committed with different records",
                        retryable=False,
                        history_bytes_read=plan["history_bytes_read"],
                        legacy_prefix_size=(
                            state["base"]["prefix_size"] if state.get("base") else None
                        ),
                    )
                    if strict:
                        raise ArchiveFidelityError(result.reason)
                    return result

                return AppendResult(
                    committed=True,
                    batch_id=requested_batch_id,
                    status="replayed",
                    sequence_values=list(existing.get("sequence_values", [])),
                    origins=list(existing.get("origins", [])),
                    visible=True,
                    generation=int(existing.get("generation", 0)),
                    offset=existing.get("offset"),
                    length=existing.get("length"),
                    digest=existing.get("segment_sha256"),
                    history_bytes_read=int(
                        existing.get("base", {}).get("bytes_read", 0)
                    ),
                    legacy_prefix_size=existing.get("base", {}).get("prefix_size"),
                )

            plan, encoded_records, sequence_values, origins = self._prepare_records(
                records, schema, sequence_field
            )
            state = self._replay_journal()
            committed_end = state["committed_end"]
            if committed_end is None:
                committed_end = plan["base"]["prefix_size"]

            actual_size = self.path.stat().st_size if self.path.exists() else 0
            if actual_size < committed_end:
                raise ArchiveError(
                    f"archive size {actual_size} is before commit boundary {committed_end}"
                )
            if actual_size > committed_end:
                with open(self.path, "r+b") as archive:
                    archive.truncate(committed_end)
                    archive.flush()
                    os.fsync(archive.fileno())

            generation = len(state["committed"]) + 1
            sync_marker = hashlib.sha256(
                f"fastavro-archive:{requested_batch_id}".encode("utf-8")
            ).digest()[:SYNC_SIZE]
            buffer = BytesIO()
            avro_writer(
                buffer,
                plan["schema"],
                encoded_records,
                codec=codec,
                sync_marker=sync_marker,
                sync_interval=max(SYNC_SIZE * 16, len(encoded_records) * 4096),
            )
            segment = buffer.getvalue()
            segment_digest = digest_bytes(segment)

            prepared_event = {
                **plan,
                "type": "prepared",
                "batch_id": requested_batch_id,
                "generation": generation,
                "offset": committed_end,
                "length": len(segment),
                "segment_sha256": segment_digest,
            }
            self._append_journal(prepared_event)

            with open(self.path, "r+b") as archive:
                archive.seek(committed_end)
                _write_all(archive, segment)
                archive.flush()
                os.fsync(archive.fileno())

            verified = self._read_region(committed_end, len(segment))
            if digest_bytes(verified) != segment_digest:
                raise ArchiveError("committed generation digest verification failed")

            committed_event = {
                **prepared_event,
                "type": "committed",
                "committed_at": uuid.uuid4().hex,
            }
            self._append_journal(committed_event)

            return AppendResult(
                committed=True,
                batch_id=requested_batch_id,
                status="committed",
                sequence_values=sequence_values,
                origins=origins,
                visible=True,
                generation=generation,
                offset=committed_end,
                length=len(segment),
                digest=segment_digest,
                history_bytes_read=plan["history_bytes_read"],
                legacy_prefix_size=plan["base"]["prefix_size"],
            )
        except (ArchiveError, OSError, ValueError, TypeError) as exc:
            result = AppendResult(
                committed=False,
                batch_id=str(requested_batch_id),
                status="uncommitted",
                reason=f"{type(exc).__name__}: {exc}",
                retryable=True,
                history_bytes_read=self.history_bytes_read or 0,
            )
            if strict:
                raise
            return result

    def recover(self) -> Dict[str, Any]:
        state = self._repair_pending(self._replay_journal())
        return self.status(state=state)

    def status(self, state: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        state = state or self._replay_journal()
        base_info = self._legacy_info(state)
        return {
            "path": str(self.path),
            "journal_path": str(self.journal_path),
            "format": "fastavro.versioned-archive/1",
            "legacy_prefix_size": base_info.prefix_size,
            "legacy_record_count": base_info.record_count,
            "history_bytes_read": base_info.bytes_read,
            "committed_batches": sorted(state["committed"].keys()),
            "pending_batches": [
                batch_id
                for batch_id, event in state["latest"].items()
                if event.get("type") == "prepared"
            ],
            "journal_bytes": (
                self.journal_path.stat().st_size if self.journal_path.exists() else 0
            ),
        }

    def _committed_events_in_order(self, state: Dict[str, Any]) -> List[Dict[str, Any]]:
        return [event for event in state["events"] if event.get("type") == "committed"]

    def legacy_entries(self) -> Iterator[ArchiveEntry]:
        state = self._replay_journal()
        info = self._legacy_info(state)
        with open(self.path, "rb") as archive:
            bounded = _BoundedReader(archive, info.prefix_size)
            for index, record in enumerate(avro_reader(bounded), start=1):
                yield ArchiveEntry(
                    sequence=index,
                    origin=None,
                    batch_id=None,
                    generation=0,
                    record=record,
                    source="legacy",
                    offset=0,
                )

    def entries(self) -> Iterator[ArchiveEntry]:
        yield from self.legacy_entries()

        state = self._replay_journal()
        events = self._committed_events_in_order(state)

        for event in events:
            region = self._read_region(int(event["offset"]), int(event["length"]))
            records = list(avro_reader(BytesIO(region)))
            sequences = event.get("sequence_values", [])
            origins = event.get("origins", [])
            for index, record in enumerate(records):
                sequence = (
                    sequences[index]
                    if index < len(sequences)
                    else record.get(event.get("sequence_field", DEFAULT_SEQUENCE_FIELD))
                )
                origin = record.get(ORIGIN_FIELD)
                if origin is None and index < len(origins):
                    origin = origins[index]
                yield ArchiveEntry(
                    sequence=sequence,
                    origin=origin if isinstance(origin, str) else None,
                    batch_id=event.get("batch_id"),
                    generation=int(event.get("generation", 1)),
                    record=record,
                    source="batch",
                    visible=event.get("type") == "committed",
                    offset=int(event["offset"]),
                )

    def read(self) -> ArchiveReadResult:
        return ArchiveReadResult(entries=list(self.entries()))

    def read_legacy_records(self) -> List[Dict[str, Any]]:
        return [entry.record for entry in self.legacy_entries()]


def append_batch(
    path: os.PathLike[str] | str,
    records: Sequence[Dict[str, Any]],
    *,
    batch_id: Optional[str] = None,
    schema: Optional[Dict[str, Any]] = None,
    sequence_field: Optional[str] = None,
    **archive_kwargs: Any,
) -> AppendResult:
    return VersionedArchive(path, **archive_kwargs).append_batch(
        records,
        batch_id=batch_id,
        schema=schema,
        sequence_field=sequence_field,
    )


def read_archive(
    path: os.PathLike[str] | str, **archive_kwargs: Any
) -> ArchiveReadResult:
    return VersionedArchive(path, **archive_kwargs).read()


def read_legacy_prefix(
    path: os.PathLike[str] | str, **archive_kwargs: Any
) -> List[Dict[str, Any]]:
    return VersionedArchive(path, **archive_kwargs).read_legacy_records()
