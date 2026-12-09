"""Resumable, content-checked replication for ZODB transaction logs.

The legacy :meth:`ZODB.BaseStorage.copyTransactionsFrom` API is a one-shot
conversion.  Calling it again appends another physical copy of every source
transaction.  The replicator in this module keeps a durable source cursor,
skips transactions already present in the destination, and compares logical
transaction fingerprints before accepting an overlapping transaction.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from typing import Callable
from typing import Optional

from .POSException import UndoError
from .utils import z64

log = logging.getLogger("ZODB.replication")

STATE_VERSION = 1
DEFAULT_SEGMENT_SIZE = 1000
_FINGERPRINT_PREFIX = b"ZODB-replication-transaction-v1\n"


class ReplicationError(Exception):
    """Base class for replication failures."""


class CheckpointStateError(ReplicationError):
    """The durable replication cursor does not match this source."""


class TransactionContentConflict(ReplicationError):
    """The destination already contains the same transaction number with
    different logical content.
    """

    def __init__(
        self,
        tid: bytes,
        source_digest: str,
        target_digest: str,
        target_digests: Optional[list[str]] = None,
    ):
        self.tid = tid
        self.source_digest = source_digest
        self.target_digest = target_digest
        self.target_digests = target_digests or [target_digest]
        super().__init__(
            f"Transaction {tid.hex()} has conflicting content: "
            f"source={source_digest[:16]} target={target_digest[:16]}"
        )


class ReadMeter:
    """Count logical bytes returned by a source log file."""

    def __init__(self) -> None:
        self.bytes_read = 0
        self.read_calls = 0

    def record(self, size: int) -> None:
        self.read_calls += 1
        self.bytes_read += max(0, size)

    def wrap(self, stream: Any) -> "MeteredStream":
        return MeteredStream(stream, self)


class MeteredStream:
    """File-like wrapper that meters ``read()`` results."""

    def __init__(self, raw: Any, meter: ReadMeter) -> None:
        object.__setattr__(self, "_raw", raw)
        object.__setattr__(self, "_meter", meter)

    def read(self, size: int = -1) -> bytes:
        raw = object.__getattribute__(self, "_raw")
        meter = object.__getattribute__(self, "_meter")
        if size is None or size < 0:
            data = raw.read()
        else:
            data = raw.read(size)
        meter.record(len(data))
        return data

    def seek(self, *args: Any) -> Any:
        return object.__getattribute__(self, "_raw").seek(*args)

    def tell(self) -> int:
        return object.__getattribute__(self, "_raw").tell()

    def close(self) -> None:
        object.__getattribute__(self, "_raw").close()

    def __getattr__(self, name: str) -> Any:
        return getattr(object.__getattribute__(self, "_raw"), name)


def _hash_frame(hasher: Any, value: Optional[bytes]) -> None:
    if value is None:
        hasher.update(b"n")
        return
    if not isinstance(value, bytes):
        raise TypeError("transaction fields must be bytes or None")
    hasher.update(b"b")
    hasher.update(len(value).to_bytes(8, "big"))
    hasher.update(value)


def _hash_field(hasher: Any, name: str, value: Optional[bytes]) -> None:
    hasher.update(name.encode("ascii"))
    hasher.update(b"\0")
    _hash_frame(hasher, value)


def transaction_fingerprint(transaction: Any) -> tuple[str, list[Any]]:
    """Return a stable logical fingerprint and materialized records."""
    records = list(transaction)
    hasher = hashlib.sha256(_FINGERPRINT_PREFIX)
    _hash_field(hasher, "tid", bytes(transaction.tid))
    _hash_field(hasher, "user", getattr(transaction, "user", b""))
    description = getattr(transaction, "description", b"")
    _hash_field(hasher, "description", description)
    extension_bytes = getattr(transaction, "extension_bytes", None)
    if extension_bytes is None:
        extension_bytes = b""
    _hash_field(hasher, "extension", bytes(extension_bytes))

    for index, record in enumerate(records):
        hasher.update(b"record\0")
        hasher.update(index.to_bytes(4, "big"))
        _hash_field(hasher, "oid", bytes(record.oid))
        _hash_field(hasher, "record_tid", bytes(record.tid))
        _hash_field(hasher, "data", record.data)
        _hash_field(hasher, "data_txn", getattr(record, "data_txn", None))

    return hasher.hexdigest(), records


class ReplicationCheckpoint:
    """Durable cursor for one source/destination replication pair."""

    def __init__(self, path: Optional[os.PathLike[str] | str] = None,
                 *, source_key: Optional[str] = None) -> None:
        self.path = Path(path) if path is not None else None
        self.version = STATE_VERSION
        self.source_key = source_key
        self.next_position: Optional[int] = None
        self.last_tid: Optional[bytes] = None
        self.last_digest: Optional[str] = None
        self.confirmed_count = 0
        self.updated_at: Optional[float] = None

    @classmethod
    def load(cls, path: os.PathLike[str] | str) -> "ReplicationCheckpoint":
        checkpoint = cls(path)
        state_path = Path(path)
        if not state_path.exists():
            return checkpoint

        data = json.loads(state_path.read_text(encoding="utf-8"))
        if data.get("version") != STATE_VERSION:
            raise CheckpointStateError(
                "Unsupported replication checkpoint version: "
                f"{data.get('version')}"
            )

        checkpoint.source_key = data.get("source_key")
        checkpoint.next_position = data.get("next_position")
        tid = data.get("last_tid")
        checkpoint.last_tid = bytes.fromhex(tid) if tid else None
        checkpoint.last_digest = data.get("last_digest")
        checkpoint.confirmed_count = int(data.get("confirmed_count", 0))
        checkpoint.updated_at = data.get("updated_at")
        return checkpoint

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "source_key": self.source_key,
            "next_position": self.next_position,
            "last_tid": self.last_tid.hex() if self.last_tid else None,
            "last_digest": self.last_digest,
            "confirmed_count": self.confirmed_count,
            "updated_at": time.time(),
        }

    def save(self) -> None:
        if self.path is None:
            return

        self.updated_at = time.time()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        descriptor, temporary_name = tempfile.mkstemp(
            prefix=f".{self.path.name}.", suffix=".tmp", dir=self.path.parent
        )
        try:
            with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
                json.dump(self.to_dict(), stream, indent=2, sort_keys=True)
                stream.write("\n")
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary_name, self.path)
            self._fsync_directory()
        except BaseException:
            try:
                os.unlink(temporary_name)
            except FileNotFoundError:
                pass
            raise

    def _fsync_directory(self) -> None:
        try:
            descriptor = os.open(self.path.parent, os.O_RDONLY)
        except OSError:
            return
        try:
            os.fsync(descriptor)
        except OSError:
            pass
        finally:
            os.close(descriptor)


@dataclass
class ReplicationReport:
    source_key: str
    target_key: str
    checkpoint_path: Optional[str] = None
    segments: int = 0
    segment_index: int = 0
    transactions_seen: int = 0
    applied: int = 0
    skipped: int = 0
    source_bytes_read: int = 0
    source_read_calls: int = 0
    last_tid: Optional[bytes] = None
    last_position: Optional[int] = None
    elapsed: float = 0.0

    def as_dict(self) -> dict[str, Any]:
        result = dict(self.__dict__)
        result["last_tid"] = self.last_tid.hex() if self.last_tid else None
        return result


@dataclass
class SegmentProgress:
    index: int
    transaction_count: int
    applied: int
    skipped: int
    last_tid: bytes
    last_position: Optional[int]


@dataclass
class _ReplicationItem:
    transaction: Any
    digest: str
    records: list[Any]
    position: Optional[int]
    tid: bytes


class ZODBReplicationSource:
    """Adapt a ZODB storage or FileStorage log file to the replicator."""

    def __init__(self, storage: Any, meter: Optional[ReadMeter] = None):
        self.storage = storage
        self.meter = meter or ReadMeter()
        self.file_name = getattr(storage, "_file_name", None)

    def key(self) -> str:
        if self.file_name:
            try:
                return "file:" + str(Path(self.file_name).resolve())
            except OSError:
                return "file:" + str(self.file_name)
        get_name = getattr(self.storage, "getName", None)
        if callable(get_name):
            return "storage:" + str(get_name())
        return "storage:" + str(id(self.storage))

    def open_iterator(self, checkpoint: ReplicationCheckpoint) -> Any:
        position = checkpoint.next_position
        if self.file_name and position is not None:
            from .FileStorage.FileStorage import FileIterator

            iterator = FileIterator(self.file_name, pos=int(position))
        else:
            start = checkpoint.last_tid
            if start is None:
                iterator = self.storage.iterator()
            else:
                iterator = self.storage.iterator(start=start)

        stream = getattr(iterator, "_file", None)
        if stream is not None and hasattr(stream, "read"):
            iterator._file = self.meter.wrap(stream)
        return iterator


class ZODBReplicaTarget:
    """Adapt a writable ZODB storage to overlap checks and restore."""

    def __init__(self, storage: Any):
        self.storage = storage

    def key(self) -> str:
        file_name = getattr(self.storage, "_file_name", None)
        if file_name:
            try:
                return "file:" + str(Path(file_name).resolve())
            except OSError:
                return "file:" + str(file_name)
        get_name = getattr(self.storage, "getName", None)
        if callable(get_name):
            return "storage:" + str(get_name())
        return "storage:" + str(id(self.storage))

    def fingerprints_for_tid(self, tid: bytes) -> list[str]:
        storage = self.storage
        file_name = getattr(storage, "_file_name", None)
        find_transaction = getattr(storage, "_txn_find", None)

        if file_name and callable(find_transaction):
            try:
                position = find_transaction(tid, 0)
            except UndoError:
                return []

            from .FileStorage.FileStorage import FileIterator

            iterator = FileIterator(file_name, pos=position)
            try:
                transaction = next(iterator)
                digest, _ = transaction_fingerprint(transaction)
                return [digest]
            except StopIteration:
                return []
            finally:
                close = getattr(iterator, "close", None)
                if callable(close):
                    close()

        iterator = storage.iterator(start=tid, stop=tid)
        digests = []
        try:
            for transaction in iterator:
                digest, _ = transaction_fingerprint(transaction)
                digests.append(digest)
        finally:
            close = getattr(iterator, "close", None)
            if callable(close):
                close()
        return digests


def _abort_transaction(storage: Any, transaction: Any) -> None:
    try:
        storage.tpc_abort(transaction)
    except Exception:
        log.exception("Failed to abort replicated transaction %s",
                      getattr(transaction, "tid", b"").hex())


def _apply_item(target: ZODBReplicaTarget, item: _ReplicationItem,
                previous_oids: dict[bytes, bytes]) -> None:
    storage = target.storage
    transaction = item.transaction

    if hasattr(storage, "restore") and callable(storage.restore):
        storage.tpc_begin(transaction, transaction.tid, transaction.status)
        try:
            for record in item.records:
                storage.restore(
                    record.oid,
                    record.tid,
                    record.data,
                    getattr(record, "version", "") or "",
                    getattr(record, "data_txn", None),
                    transaction,
                )
            storage.tpc_vote(transaction)
            storage.tpc_finish(transaction)
        except BaseException:
            _abort_transaction(storage, transaction)
            raise
        return

    storage.tpc_begin(transaction, transaction.tid, transaction.status)
    try:
        for record in item.records:
            old_serial = previous_oids.get(record.oid, z64)
            storage.store(
                record.oid,
                old_serial,
                record.data,
                getattr(record, "version", "") or "",
                transaction,
            )
            previous_oids[record.oid] = record.tid
        storage.tpc_vote(transaction)
        storage.tpc_finish(transaction)
    except BaseException:
        _abort_transaction(storage, transaction)
        raise


class TransactionReplicator:
    """Run segmented, resumable replication between two ZODB storages."""

    def __init__(
        self,
        source: Any,
        target: Any,
        checkpoint: Optional[ReplicationCheckpoint] = None,
        *,
        meter: Optional[ReadMeter] = None,
        segment_size: int = DEFAULT_SEGMENT_SIZE,
        on_segment: Optional[Callable[[SegmentProgress], None]] = None,
    ) -> None:
        if segment_size < 1:
            raise ValueError("segment_size must be positive")

        self.checkpoint = checkpoint or ReplicationCheckpoint()
        source_meter = meter
        if source_meter is None and isinstance(source, ZODBReplicationSource):
            source_meter = source.meter
        self.source = (
            source
            if isinstance(source, ZODBReplicationSource)
            else ZODBReplicationSource(source, source_meter)
        )
        self.target = (
            target
            if isinstance(target, ZODBReplicaTarget)
            else ZODBReplicaTarget(target)
        )
        self.segment_size = segment_size
        self.on_segment = on_segment
        self.previous_oids: dict[bytes, bytes] = {}
        self.report = ReplicationReport(
            source_key=self.source.key(),
            target_key=self.target.key(),
            checkpoint_path=(
                str(self.checkpoint.path) if self.checkpoint.path else None
            ),
        )

        if (self.checkpoint.source_key and
                self.checkpoint.source_key != self.report.source_key):
            raise CheckpointStateError(
                "Checkpoint belongs to source "
                f"{self.checkpoint.source_key!r}, not "
                f"{self.report.source_key!r}"
            )
        self.checkpoint.source_key = self.report.source_key

    def run(self) -> ReplicationReport:
        started = time.perf_counter()
        iterator = self.source.open_iterator(self.checkpoint)
        segment: list[_ReplicationItem] = []

        try:
            for transaction in iterator:
                digest, records = transaction_fingerprint(transaction)
                position = getattr(iterator, "_pos", None)
                item = _ReplicationItem(
                    transaction=transaction,
                    digest=digest,
                    records=records,
                    position=int(position) if position is not None else None,
                    tid=bytes(transaction.tid),
                )
                segment.append(item)

                if len(segment) >= self.segment_size:
                    self._flush_segment(segment)
                    segment.clear()

            if segment:
                self._flush_segment(segment)
        finally:
            close = getattr(iterator, "close", None)
            if callable(close):
                close()

        self.report.source_bytes_read = self.source.meter.bytes_read
        self.report.source_read_calls = self.source.meter.read_calls
        self.report.elapsed = time.perf_counter() - started
        return self.report

    def _flush_segment(self, items: list[_ReplicationItem]) -> None:
        existing: dict[bytes, list[str]] = {}
        for item in items:
            digests = self.target.fingerprints_for_tid(item.tid)
            if digests:
                for target_digest in digests:
                    if target_digest != item.digest:
                        raise TransactionContentConflict(
                            item.tid,
                            item.digest,
                            digests[0],
                            digests,
                        )
            existing[item.tid] = digests

        applied = 0
        skipped = 0
        for item in items:
            if existing[item.tid]:
                skipped += 1
                continue
            _apply_item(self.target, item, self.previous_oids)
            applied += 1

        last = items[-1]
        self.report.segments += 1
        self.report.segment_index = self.report.segments
        self.report.transactions_seen += len(items)
        self.report.applied += applied
        self.report.skipped += skipped
        self.report.last_tid = last.tid
        self.report.last_position = last.position

        self.checkpoint.last_tid = last.tid
        self.checkpoint.last_digest = last.digest
        self.checkpoint.next_position = last.position
        self.checkpoint.confirmed_count += len(items)

        progress = SegmentProgress(
            index=self.report.segments,
            transaction_count=len(items),
            applied=applied,
            skipped=skipped,
            last_tid=last.tid,
            last_position=last.position,
        )
        if self.on_segment is not None:
            self.on_segment(progress)

        self.checkpoint.save()


def replicate_transactions(
    source: Any,
    target: Any,
    checkpoint: Optional[ReplicationCheckpoint] = None,
    checkpoint_path: Optional[os.PathLike[str] | str] = None,
    *,
    meter: Optional[ReadMeter] = None,
    segment_size: int = DEFAULT_SEGMENT_SIZE,
    on_segment: Optional[Callable[[SegmentProgress], None]] = None,
) -> ReplicationReport:
    """Replicate committed transactions from ``source`` to ``target``.

    The checkpoint is updated only after a complete segment has been applied
    and the destination transactions are committed.  Re-running the call
    from the same checkpoint never appends another copy of a confirmed
    prefix.  A same TID with a different fingerprint raises
    :class:`TransactionContentConflict` before that segment is written.
    """
    if checkpoint is None and checkpoint_path is not None:
        checkpoint = ReplicationCheckpoint.load(checkpoint_path)
    replicator = TransactionReplicator(
        source,
        target,
        checkpoint,
        meter=meter,
        segment_size=segment_size,
        on_segment=on_segment,
    )
    return replicator.run()
