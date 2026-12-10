"""Crash recovery helpers for uncompressed LAS append transactions.

The append protocol keeps the original header/prefix and the bytes after the
declared point area in a small journal.  Those are the only file regions that
an append can mutate.  The 64 MiB point body is never copied or scanned by
recovery.
"""

from __future__ import annotations

import base64
import json
import logging
import os
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO, Optional

from .errors import LaspyException

logger = logging.getLogger(__name__)

JOURNAL_SUFFIX = ".laspy-append-journal"
JOURNAL_MAGIC = b"LASPY-APPEND-JOURNAL-v1\n"
STATE_PREPARED = "prepared"
STATE_COMMITTED = "committed"


def journal_path_for_stream(dest: BinaryIO) -> Optional[Path]:
    name = getattr(dest, "name", None)
    if isinstance(name, bytes):
        try:
            name = os.fsdecode(name)
        except UnicodeDecodeError:
            return None
    if not isinstance(name, str) or not name:
        return None
    if name.startswith("<") and name.endswith(">"):
        return None
    return Path(name + JOURNAL_SUFFIX)


def write_all(stream: BinaryIO, data: bytes) -> None:
    view = memoryview(data)
    while view:
        written = stream.write(view)
        if written is None:
            continue
        if written <= 0:
            raise OSError("short write while recovering LAS append")
        view = view[written:]


def flush_stream(stream: BinaryIO) -> None:
    flush = getattr(stream, "flush", None)
    if callable(flush):
        flush()
    try:
        fileno = stream.fileno()
    except (OSError, AttributeError, ValueError):
        return
    try:
        os.fsync(fileno)
    except OSError:
        # In-memory and some wrapped streams do not support fsync.
        pass


@dataclass
class JournalRecord:
    transaction_id: str
    state: str
    prefix_length: int
    base_point_end: int
    prefix_backup: bytes
    tail_backup: bytes
    batch_bytes: int = 0


def rollback_record(dest: BinaryIO, record: JournalRecord) -> None:
    """Restore the two mutable regions captured before the transaction."""
    dest.seek(0, os.SEEK_SET)
    write_all(dest, record.prefix_backup)
    flush_stream(dest)

    dest.seek(record.base_point_end, os.SEEK_SET)
    dest.truncate(record.base_point_end)
    write_all(dest, record.tail_backup)
    flush_stream(dest)
    dest.seek(0, os.SEEK_SET)


class AppendRecovery:
    """A persisted sidecar journal, or an in-memory backup for unnamed streams."""

    def __init__(
        self,
        record: JournalRecord,
        path: Optional[Path] = None,
        tmp_path: Optional[Path] = None,
    ) -> None:
        self.record = record
        self.path = path
        self.tmp_path = tmp_path

    @classmethod
    def begin(
        cls,
        dest: BinaryIO,
        *,
        prefix_length: int,
        base_point_end: int,
        prefix_backup: bytes,
        tail_backup: bytes,
    ) -> "AppendRecovery":
        record = JournalRecord(
            transaction_id=uuid.uuid4().hex,
            state=STATE_PREPARED,
            prefix_length=prefix_length,
            base_point_end=base_point_end,
            prefix_backup=prefix_backup,
            tail_backup=tail_backup,
        )
        path = journal_path_for_stream(dest)
        if path is None:
            return cls(record)

        tmp_path = path.with_name(
            f".{path.name}.tmp-{os.getpid()}-{uuid.uuid4().hex[:8]}"
        )
        recovery = cls(record, path=path, tmp_path=tmp_path)
        try:
            recovery.persist()
        except OSError:
            logger.debug("Could not persist LAS append recovery journal", exc_info=True)
            recovery.discard()
            return cls(record)
        return recovery

    @classmethod
    def recover_existing(cls, dest: BinaryIO) -> Optional["AppendRecovery"]:
        path = journal_path_for_stream(dest)
        if path is None or not path.exists():
            return None

        recovery = cls.from_path(path)
        if recovery.record.state == STATE_COMMITTED:
            recovery.discard()
            return recovery

        rollback_record(dest, recovery.record)
        recovery.discard()
        return recovery

    @classmethod
    def from_path(cls, path: Path) -> "AppendRecovery":
        frame = path.read_bytes()
        if not frame.startswith(JOURNAL_MAGIC):
            raise LaspyException("Invalid LAS append recovery journal")

        position = len(JOURNAL_MAGIC)
        body_length = int.from_bytes(frame[position : position + 4], "little")
        position += 4
        payload = json.loads(frame[position : position + body_length].decode("utf-8"))
        record = JournalRecord(
            transaction_id=str(payload["transaction_id"]),
            state=str(payload["state"]),
            prefix_length=int(payload["prefix_length"]),
            base_point_end=int(payload["base_point_end"]),
            prefix_backup=base64.b64decode(payload["prefix_backup_b64"]),
            tail_backup=base64.b64decode(payload["tail_backup_b64"]),
            batch_bytes=int(payload.get("batch_bytes", 0)),
        )
        return cls(record, path=path)

    def persist(self) -> None:
        if self.path is None or self.tmp_path is None:
            return

        payload = {
            "transaction_id": self.record.transaction_id,
            "state": self.record.state,
            "prefix_length": self.record.prefix_length,
            "base_point_end": self.record.base_point_end,
            "batch_bytes": self.record.batch_bytes,
            "prefix_backup_b64": base64.b64encode(self.record.prefix_backup).decode(
                "ascii"
            ),
            "tail_backup_b64": base64.b64encode(self.record.tail_backup).decode(
                "ascii"
            ),
        }
        body = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode(
            "utf-8"
        )
        frame = JOURNAL_MAGIC + len(body).to_bytes(4, "little", signed=False) + body

        with open(self.tmp_path, "wb") as journal_file:
            journal_file.write(frame)
            journal_file.flush()
            os.fsync(journal_file.fileno())
        os.replace(self.tmp_path, self.path)
        self.tmp_path = None

    def rollback(self, dest: BinaryIO) -> None:
        rollback_record(dest, self.record)

    def finish_success(self) -> None:
        if self.path is None:
            self.record.state = STATE_COMMITTED
            return

        try:
            self.record.state = STATE_COMMITTED
            self.persist()
        except OSError:
            logger.debug(
                "Could not mark LAS append recovery journal committed", exc_info=True
            )
        self.discard()

    def discard(self) -> None:
        for path in (self.path, self.tmp_path):
            if path is None:
                continue
            try:
                path.unlink()
            except FileNotFoundError:
                pass
            except OSError:
                logger.debug(
                    "Could not remove LAS append recovery journal %s",
                    path,
                    exc_info=True,
                )
