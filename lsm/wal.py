"""Write-ahead log: the durability layer underneath the memtable.

Every put/delete is appended here *before* it's applied to the in-memory
skip list, and fsynced so it survives a crash. On restart, the engine
replays the current WAL segment to rebuild the memtable in commit order.

Wire format per record, all integers big-endian:

    [4 bytes total_len][4 bytes crc32(payload)][payload]

    payload = [1 byte op][4 bytes key_len][key bytes][4 bytes value_len][value bytes]

`op` is 1 for PUT and 2 for DELETE; DELETE always has value_len == 0.

Recovery distinguishes two kinds of damage:

* A record which is short because a process was killed while appending it is
  a torn tail. All complete, checksum-valid records before it are replayed,
  and the file is truncated at the end of that valid prefix before the WAL
  is opened for new appends. The truncation is idempotent: interrupting
  recovery and opening again performs the same repair.
* A complete frame with a bad checksum or invalid payload is real log
  corruption. ``recover_wal`` raises :class:`WalCorruptionError` without
  truncating, replacing, or deleting the file, so the original segment remains
  available for inspection. This also applies when the damaged record is in
  the middle and later complete records are present.

The scanner works one record at a time. It never reads an entire multi-MiB
segment into memory merely to replay it.
"""

from __future__ import annotations

import os
import struct
import zlib
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO, Callable, Iterator, Optional

OP_PUT = 1
OP_DELETE = 2

_HEADER = struct.Struct(">II")
_PAYLOAD_PREFIX = struct.Struct(">BI")
_VALUE_LEN = struct.Struct(">I")

RecordSink = Callable[[bytes, Optional[bytes]], None]


class WalError(Exception):
    """Base class for WAL recovery and format errors."""


class WalCorruptionError(WalError):
    """A complete WAL record is damaged or cannot be decoded."""

    def __init__(self, path: os.PathLike[str] | str, offset: int, reason: str):
        self.path = Path(path)
        self.offset = offset
        self.reason = reason
        super().__init__(
            f"corrupt WAL record at {self.path} offset {offset}: {reason}"
        )


# Descriptive aliases for callers and tests that use the terminology
# "corrupt WAL".
CorruptWalError = WalCorruptionError
WALCorruptionError = WalCorruptionError


@dataclass(frozen=True)
class WalRecoveryInfo:
    """Result of scanning and optionally repairing one WAL segment."""

    path: Path
    valid_bytes: int
    file_size: int
    recovered_records: int
    torn_tail_bytes: int

    @property
    def repaired(self) -> bool:
        return self.torn_tail_bytes > 0


def _encode(key: bytes, value: Optional[bytes]) -> bytes:
    if value is None:
        payload = _PAYLOAD_PREFIX.pack(OP_DELETE, len(key)) + key + _VALUE_LEN.pack(0)
    else:
        payload = (
            _PAYLOAD_PREFIX.pack(OP_PUT, len(key))
            + key
            + _VALUE_LEN.pack(len(value))
            + value
        )
    return _HEADER.pack(len(payload), zlib.crc32(payload)) + payload


def _decode_payload(payload: bytes) -> tuple[bytes, Optional[bytes]]:
    op, key_len = _PAYLOAD_PREFIX.unpack_from(payload, 0)
    offset = _PAYLOAD_PREFIX.size
    key = payload[offset : offset + key_len]
    offset += key_len
    (value_len,) = _VALUE_LEN.unpack_from(payload, offset)
    offset += _VALUE_LEN.size
    if op == OP_DELETE:
        return key, None
    value = payload[offset : offset + value_len]
    return key, value


def _read_exact(handle: BinaryIO, size: int) -> bytes:
    """Read exactly ``size`` bytes, returning a short result only at EOF."""
    if size == 0:
        return b""

    chunks: list[bytes] = []
    remaining = size
    while remaining > 0:
        chunk = handle.read(remaining)
        if not chunk:
            break
        chunks.append(chunk)
        remaining -= len(chunk)

    if not chunks:
        return b""
    if len(chunks) == 1:
        return chunks[0]
    return b"".join(chunks)


def recover_wal(
    path: os.PathLike[str] | str,
    apply: Optional[RecordSink] = None,
    *,
    repair_torn_tail: bool = True,
) -> WalRecoveryInfo:
    """Replay valid committed records and repair a torn EOF tail.

    ``apply`` receives each decoded ``(key, value)`` pair in log order.
    A missing WAL is treated as an empty segment.

    A short final frame is removed by truncating the file to the end of the
    last valid record. A complete frame with a bad CRC or invalid payload
    raises :class:`WalCorruptionError` before any repair is attempted.
    """
    wal_path = Path(path)
    if not wal_path.exists():
        return WalRecoveryInfo(wal_path, 0, 0, 0, 0)

    sink: RecordSink = apply if apply is not None else lambda key, value: None
    valid_bytes = 0
    file_size = 0
    recovered_records = 0
    torn_tail_bytes = 0

    # r+b is needed for the idempotent tail truncation. Scanning uses only
    # reads until a torn tail is positively identified.
    with open(wal_path, "r+b" if repair_torn_tail else "rb") as handle:
        file_size = os.fstat(handle.fileno()).st_size
        offset = 0

        while offset < file_size:
            record_offset = offset
            header = _read_exact(handle, _HEADER.size)
            if len(header) < _HEADER.size:
                torn_tail_bytes = file_size - record_offset
                break

            payload_len, expected_crc = _HEADER.unpack(header)
            payload_start = record_offset + _HEADER.size
            record_end = payload_start + payload_len

            if record_end > file_size:
                # The declared frame itself does not fully fit. This is the
                # signature of an append killed before the record reached disk.
                torn_tail_bytes = file_size - record_offset
                break

            payload = _read_exact(handle, payload_len)
            if len(payload) != payload_len:
                torn_tail_bytes = file_size - record_offset
                break

            actual_crc = zlib.crc32(payload) & 0xFFFFFFFF
            if actual_crc != expected_crc:
                raise WalCorruptionError(
                    wal_path,
                    record_offset,
                    "CRC32 mismatch for a complete WAL record",
                )

            try:
                key, value = _decode_payload(payload)
            except (struct.error, IndexError, ValueError) as exc:
                raise WalCorruptionError(
                    wal_path, record_offset, f"invalid record payload: {exc}"
                ) from exc

            sink(key, value)
            valid_bytes = record_end
            offset = record_end
            recovered_records += 1

        if torn_tail_bytes and repair_torn_tail:
            # ``valid_bytes`` is the boundary immediately before the torn
            # frame. ftruncate is idempotent and leaves the repaired log as a
            # contiguous prefix of committed records for later appends.
            handle.truncate(valid_bytes)
            handle.flush()
            os.fsync(handle.fileno())

    return WalRecoveryInfo(
        path=wal_path,
        valid_bytes=valid_bytes,
        file_size=file_size,
        recovered_records=recovered_records,
        torn_tail_bytes=torn_tail_bytes,
    )


class WriteAheadLog:
    def __init__(self, path: Path):
        self.path = path
        self._file: BinaryIO = open(path, "ab")

    def append(self, key: bytes, value: Optional[bytes]) -> None:
        self._file.write(_encode(key, value))
        self._file.flush()
        os.fsync(self._file.fileno())

    def close(self) -> None:
        self._file.close()

    @staticmethod
    def recover(
        path: Path,
        apply: Optional[RecordSink] = None,
    ) -> WalRecoveryInfo:
        return recover_wal(path, apply=apply)

    @staticmethod
    def replay(path: Path) -> Iterator[tuple[bytes, Optional[bytes]]]:
        """Yield the valid prefix of a WAL without repairing it.

        This remains a lenient streaming reader for low-level callers and
        tests: it stops at the first incomplete or invalid frame. Engine
        startup uses :func:`recover_wal`, which distinguishes a torn tail
        from complete-record corruption and repairs only the former.
        """
        wal_path = Path(path)
        if not wal_path.exists():
            return

        with open(wal_path, "rb") as handle:
            file_size = os.fstat(handle.fileno()).st_size
            offset = 0

            while offset < file_size:
                header = _read_exact(handle, _HEADER.size)
                if len(header) < _HEADER.size:
                    return

                payload_len, expected_crc = _HEADER.unpack(header)
                record_end = offset + _HEADER.size + payload_len
                if record_end > file_size:
                    return

                payload = _read_exact(handle, payload_len)
                if len(payload) != payload_len:
                    return
                if zlib.crc32(payload) != expected_crc:
                    return

                try:
                    yield _decode_payload(payload)
                except (struct.error, IndexError, ValueError):
                    return

                offset = record_end
