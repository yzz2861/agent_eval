"""
wal.py — Write-Ahead Log (WAL)

CONCEPT:
  Before writing data anywhere, write it to the WAL first.
  The WAL is an append-only file on disk.
  If the process crashes mid-write, on restart we replay the WAL
  to recover all committed writes — nothing is lost.

  This is how PostgreSQL, MySQL, RocksDB, and Cassandra all guarantee
  durability (the 'D' in ACID).

WAL Entry Format (binary):
  [4 bytes: entry_length] [N bytes: JSON payload] [4 bytes: CRC32 checksum]

  CRC32 detects corruption — if the last entry is truncated (crash during write),
  the checksum won't match and we skip that entry.

Framing / crash semantics:
  Single SET/DELETE entries are self-contained and always replay.
  Atomic batches are framed by a BEGIN (carrying a unique batch id) and a COMMIT.
  Recovery walks the entries as a state machine:
    - a BEGIN opens a batch; only a matching COMMIT makes its writes visible;
    - a crash mid-batch leaves a dangling BEGIN — the whole open batch is dropped;
    - a new BEGIN while a batch is open means the previous batch never committed and is dropped;
    - standalone writes before any open batch always survive.
  After recovery the discarded suffix is physically pruned so that writes made after the
  restart are appended to a clean, closed WAL and can never be swallowed by a stale frame.
"""

import json
import os
import struct
import threading
import zlib
from dataclasses import dataclass
from typing import Iterator

# Sentinel value for deleted keys (tombstone)
TOMBSTONE = "__DELETED__"


class WALEntry:
    """A single entry in the Write-Ahead Log."""

    def __init__(
        self,
        sequence: int,
        operation: str,
        key: str,
        value: str | None = None,
        batch_id: int | None = None,
    ):
        self.sequence = sequence   # monotonically increasing ID
        self.operation = operation # "SET" or "DELETE"
        self.key = key
        self.value = value         # None for DELETE
        self.batch_id = batch_id   # set on BEGIN; identifies an atomic batch across restarts

    def to_dict(self) -> dict:
        d = {
            "seq": self.sequence,
            "op": self.operation,
            "key": self.key,
            "val": self.value,
        }
        if self.batch_id is not None:
            d["batch"] = self.batch_id
        return d

    @classmethod
    def from_dict(cls, d: dict) -> "WALEntry":
        return cls(
            sequence=d["seq"],
            operation=d["op"],
            key=d["key"],
            value=d.get("val"),  # type: ignore[arg-type]
            batch_id=d.get("batch"),
        )

    def __repr__(self):
        return f"WALEntry(seq={self.sequence}, op={self.operation}, key={self.key!r}, val={self.value!r})"


@dataclass
class RecoveredEntry:
    """A WAL entry accepted during recovery, with enough framing context to attribute it."""

    entry: WALEntry
    batch_id: int | None          # None for a standalone write; set for entries in a batch
    offset: int                   # byte offset where this entry starts in the WAL file


@dataclass
class RecoveryResult:
    """Outcome of a crash-recovery pass over the WAL."""

    committed: list[RecoveredEntry]   # entries that must be applied to the engine
    discarded: int                    # entries dropped from dangling/corrupted suffix
    valid_end_offset: int             # byte length of the prefix that is safe to keep
    next_sequence: int                # sequence number to assign to the next append


class WriteAheadLog:
    """
    Append-only Write-Ahead Log.

    Every write (SET/DELETE) is appended here BEFORE being applied
    to the MemTable. On crash recovery, we replay this file.

    File format per entry:
      [4 bytes big-endian uint32: payload_length]
      [payload_length bytes: UTF-8 JSON]
      [4 bytes big-endian uint32: CRC32 of payload]
    """

    HEADER_SIZE = 4   # payload length prefix
    CHECKSUM_SIZE = 4 # CRC32 suffix

    def __init__(self, path: str):
        self.path = path
        self._lock = threading.Lock()
        self._sequence = 0
        self._batch_counter = 0

        # Open in append+binary mode; create if not exists
        os.makedirs(os.path.dirname(path) if os.path.dirname(path) else ".", exist_ok=True)
        self._file = open(path, "ab")

        # Recover sequence number from existing WAL
        for entry in self.read_all():
            if entry.sequence >= self._sequence:
                self._sequence = entry.sequence + 1
            if entry.operation == "BEGIN" and entry.batch_id is not None:
                self._batch_counter = max(self._batch_counter, entry.batch_id + 1)

        print(f"[WAL] Opened {path!r}, next sequence={self._sequence}")

    # ------------------------------------------------------------------ #
    #  Write path                                                          #
    # ------------------------------------------------------------------ #

    def append(self, operation: str, key: str, value: str | None = None) -> WALEntry:
        """
        Append a new entry to the WAL.
        Returns the WALEntry with its assigned sequence number.
        fsync() ensures the entry is on disk before we return.
        """
        with self._lock:
            entry = WALEntry(self._sequence, operation, key, value)
            self._sequence += 1
            self._write_entry(entry)
            return entry

    def append_batch_frame(self, operation: str, batch_id: int) -> WALEntry:
        """Append a BEGIN/COMMIT framing marker for an atomic batch."""
        with self._lock:
            entry = WALEntry(self._sequence, operation, "", None, batch_id=batch_id)
            self._sequence += 1
            self._write_entry(entry)
            return entry

    def next_batch_id(self) -> int:
        """Allocate a durable, restart-safe id for an atomic batch."""
        with self._lock:
            batch_id = self._batch_counter
            self._batch_counter += 1
            return batch_id

    def _write_entry(self, entry: WALEntry):
        self._file.write(self._encode_entry(entry))
        self._file.flush()
        os.fsync(self._file.fileno())  # force to disk — this is the durability guarantee

    @staticmethod
    def _encode_entry(entry: WALEntry) -> bytes:
        payload = json.dumps(entry.to_dict()).encode("utf-8")
        length = struct.pack(">I", len(payload))
        checksum = struct.pack(">I", zlib.crc32(payload) & 0xFFFFFFFF)
        return length + payload + checksum

    # ------------------------------------------------------------------ #
    #  Read / Recovery path                                               #
    # ------------------------------------------------------------------ #

    def read_all(self) -> Iterator[WALEntry]:
        """
        Read all valid entries from the WAL file.
        Skips corrupted/truncated entries at the end (crash during write).
        Used during crash recovery to rebuild the MemTable.
        """
        if not os.path.exists(self.path):
            return

        with open(self.path, "rb") as f:
            while True:
                # Read length prefix
                length_bytes = f.read(self.HEADER_SIZE)
                if len(length_bytes) < self.HEADER_SIZE:
                    break  # EOF

                payload_length = struct.unpack(">I", length_bytes)[0]

                # Read payload
                payload = f.read(payload_length)
                if len(payload) < payload_length:
                    print("[WAL] Truncated entry at offset — skipping (crash during write)")
                    break

                # Read checksum
                checksum_bytes = f.read(self.CHECKSUM_SIZE)
                if len(checksum_bytes) < self.CHECKSUM_SIZE:
                    print("[WAL] Missing checksum — skipping")
                    break

                # Verify checksum
                expected_crc = struct.unpack(">I", checksum_bytes)[0]
                actual_crc = zlib.crc32(payload) & 0xFFFFFFFF
                if expected_crc != actual_crc:
                    print("[WAL] CRC mismatch — entry corrupted, skipping")
                    break

                try:
                    d = json.loads(payload.decode("utf-8"))
                    yield WALEntry.from_dict(d)
                except (json.JSONDecodeError, KeyError) as e:
                    print(f"[WAL] Malformed entry: {e} — skipping")
                    break

    def recover(self) -> RecoveryResult:
        """
        Crash-recovery pass with batch framing.

        Returns every durable, committed write plus the byte boundary of the safe prefix.
        The caller applies the committed entries and then calls prune_suffix() to remove any
        dangling batch / torn tail so future appends start from a clean WAL.
        """
        committed: list[RecoveredEntry] = []
        discarded = 0
        valid_end_offset = 0
        next_sequence = 0

        # Framing state. Pending entries are buffered until their COMMIT; a dangling or
        # superseded batch is discarded wholesale.
        open_batch: list[RecoveredEntry] = []
        open_batch_id: int | None = None
        safe_offset = 0  # end offset of the last fully committed prefix

        for entry, offset in self._read_all_with_offsets():
            next_sequence = max(next_sequence, entry.sequence + 1)
            if entry.operation == "BEGIN":
                if open_batch_id is not None:
                    discarded += len(open_batch)
                open_batch = []
                open_batch_id = entry.batch_id if entry.batch_id is not None else entry.sequence
            elif entry.operation == "COMMIT":
                batch_id = entry.batch_id if entry.batch_id is not None else open_batch_id
                for recovered in open_batch:
                    committed.append(RecoveredEntry(
                        entry=recovered.entry, batch_id=batch_id, offset=recovered.offset
                    ))
                open_batch = []
                open_batch_id = None
                safe_offset = offset + self._entry_size(entry)
            else:
                recovered = RecoveredEntry(
                    entry=entry,
                    batch_id=open_batch_id,
                    offset=offset,
                )
                if open_batch_id is None:
                    committed.append(recovered)
                    safe_offset = offset + self._entry_size(entry)
                else:
                    open_batch.append(recovered)

        if open_batch_id is not None:
            discarded += len(open_batch)

        valid_end_offset = safe_offset
        if next_sequence < self._sequence:
            next_sequence = self._sequence
        return RecoveryResult(
            committed=committed,
            discarded=discarded,
            valid_end_offset=valid_end_offset,
            next_sequence=next_sequence,
        )

    def _read_all_with_offsets(self) -> Iterator[tuple[WALEntry, int]]:
        """Like read_all but also yields each entry's starting byte offset."""
        if not os.path.exists(self.path):
            return

        with open(self.path, "rb") as f:
            while True:
                offset = f.tell()
                length_bytes = f.read(self.HEADER_SIZE)
                if len(length_bytes) < self.HEADER_SIZE:
                    break

                payload_length = struct.unpack(">I", length_bytes)[0]
                payload = f.read(payload_length)
                if len(payload) < payload_length:
                    print("[WAL] Truncated entry at offset — skipping (crash during write)")
                    break

                checksum_bytes = f.read(self.CHECKSUM_SIZE)
                if len(checksum_bytes) < self.CHECKSUM_SIZE:
                    print("[WAL] Missing checksum — skipping")
                    break

                expected_crc = struct.unpack(">I", checksum_bytes)[0]
                actual_crc = zlib.crc32(payload) & 0xFFFFFFFF
                if expected_crc != actual_crc:
                    print("[WAL] CRC mismatch — entry corrupted, skipping")
                    break

                try:
                    yield WALEntry.from_dict(json.loads(payload.decode("utf-8"))), offset
                except (json.JSONDecodeError, KeyError) as e:
                    print(f"[WAL] Malformed entry: {e} — skipping")
                    break

    @staticmethod
    def _entry_size(entry: WALEntry) -> int:
        payload = json.dumps(entry.to_dict()).encode("utf-8")
        return WriteAheadLog.HEADER_SIZE + len(payload) + WriteAheadLog.CHECKSUM_SIZE

    def prune_suffix(self, valid_end_offset: int) -> None:
        """
        Atomically drop every byte at/after valid_end_offset (dangling batches / torn writes).

        Uses a temp file + fsync + os.replace so the WAL is never left half-rewritten by a crash,
        and guarantees post-recovery appends are not framed inside a stale, uncommitted batch.
        """
        with self._lock:
            file_size = os.path.getsize(self.path) if os.path.exists(self.path) else 0
            if valid_end_offset >= file_size:
                return

            tmp_path = self.path + ".prune"
            with open(self.path, "rb") as src, open(tmp_path, "wb") as dst:
                remaining = valid_end_offset
                while remaining > 0:
                    chunk = src.read(min(1024 * 1024, remaining))
                    if not chunk:
                        break
                    dst.write(chunk)
                    remaining -= len(chunk)
                dst.flush()
                os.fsync(dst.fileno())

            self._file.close()
            os.replace(tmp_path, self.path)
            self._file = open(self.path, "ab")
            self._fsync_directory()
            print(f"[WAL] Pruned {file_size - valid_end_offset} bytes of uncommitted/torn suffix")

    def advance_sequence(self, sequence: int) -> None:
        """Move the in-memory append sequence forward (never backward) after recovery."""
        with self._lock:
            if sequence > self._sequence:
                self._sequence = sequence

    def _fsync_directory(self) -> None:
        """Best-effort directory fsync so a rename/unlink survives power loss."""
        directory = os.path.dirname(self.path) or "."
        if not hasattr(os, "O_DIRECTORY"):
            return
        try:
            fd = os.open(directory, os.O_DIRECTORY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
        except OSError:
            pass

    def truncate(self):
        """
        Delete the WAL file after a successful MemTable flush to SSTable.
        Once data is safely on disk as an SSTable, the WAL is no longer needed.
        """
        with self._lock:
            self._file.close()
            os.remove(self.path)
            self._file = open(self.path, "ab")
            self._fsync_directory()
            print("[WAL] Truncated (data safely flushed to SSTable)")

    def close(self):
        with self._lock:
            self._file.flush()
            self._file.close()

    def __repr__(self):
        return f"WriteAheadLog(path={self.path!r}, next_seq={self._sequence})"


# ======================================================================= #
#  DEMO — run this file directly to see the WAL in action                 #
# ======================================================================= #

if __name__ == "__main__":
    import shutil
    import tempfile

    data_dir = tempfile.mkdtemp(prefix="litedb_wal_demo_")
    wal_path = os.path.join(data_dir, "wal.log")

    print("=" * 60)
    print("WAL DEMO")
    print("=" * 60)

    # --- Step 1: Write some entries ---
    print("\n[Step 1] Writing entries to WAL...")
    wal = WriteAheadLog(wal_path)
    e1 = wal.append("SET", "name", "Alice")
    e2 = wal.append("SET", "age", "30")
    e3 = wal.append("SET", "city", "New York")
    e4 = wal.append("DELETE", "age")
    print(f"  Written: {e1}")
    print(f"  Written: {e2}")
    print(f"  Written: {e3}")
    print(f"  Written: {e4}")
    wal.close()

    # --- Step 2: Simulate crash & recovery ---
    print("\n[Step 2] Simulating crash... reopening WAL for recovery")
    wal2 = WriteAheadLog(wal_path)
    print("\n[Step 3] Replaying WAL entries (crash recovery):")
    for entry in wal2.read_all():
        print(f"  Replaying: {entry}")

    # --- Step 3: Show file on disk ---
    size = os.path.getsize(wal_path)
    print(f"\n[Step 4] WAL file size on disk: {size} bytes")
    print(f"         Location: {wal_path}")

    wal2.close()
    shutil.rmtree(data_dir)
    print("\n[Done] WAL demo complete.")
    print("\nKey insight: Even if the process crashed after Step 1,")
    print("we can replay the WAL to recover all 4 operations.")
