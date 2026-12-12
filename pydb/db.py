"""The engine: a users table (id, username, email) with a secondary index on email."""
import os
import struct
import zlib

from .btree import BTree, MAX_INT_KEY
from .locking import directory_lock
from .wal import WAL

DB_FILE_NAME = "mydb.db"
IDX_FILE_NAME = "email.idx"
WAL_FILE_NAME = "wal.log"

# Row format: id (4) + username (32) + email (255) = 291 bytes
USERNAME_SIZE = 32
EMAIL_SIZE = 255
ROW_FMT = f"I{USERNAME_SIZE}s{EMAIL_SIZE}s"
ROW_SIZE = struct.calcsize(ROW_FMT)


def serialize_row(row_id, username, email):
    return struct.pack(ROW_FMT, row_id, username.encode("utf-8"), email.encode("utf-8"))


def deserialize_row(data):
    row_id, user_b, email_b = struct.unpack(ROW_FMT, data)
    return row_id, user_b.decode("utf-8").rstrip("\x00"), email_b.decode("utf-8").rstrip("\x00")


def hash_email(email):
    return zlib.crc32(email.encode("utf-8")) & 0xFFFFFFFF


def _failpoint(name):
    # Test hook: lets the crash-recovery tests kill the process at an exact step.
    if os.environ.get("PYDB_FAILPOINT") == name:
        os._exit(1)


class Database:
    def __init__(self, directory=".", read_only=False, readonly=None, mode=None):
        self.directory = directory
        if readonly is not None:
            read_only = bool(readonly)
        if mode in ("ro", "r", "read", "read-only", "readonly"):
            read_only = True
        self.read_only = bool(read_only)
        self._dirty = False
        self._closed = False

        # A reader holds the shared lock just long enough to capture a
        # consistent pair of files and a stable WAL prefix. A writable open
        # also replays and checkpoints under the exclusive lock.
        with directory_lock(directory, exclusive=not self.read_only):
            self.rows = BTree(os.path.join(directory, DB_FILE_NAME), ROW_SIZE, read_only=self.read_only)
            self.index = BTree(os.path.join(directory, IDX_FILE_NAME), 4, read_only=self.read_only)
            self.wal = WAL(os.path.join(directory, WAL_FILE_NAME), read_only=self.read_only)
            self.recovered = self._recover_locked()

    @property
    def is_read_only(self):
        return self.read_only

    @property
    def readonly(self):
        return self.read_only

    @classmethod
    def open_read_only(cls, directory="."):
        return cls(directory, read_only=True)

    @classmethod
    def open_readonly(cls, directory="."):
        return cls(directory, read_only=True)

    @classmethod
    def open_read(cls, directory="."):
        return cls(directory, read_only=True)

    @classmethod
    def open_snapshot(cls, directory="."):
        return cls(directory, read_only=True)

    def snapshot(self, directory=None):
        """Open a read-only view of the latest committed state."""
        return Database(directory or self.directory, read_only=True)

    read_snapshot = snapshot
    open_snapshot_handle = snapshot

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        self.close()

    def _apply(self, row_id, username, email):
        self.rows.insert(row_id, serialize_row(row_id, username, email))
        self.index.insert(hash_email(email), struct.pack("I", row_id))

    def _recover_locked(self):
        """Redo every committed insert since the last checkpoint; drop uncommitted ones.

        Data files only change at a checkpoint, so after a crash they hold the last
        checkpointed state and the WAL holds everything committed since.
        """
        pending = self.wal.committed()
        for data in pending:
            self._apply(data["id"], data["user"], data["email"])
        if not self.read_only and self.wal.size():
            self._checkpoint_locked()
        return len(pending)

    def insert(self, row_id, username, email):
        if self.read_only:
            raise RuntimeError("cannot insert through a read-only database handle")
        if not 0 <= row_id <= MAX_INT_KEY:
            raise ValueError("id must fit in an unsigned 32-bit integer")
        if len(username.encode("utf-8")) > USERNAME_SIZE or len(email.encode("utf-8")) > EMAIL_SIZE:
            raise ValueError(f"username is limited to {USERNAME_SIZE} bytes and email to {EMAIL_SIZE}")
        with directory_lock(self.directory, exclusive=True):
            if self.rows.search(row_id) is not None:
                raise KeyError(f"duplicate id {row_id}")

            txn_id = self.wal.log_start(row_id, username, email)  # 1. log first
            self._apply(row_id, username, email)                  # 2. change pages in memory
            self.wal.log_commit(txn_id)                           # 3. durable from here
            self._dirty = True

    def get(self, row_id):
        row = self.rows.search(row_id)
        return deserialize_row(row) if row is not None else None

    def find_by_email(self, email):
        id_bytes = self.index.search(hash_email(email))
        if id_bytes is None:
            return None
        row = self.get(struct.unpack("I", id_bytes)[0])
        # The index stores a hash, so confirm the row really has this email.
        return row if row and row[2] == email else None

    def checkpoint(self):
        """Write both trees to disk, then drop the WAL.

        A crash anywhere in here is safe: the WAL is still intact and replay is
        idempotent, so recovery just redoes it on top of whichever files made it.
        """
        if self.read_only:
            raise RuntimeError("cannot checkpoint through a read-only database handle")
        with directory_lock(self.directory, exclusive=True):
            self._checkpoint_locked()
            self._dirty = False

    def _checkpoint_locked(self):
        self.rows.pager.checkpoint()
        _failpoint("after_rows_checkpoint")
        _failpoint("after_primary_checkpoint")
        _failpoint("between_checkpoints")
        _failpoint("between_data_and_index")
        self.index.pager.checkpoint()
        _failpoint("after_index_checkpoint")
        _failpoint("after_both_checkpoints")
        _failpoint("before_wal_truncate")
        self.wal.truncate()

    def close(self):
        if self._closed:
            return
        try:
            if not self.read_only and self._dirty:
                with directory_lock(self.directory, exclusive=True):
                    self._checkpoint_locked()
                    self._dirty = False
        finally:
            self.rows.close()
            self.index.close()
            self.wal.close()
            self._closed = True


class ReadOnlyDatabase(Database):
    """Compatibility alias for an explicitly read-only database handle."""

    def __init__(self, directory=".", **options):
        super().__init__(directory, read_only=True)


Snapshot = ReadOnlyDatabase


def open_read_only(directory="."):
    """Open a read-only snapshot of the committed state in *directory*."""
    return Database(directory, read_only=True)


open_readonly = open_read_only
open_snapshot = open_read_only
