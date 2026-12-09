"""The engine: a users table (id, username, email) with a secondary index on email."""
import os
import struct
import zlib
from dataclasses import dataclass, field
from typing import Optional

from .btree import BTree, MAX_INT_KEY, PageVerification
from .pager import MAX_PAGES, PAGE_SIZE, PageExtent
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


@dataclass(frozen=True)
class MissingEntry:
    row_id: int
    reason: str
    page_num: Optional[int] = None
    email_hash: Optional[int] = None

    @property
    def id(self):
        return self.row_id

    def as_dict(self):
        return {
            "id": self.row_id,
            "row_id": self.row_id,
            "reason": self.reason,
            "page_num": self.page_num,
            "email_hash": self.email_hash,
        }

    def __getitem__(self, key):
        return self.as_dict()[key]


@dataclass
class RecoveryReport:
    truncated: bool = False
    truncated_bytes: int = 0
    index_truncated_bytes: int = 0
    damaged: bool = False
    rebuilt: bool = False
    salvaged_records: int = 0
    wal_recovered: int = 0
    present_rows: int = 0
    uncommitted_ids: list = field(default_factory=list)
    missing: list = field(default_factory=list)
    pages: list = field(default_factory=list)
    bad_pages: list = field(default_factory=list)
    index_pages: list = field(default_factory=list)
    index_bad_pages: list = field(default_factory=list)
    unresolved_lost_cells: int = 0
    pointer_errors: list = field(default_factory=list)

    @property
    def missing_ids(self):
        return sorted(entry.row_id for entry in self.missing)

    @property
    def missing_rows(self):
        return list(self.missing)

    @property
    def missing_entries(self):
        return list(self.missing)

    @property
    def wal_records(self):
        return self.wal_recovered

    @property
    def salvaged(self):
        return self.salvaged_records

    @property
    def missing_count(self):
        return len(self.missing)

    @property
    def incomplete_pages(self):
        return [page for page in self.pages
                if not page.complete or not page.fully_written]

    @property
    def damaged_pages(self):
        return [page for page in self.pages
                if not page.complete or not page.usable]

    @property
    def main_file_gap_bytes(self):
        return self.truncated_bytes

    @property
    def data_loss(self):
        return bool(self.missing or self.unresolved_lost_cells)

    @property
    def ok(self):
        return not self.damaged and not self.data_loss

    def as_dict(self):
        return {
            "truncated": self.truncated,
            "truncated_bytes": self.truncated_bytes,
            "index_truncated_bytes": self.index_truncated_bytes,
            "damaged": self.damaged,
            "rebuilt": self.rebuilt,
            "salvaged_records": self.salvaged_records,
            "wal_recovered": self.wal_recovered,
            "present_rows": self.present_rows,
            "uncommitted_ids": list(self.uncommitted_ids),
            "missing_ids": self.missing_ids,
            "missing_count": self.missing_count,
            "missing": [entry.as_dict() for entry in self.missing],
            "pages": [page.as_dict() for page in self.pages],
            "bad_pages": [page.as_dict() for page in self.bad_pages],
            "incomplete_pages": [page.as_dict() for page in self.incomplete_pages],
            "damaged_pages": [page.as_dict() for page in self.damaged_pages],
            "index_pages": [page.as_dict() for page in self.index_pages],
            "index_bad_pages": [page.as_dict() for page in self.index_bad_pages],
            "unresolved_lost_cells": self.unresolved_lost_cells,
            "pointer_errors": list(self.pointer_errors),
            "data_loss": self.data_loss,
            "ok": self.ok,
        }

    def __getitem__(self, key):
        return self.as_dict()[key]

    def keys(self):
        return self.as_dict().keys()

    def get(self, key, default=None):
        return self.as_dict().get(key, default)


@dataclass
class LocalDiagnosis:
    """One page plus, optionally, the one WAL record tied to a row."""

    page: PageVerification
    wal_record: Optional[dict] = None
    row_id: Optional[int] = None

    @property
    def page_bytes_read(self):
        return self.page.bytes_read

    @property
    def bytes_read(self):
        return self.page.bytes_read

    @property
    def complete(self):
        return self.page.complete

    @property
    def status(self):
        return self.page.status

    @property
    def wal_confirmed(self):
        return self.wal_record is not None

    def as_dict(self):
        return {
            "page": self.page.as_dict(),
            "wal_record": self.wal_record,
            "row_id": self.row_id,
            "bytes_read": self.bytes_read,
            "complete": self.complete,
            "status": self.status,
            "wal_confirmed": self.wal_confirmed,
        }

    def __getitem__(self, key):
        return self.as_dict()[key]


class Database:
    def __init__(self, directory="."):
        self.directory = directory
        self.rows = BTree(os.path.join(directory, DB_FILE_NAME), ROW_SIZE)
        self.index = BTree(os.path.join(directory, IDX_FILE_NAME), 4)
        self.wal = WAL(os.path.join(directory, WAL_FILE_NAME))
        self.recovery_report = RecoveryReport()
        self.recovered = self._recover()
        self.missing_ids = self.recovery_report.missing_ids

    # ----- compatibility / small views -----
    @property
    def missing(self):
        return self.missing_ids

    @property
    def missing_entries(self):
        return self.recovery_report.missing

    @property
    def missing_rows(self):
        return self.missing_ids

    @property
    def recovery(self):
        return self.recovery_report

    @property
    def report(self):
        return self.recovery_report

    @property
    def salvaged_records(self):
        return self.recovery_report.salvaged_records

    @property
    def wal_recovered(self):
        return self.recovery_report.wal_recovered

    def row_missing(self, row_id):
        return row_id in self.missing_ids

    def row_status(self, row_id):
        return "missing" if row_id in self.missing_ids else (
            "present" if self.get(row_id) is not None else "absent")

    @property
    def incomplete_pages(self):
        return self.recovery_report.incomplete_pages

    @property
    def damaged_pages(self):
        return [page for page in self.recovery_report.pages
                if not page.complete or not page.usable]

    @property
    def truncated_bytes(self):
        return self.recovery_report.truncated_bytes

    @property
    def tail_gap_bytes(self):
        return self.recovery_report.truncated_bytes

    @property
    def corrupted(self):
        return self.recovery_report.truncated or self.recovery_report.damaged

    def _apply(self, row_id, username, email):
        self.rows.insert(row_id, serialize_row(row_id, username, email))
        self.index.insert(hash_email(email), struct.pack("I", row_id))

    @staticmethod
    def _wal_state(entries):
        started, committed = {}, []
        for entry in entries:
            if entry.get("status") == "START":
                started[entry.get("txn_id")] = entry
            elif entry.get("status") == "COMMIT" and entry.get("txn_id") in started:
                committed.append(started.pop(entry["txn_id"]))
        return committed, list(started.values())

    @staticmethod
    def _valid_wal_data(entry):
        data = entry.get("data") or {}
        try:
            row_id = int(data["id"])
            user = data["user"]
            email = data["email"]
            if not 0 <= row_id <= MAX_INT_KEY:
                return None
            if not isinstance(user, str) or not isinstance(email, str):
                return None
            if len(user.encode("utf-8")) > USERNAME_SIZE or len(email.encode("utf-8")) > EMAIL_SIZE:
                return None
            return row_id, user, email
        except (KeyError, TypeError, ValueError):
            return None

    def _recover(self):
        """Rebuild what is verifiable, then redo committed WAL records.

        Physical page extents are the source of truth.  A short final page is
        only data loss when a cell the node needs lies beyond the bytes that
        reached disk; unused zero padding is not treated as corruption.
        """
        entries = self.wal.records()
        committed, uncommitted = self._wal_state(entries)
        rows_truncated_bytes = self.rows.pager.truncated_bytes
        index_truncated_bytes = self.index.pager.truncated_bytes
        rows_was_truncated = self.rows.pager.has_short_tail
        index_was_truncated = self.index.pager.has_short_tail

        rows_extents = []
        bad_rows_pages = []
        rows_file_pages = -(-self.rows.pager.file_length // PAGE_SIZE)
        for page_num in range(rows_file_pages):
            extent = self.rows.page_extent(page_num)
            rows_extents.append(extent)
            if not (extent.complete and extent.fully_written):
                bad_rows_pages.append(extent)
        index_extents = []
        bad_index_pages = []
        index_file_pages = -(-self.index.pager.file_length // PAGE_SIZE)
        for page_num in range(index_file_pages):
            extent = self.index.page_extent(page_num)
            index_extents.append(extent)
            if not (extent.complete and extent.fully_written):
                bad_index_pages.append(extent)

        row_items = self.rows.scan_items()
        index_items = self.index.scan_items()

        rows_by_id = {}
        invalid_rows = 0
        for row_id, value in row_items:
            if row_id > MAX_INT_KEY or len(value) != ROW_SIZE:
                invalid_rows += 1
                continue
            try:
                row = deserialize_row(value)
            except (UnicodeDecodeError, struct.error):
                invalid_rows += 1
                continue
            rows_by_id[row_id] = (row[1], row[2])

        index_ids = set()
        index_hashes_by_id = {}
        for key, value in index_items:
            if len(value) == 4:
                indexed_id = struct.unpack("I", value)[0]
                index_ids.add(indexed_id)
                index_hashes_by_id.setdefault(indexed_id, key)

        wal_recovered = 0
        for entry in committed:
            row = self._valid_wal_data(entry)
            if row is None:
                continue
            row_id, user, email = row
            rows_by_id[row_id] = (user, email)
            wal_recovered += 1

        pointer_errors = self.rows.reference_errors()
        bad_rows_pages = [extent for extent in bad_rows_pages
                          if not extent.complete or not extent.usable]
        bad_index_pages = [extent for extent in bad_index_pages
                           if not extent.complete or not extent.usable]
        unresolved_cells = sum(extent.missing_cells or 0 for extent in bad_rows_pages
                               if extent.status == "partial")

        # A parent pointer can name a page that is wholly absent (for example
        # when the file lost an entire final page, not just 500 bytes).
        for _, ptr, _ in pointer_errors:
            if ptr is not None and 0 <= ptr < MAX_PAGES:
                extent = self.rows.page_extent(ptr)
                if extent.status == "missing" and not any(
                        page.page_num == extent.page_num for page in rows_extents):
                    rows_extents.append(extent)
                    bad_rows_pages.append(extent)

        present_before_rebuild = set(rows_by_id)
        missing_by_id = {}
        for row_id in sorted(index_ids - present_before_rebuild):
            missing_by_id[row_id] = MissingEntry(
                row_id, "row_not_recoverable",
                email_hash=index_hashes_by_id.get(row_id),
            )
        missing_entries = [missing_by_id[row_id] for row_id in sorted(missing_by_id)]

        needs_rebuild = bool(bad_rows_pages or bad_index_pages or pointer_errors)

        index_to_keep = {}
        for key, value in index_items:
            if len(value) == 4:
                index_to_keep[key] = value

        if needs_rebuild:
            rebuilt_rows = [(row_id, serialize_row(row_id, user, email))
                            for row_id, (user, email) in sorted(rows_by_id.items())]
            self.rows.rebuild(rebuilt_rows)

            # Keep salvaged index entries, including entries for rows that are
            # individually marked missing.  That preserves the evidence needed
            # to report the same missing ids after a later clean restart.
            for row_id, (user, email) in rows_by_id.items():
                index_to_keep[hash_email(email)] = struct.pack("I", row_id)
            self.index.rebuild(sorted(index_to_keep.items(), key=lambda item: item[0]))
        else:
            # No structural damage: replay committed records onto the live tree.
            # Replace-on-duplicate makes this safe if a row was already on disk.
            for entry in committed:
                row = self._valid_wal_data(entry)
                if row is not None:
                    self._apply(*row)

        # A rebuild repairs the files; a non-empty WAL has to be checkpointed
        # so a second restart sees no outstanding redo, as before.
        if needs_rebuild or os.path.getsize(self.wal.filename):
            self.checkpoint()

        report = RecoveryReport(
            truncated=rows_was_truncated or index_was_truncated,
            truncated_bytes=rows_truncated_bytes,
            index_truncated_bytes=index_truncated_bytes,
            damaged=bool(bad_rows_pages or bad_index_pages or pointer_errors),
            rebuilt=needs_rebuild,
            salvaged_records=len(row_items),
            wal_recovered=wal_recovered,
            present_rows=len(rows_by_id),
            uncommitted_ids=[row[0] for entry in uncommitted
                             if (row := self._valid_wal_data(entry)) is not None],
            missing=missing_entries,
            pages=rows_extents,
            bad_pages=bad_rows_pages,
            index_pages=index_extents,
            index_bad_pages=bad_index_pages,
            unresolved_lost_cells=unresolved_cells,
            pointer_errors=pointer_errors,
        )
        self.recovery_report = report
        return wal_recovered

    def insert(self, row_id, username, email):
        if not 0 <= row_id <= MAX_INT_KEY:
            raise ValueError("id must fit in an unsigned 32-bit integer")
        if len(username.encode("utf-8")) > USERNAME_SIZE or len(email.encode("utf-8")) > EMAIL_SIZE:
            raise ValueError(f"username is limited to {USERNAME_SIZE} bytes and email to {EMAIL_SIZE}")
        if self.rows.search(row_id) is not None:
            raise KeyError(f"duplicate id {row_id}")

        txn_id = self.wal.log_start(row_id, username, email)  # 1. log first
        self._apply(row_id, username, email)                  # 2. change pages in memory
        self.wal.log_commit(txn_id)                           # 3. durable from here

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

    # ----- local verification / diagnosis -----
    def _tree(self, tree):
        if tree in ("rows", "row", "main", "mydb.db", None):
            return self.rows
        if tree in ("index", "idx", "email.idx"):
            return self.index
        raise ValueError("tree must be 'rows' or 'index'")

    def verify_page(self, page_num, tree="rows"):
        """Verify one page without copying or scanning the rest of the file."""
        return self._tree(tree).verify_page(page_num)

    page_status = verify_page
    validate_page = verify_page
    recover_page = verify_page

    def diagnose_page(self, page_num, row_id=None, tree="rows"):
        """Local diagnosis: one page, and at most one corresponding WAL record."""
        page = self.verify_page(page_num, tree=tree)
        record = None
        if row_id is not None:
            record = self.wal.record_for(row_id, committed_only=True)
        return LocalDiagnosis(page=page, wal_record=record, row_id=row_id)

    inspect_page = diagnose_page
    local_diagnose_page = diagnose_page

    def verify_entry_in_page(self, page_num, row_id, tree="rows"):
        return self.diagnose_page(page_num, row_id=row_id, tree=tree)

    def verify_row(self, row_id):
        page_num = self.rows.find_leaf_page(row_id)
        if page_num is None:
            missing = PageExtent(-1, 0, status="missing", error="row page is absent")
            page = PageVerification(page_num=-1, extent=missing,
                                    errors=["row page is absent"])
            return LocalDiagnosis(page=page, row_id=row_id)
        return self.diagnose_page(page_num, row_id=row_id, tree="rows")

    def checkpoint(self):
        """Write both trees to disk, then drop the WAL.

        A crash anywhere in here is safe: the WAL is still intact and replay is
        idempotent, so recovery just redoes it on top of whichever files made it.
        """
        self.rows.pager.checkpoint()
        _failpoint("between_checkpoints")
        self.index.pager.checkpoint()
        _failpoint("before_wal_truncate")
        self.wal.truncate()

    def close(self):
        self.checkpoint()
        self.rows.close()
        self.index.close()
        self.wal.close()
