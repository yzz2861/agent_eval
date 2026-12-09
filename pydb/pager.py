"""Page cache. The only component that reads or writes a data file.

A page is valid because its bytes reached the file, not because the bytes
that *are* there happen to be zero.  The pager therefore keeps the physical
file length alongside the zero-padded in-memory page image.
"""
import os
from dataclasses import dataclass
from typing import Optional

PAGE_SIZE = 8192
MAX_PAGES = 5000


def fsync_dir(path):
    """Make a rename durable: the directory entry has to reach disk too."""
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


@dataclass(frozen=True)
class PageExtent:
    """What the file system can actually vouch for on one page.

    ``complete`` means every byte needed by the page's on-disk structure is
    present.  It deliberately does not mean ``PAGE_SIZE`` bytes are present:
    a checkpoint may leave unused zero padding at the end of a leaf, and a
    file truncated only inside that padding is not data loss.
    """

    page_num: int
    written_bytes: int
    required_bytes: Optional[int] = None
    cells_expected: Optional[int] = None
    cells_present: Optional[int] = None
    kind: Optional[str] = None
    status: str = "missing"
    complete: bool = False
    usable: bool = False
    error: Optional[str] = None

    @property
    def fully_written(self):
        return self.written_bytes == PAGE_SIZE

    @property
    def tail_truncated(self):
        return 0 < self.written_bytes < PAGE_SIZE

    @property
    def missing_bytes(self):
        """Bytes absent from the end of this page, whether needed or not."""
        return max(0, PAGE_SIZE - self.written_bytes)

    @property
    def missing_cells(self):
        if self.cells_expected is None or self.cells_present is None:
            return None
        return max(0, self.cells_expected - self.cells_present)

    @property
    def ok(self):
        return self.complete

    def as_dict(self):
        return {
            "page_num": self.page_num,
            "written_bytes": self.written_bytes,
            "required_bytes": self.required_bytes,
            "cells_expected": self.cells_expected,
            "cells_present": self.cells_present,
            "kind": self.kind,
            "status": self.status,
            "complete": self.complete,
            "usable": self.usable,
            "fully_written": self.fully_written,
            "tail_truncated": self.tail_truncated,
            "missing_bytes": self.missing_bytes,
            "missing_cells": self.missing_cells,
            "error": self.error,
        }

    def __getitem__(self, key):
        return self.as_dict()[key]


class Pager:
    def __init__(self, filename):
        self.filename = os.fspath(filename)
        if not os.path.exists(filename):
            open(filename, "wb").close()
        self.file = open(filename, "rb")
        self.file_length = os.path.getsize(filename)
        self.num_pages = -(-self.file_length // PAGE_SIZE)
        self.pages = [None] * MAX_PAGES
        # Counters make the local-diagnosis path testable without guessing.
        self.bytes_read = 0
        self.read_calls = 0

    def physical_bytes(self, page_num):
        """Number of bytes of this page that actually exist in the file."""
        if page_num < 0:
            raise ValueError("page number must be non-negative")
        start = page_num * PAGE_SIZE
        if start >= self.file_length:
            return 0
        return min(PAGE_SIZE, self.file_length - start)

    def page_exists(self, page_num):
        return self.physical_bytes(page_num) > 0

    @property
    def truncated_bytes(self):
        """Bytes missing from the final page compared with a full page."""
        if not self.file_length:
            return 0
        remainder = self.file_length % PAGE_SIZE
        return 0 if remainder == 0 else PAGE_SIZE - remainder

    @property
    def has_short_tail(self):
        return self.truncated_bytes != 0

    def read_page_exact(self, page_num):
        """Read only the bytes that physically exist for this one page.

        No other page is touched and no padding is added here.  This is the
        primitive used by verification/diagnosis.
        """
        length = self.physical_bytes(page_num)
        self.file.seek(page_num * PAGE_SIZE)
        data = self.file.read(length)
        self.bytes_read += len(data)
        self.read_calls += 1
        return data

    def get_page(self, page_num):
        if page_num >= MAX_PAGES:
            raise RuntimeError(f"{self.filename} is full ({MAX_PAGES} pages)")
        if self.pages[page_num] is None:
            if page_num < self.num_pages:
                data = self.read_page_exact(page_num)
                # The B-tree still needs a fixed-size buffer.  Keep the padding,
                # but callers that care use page_extent() to learn the truth.
                self.pages[page_num] = bytearray(data.ljust(PAGE_SIZE, b"\x00"))
            else:
                self.pages[page_num] = bytearray(PAGE_SIZE)
                self.num_pages = page_num + 1
        return self.pages[page_num]

    def page_extent(self, page_num, *, header_size=14, leaf_cell_size=None,
                    internal_cell_size=8):
        """Describe one page using this page's bytes only.

        The B-tree supplies the cell sizes.  A partly written header is
        ``missing``; a header plus some complete cells is ``partial``.  A
        short tail whose entire required cell area is present is logically
        complete, even though its unused zero padding did not reach disk.
        """
        page_num = int(page_num)
        raw = self.read_page_exact(page_num)
        return self.extent_from_bytes(page_num, raw, header_size=header_size,
                                     leaf_cell_size=leaf_cell_size,
                                     internal_cell_size=internal_cell_size)

    @staticmethod
    def extent_from_bytes(page_num, raw, *, header_size=14,
                          leaf_cell_size=None, internal_cell_size=8):
        written = len(raw)
        if written == 0:
            return PageExtent(page_num, 0, status="missing",
                              error="page is beyond end of file")
        if written < header_size:
            return PageExtent(page_num, written, status="missing",
                              error="header was not written")

        import struct

        node_type = struct.unpack_from("B", raw, 0)[0]
        if node_type == 1:  # NODE_LEAF
            kind = "leaf"
            if leaf_cell_size is None:
                # Without the value size we cannot know how many cells the page
                # needs, so report only the physical extent.  BTree always
                # supplies the size and gets the stronger logical answer.
                complete = written == PAGE_SIZE
                return PageExtent(
                    page_num,
                    written,
                    kind=kind,
                    status="complete" if complete else "short-tail",
                    complete=complete,
                    usable=written > 0,
                )
            cell_size = leaf_cell_size
            max_cells = (PAGE_SIZE - header_size) // cell_size
        elif node_type == 0:  # NODE_INTERNAL
            kind = "internal"
            cell_size = internal_cell_size
            max_cells = (PAGE_SIZE - header_size) // cell_size
        else:
            return PageExtent(page_num, written, status="invalid",
                              error=f"unknown node type {node_type}")

        count = struct.unpack_from("I", raw, 6)[0]
        if count > max_cells:
            return PageExtent(page_num, written, cells_expected=count,
                              kind=kind, status="invalid",
                              error=f"cell count {count} exceeds {max_cells}")
        if kind == "internal" and count == 0:
            # A never-written (all-zero) page also looks like this.  No real
            # internal node has zero routing cells.
            return PageExtent(page_num, written, cells_expected=0, cells_present=0,
                              kind=kind, status="invalid",
                              error="empty internal node (probably unwritten)")

        required = header_size + count * cell_size
        present = min(count, max(0, (written - header_size) // cell_size))
        if required > PAGE_SIZE:
            return PageExtent(page_num, written, required_bytes=required,
                              cells_expected=count, cells_present=present,
                              kind=kind, status="invalid",
                              error="node does not fit in one page")
        if present < count:
            return PageExtent(page_num, written, required_bytes=required,
                              cells_expected=count, cells_present=present,
                              kind=kind, status="partial", usable=present > 0,
                              error=f"only {present} of {count} cells were written")
        # All bytes required to represent the node are present.  Bytes after
        # required are unused padding; normal zeroes there are harmless.
        status = "complete" if written == PAGE_SIZE else "complete-short-tail"
        return PageExtent(page_num, written, required_bytes=required,
                          cells_expected=count, cells_present=present,
                          kind=kind, status=status, complete=True, usable=True)

    def page_status(self, page_num, *, header_size=14, leaf_cell_size=None,
                    internal_cell_size=8):
        return self.page_extent(page_num, header_size=header_size,
                                leaf_cell_size=leaf_cell_size,
                                internal_cell_size=internal_cell_size)

    inspect_page = page_status
    validate_page = page_status
    diagnose_page = page_status

    # Common spellings used by diagnostic callers.
    def is_page_complete(self, page_num):
        """True only when every physical byte of the page is present."""
        return self.physical_bytes(page_num) == PAGE_SIZE

    page_is_complete = is_page_complete
    page_fully_written = is_page_complete
    page_valid_bytes = lambda self, page_num: self.physical_bytes(page_num)

    def refresh(self):
        """Re-open the file and refresh physical length after an external change."""
        self.file.close()
        self.file = open(self.filename, "rb")
        self.file_length = os.path.getsize(self.filename)
        self.num_pages = -(-self.file_length // PAGE_SIZE)
        self.pages = [None] * MAX_PAGES

    def reset_empty(self):
        """Reset the in-memory page space without touching the old file.

        The old file remains the crash-safe source until the caller writes a
        new checkpoint and atomically renames it into place.
        """
        self.file.close()
        self.file = open(self.filename, "rb")
        self.file_length = 0
        self.num_pages = 0
        self.pages = [None] * MAX_PAGES

    def checkpoint(self):
        """Persist every page by writing a new file and renaming it over the old one.

        The file on disk is therefore always a complete, consistent tree: either
        the previous checkpoint or this one, never a half-written mix of both.
        """
        # ponytail: rewrites the whole file, O(database size). Track dirty pages
        # and add a double-write buffer once files outgrow memory.
        tmp = self.filename + ".tmp"
        with open(tmp, "wb") as out:
            for page_num in range(self.num_pages):
                out.write(self.get_page(page_num))
            out.flush()
            os.fsync(out.fileno())
        os.replace(tmp, self.filename)
        fsync_dir(os.path.dirname(os.path.abspath(self.filename)))
        self.file.close()
        self.file = open(self.filename, "rb")
        self.file_length = os.path.getsize(self.filename)

    def close(self):
        self.file.close()
