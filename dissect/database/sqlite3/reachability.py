from __future__ import annotations

import logging
import os
from dataclasses import dataclass, field
from io import BytesIO
from typing import TYPE_CHECKING

from dissect.database.sqlite3.c_sqlite3 import c_sqlite3

if TYPE_CHECKING:
    from collections.abc import Iterator

    from dissect.database.sqlite3.sqlite3 import Cell, SQLite3

log = logging.getLogger(__name__)
log.setLevel(os.getenv("DISSECT_LOG_SQLITE3", "CRITICAL"))

INTERIOR_PAGE_TYPES = {
    c_sqlite3.PAGE_TYPE_INTERIOR_INDEX,
    c_sqlite3.PAGE_TYPE_INTERIOR_TABLE,
}


@dataclass
class ReachabilityReport:
    """Offline reachability analysis of a single confirmed database snapshot.

    Attributes:
        label: Human readable label of the analyzed snapshot.
        active_pages: Pages reachable from the active b-trees (schema, tables, indices and their overflow chains).
        freelist_pages: Unique pages claimed free by the freelist (trunk pages and leaf pages). Repeated pointers
            to the same page do not prove multiple free slots, so duplicates are only counted in
            duplicate_freelist_references.
        unverifiable_pages: In-image pages that are neither reachable from an active tree nor claimed by the
            freelist, or that could not be parsed.
        freelist_claimed_count: The freelist page count as claimed by the database header.
        duplicate_freelist_references: Number of freelist pointers that reference an already claimed page.
    """

    label: str
    active_pages: set[int] = field(default_factory=set)
    freelist_pages: set[int] = field(default_factory=set)
    unverifiable_pages: set[int] = field(default_factory=set)
    freelist_claimed_count: int = 0
    duplicate_freelist_references: int = 0

    @property
    def conflicts(self) -> set[int]:
        """Pages claimed free by the freelist but still referenced by an active tree.

        These are cleanup claims that conflict with the surviving evidence in the image and must not be
        treated as cleanable.
        """
        return self.active_pages & self.freelist_pages

    def __repr__(self) -> str:
        return (
            f"<ReachabilityReport label={self.label} active={len(self.active_pages)} "
            f"freelist={len(self.freelist_pages)} unverifiable={len(self.unverifiable_pages)} "
            f"conflicts={len(self.conflicts)}>"
        )


def analyze_reachability(sqlite: SQLite3, label: str = "current") -> ReachabilityReport:
    """Analyze page reachability of a single database view.

    Walks the active b-trees from the schema, table and index roots (including overflow chains) and the
    freelist trunk chain, then partitions the in-image pages into active, freelist and unverifiable pages.

    Args:
        sqlite: The SQLite3 instance to analyze. Can be bound to a specific WAL checkpoint.
        label: Label to identify this snapshot in the returned report.
    """
    report = ReachabilityReport(label=label)

    active, active_unverifiable = _active_pages(sqlite)
    freelist, claimed_count, duplicates, freelist_unverifiable = _freelist_pages(sqlite)

    report.active_pages = active
    report.freelist_pages = freelist
    report.freelist_claimed_count = claimed_count
    report.duplicate_freelist_references = duplicates

    accounted = active | freelist
    unaccounted = set(range(1, sqlite.page_count + 1)) - accounted
    report.unverifiable_pages = active_unverifiable | freelist_unverifiable | unaccounted

    return report


def analyze_snapshots(sqlite: SQLite3) -> list[ReachabilityReport]:
    """Analyze page reachability for every confirmed snapshot of the database.

    Returns one report per confirmed WAL checkpoint (oldest first), followed by a report of the current view.
    """
    reports = []
    if sqlite.wal is not None:
        for idx, snapshot in enumerate(sqlite.checkpoints(), start=1):
            reports.append(analyze_reachability(snapshot, label=f"checkpoint-{idx}"))

    reports.append(analyze_reachability(sqlite, label="current"))
    return reports


def _active_pages(sqlite: SQLite3) -> tuple[set[int], set[int]]:
    """Collect pages reachable from the active b-trees and pages that could not be verified."""
    active: set[int] = set()
    unverifiable: set[int] = set()

    pending = [1]
    try:
        pending.extend(table.page for table in sqlite.tables())
        pending.extend(index.page for index in sqlite.indices())
    except Exception as e:
        log.warning("Unable to enumerate all schema roots: %s", e)

    while pending:
        num = pending.pop()
        if num in active or num in unverifiable:
            continue
        if num < 1 or num > sqlite.page_count:
            log.warning("Active tree references out-of-range page %d", num)
            continue

        try:
            page = sqlite.page(num)
        except Exception as e:
            log.warning("Unable to parse page %d referenced by an active tree: %s", num, e)
            unverifiable.add(num)
            continue

        active.add(num)

        try:
            cells = list(page.cells())
        except Exception as e:
            log.warning("Unable to parse cells of page %d: %s", num, e)
            unverifiable.add(num)
            continue

        if page.header.flags in INTERIOR_PAGE_TYPES:
            pending.append(page.right_page)
            pending.extend(cell.left_page for cell in cells)

        for cell in cells:
            try:
                for overflow_num in _overflow_pages(sqlite, cell):
                    if overflow_num not in active:
                        active.add(overflow_num)
            except Exception as e:  # noqa: PERF203
                log.warning("Unable to follow overflow chain of cell 0x%x on page %d: %s", cell.offset, num, e)
                unverifiable.add(num)

    return active, unverifiable


def _overflow_pages(sqlite: SQLite3, cell: Cell) -> Iterator[int]:
    """Yield the overflow page numbers of a cell, if the cell payload overflows."""
    if cell.size is None or cell.size <= cell.max_payload_size:
        return

    min_local = cell.min_payload_size
    max_local = cell.max_payload_size
    surplus = min_local + (cell.size - min_local) % (sqlite.usable_page_size - 4)
    local_size = surplus if surplus <= max_local else min_local

    offset = cell._offset + cell._record_offset + local_size
    next_page = c_sqlite3.uint32(cell.page.data[offset : offset + 4])
    remaining = cell.size - local_size

    seen = set()
    while next_page and remaining > 0:
        if next_page in seen:
            log.warning("Overflow chain cycle at page %d", next_page)
            break
        seen.add(next_page)
        yield next_page

        data_size = min(remaining + 4, sqlite.usable_page_size)
        buf = sqlite.raw_page(next_page)[:data_size]
        next_page = c_sqlite3.uint32(buf[:4])
        remaining -= data_size - 4


def _freelist_pages(sqlite: SQLite3) -> tuple[set[int], int, int, set[int]]:
    """Collect unique pages claimed by the freelist.

    Returns the unique freelist pages, the claimed freelist page count from the header, the number of
    duplicate freelist pointers and the pages that could not be verified.
    """
    header = _effective_header(sqlite)

    free: set[int] = set()
    unverifiable: set[int] = set()
    duplicates = 0

    next_trunk = header.first_freelist_page
    seen_trunks: set[int] = set()

    while next_trunk:
        if next_trunk in seen_trunks:
            log.warning("Freelist trunk cycle at page %d", next_trunk)
            break
        if next_trunk < 1 or next_trunk > sqlite.page_count:
            log.warning("Freelist trunk references out-of-range page %d", next_trunk)
            break
        seen_trunks.add(next_trunk)

        try:
            data = sqlite.raw_page(next_trunk)
        except Exception as e:
            log.warning("Unable to read freelist trunk page %d: %s", next_trunk, e)
            unverifiable.add(next_trunk)
            break

        free.add(next_trunk)

        trunk_next = c_sqlite3.uint32(data[0:4])
        leaf_count = c_sqlite3.uint32(data[4:8])

        capacity = (sqlite.usable_page_size - 8) // 4
        if leaf_count > capacity:
            log.warning("Freelist trunk page %d claims %d leaves, capping at %d", next_trunk, leaf_count, capacity)
            leaf_count = capacity

        for i in range(leaf_count):
            leaf = c_sqlite3.uint32(data[8 + i * 4 : 12 + i * 4])
            if leaf == 0:
                continue
            if leaf in free:
                # A repeated pointer to the same page does not prove an additional free slot.
                duplicates += 1
                continue
            if leaf < 1 or leaf > sqlite.page_count:
                log.warning("Freelist trunk page %d references out-of-range leaf %d", next_trunk, leaf)
                continue
            free.add(leaf)

        next_trunk = trunk_next

    return free, header.freelist_page_count, duplicates, unverifiable


def _effective_header(sqlite: SQLite3) -> c_sqlite3.header:
    """Read the database header as visible from the given view (checkpoint, WAL or main file)."""
    data = None

    if sqlite.checkpoint is not None and (frame := sqlite.checkpoint.get(1)):
        data = frame.data
    elif sqlite.wal is not None:
        for commit in reversed(sqlite.wal.commits):
            if (frame := commit.get(1)) and frame.valid:
                data = frame.data
                break

    if data is None:
        sqlite.fh.seek(0)
        data = sqlite.fh.read(len(c_sqlite3.header))

    return c_sqlite3.header(BytesIO(data))
