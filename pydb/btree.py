"""B-Tree over fixed-size pages: 4-byte integer keys, fixed-size values."""
import struct
from dataclasses import dataclass, field
from typing import Optional

from .pager import MAX_PAGES, PAGE_SIZE, Pager

NODE_INTERNAL = 0
NODE_LEAF = 1
MAX_INT_KEY = 4294967295


@dataclass
class PageVerification:
    """Result of checking one page using only that page's on-disk bytes."""

    page_num: int
    extent: object
    cells: list = field(default_factory=list)
    errors: list = field(default_factory=list)
    bytes_read: int = 0

    @property
    def status(self):
        return self.extent.status

    @property
    def complete(self):
        return self.extent.complete

    @property
    def usable(self):
        return self.extent.usable

    @property
    def kind(self):
        return self.extent.kind

    @property
    def written_bytes(self):
        return self.extent.written_bytes

    @property
    def required_bytes(self):
        return self.extent.required_bytes

    @property
    def cells_expected(self):
        return self.extent.cells_expected

    @property
    def cells_present(self):
        return self.extent.cells_present

    @property
    def missing_bytes(self):
        return self.extent.missing_bytes

    @property
    def ok(self):
        return self.complete and not self.errors

    @property
    def valid(self):
        return self.ok

    @property
    def keys(self):
        return [cell[0] if isinstance(cell, tuple) else cell["key"] for cell in self.cells]

    def as_dict(self):
        return {
            "page_num": self.page_num,
            "status": self.status,
            "kind": self.kind,
            "complete": self.complete,
            "usable": self.usable,
            "ok": self.ok,
            "written_bytes": self.written_bytes,
            "required_bytes": self.required_bytes,
            "cells_expected": self.cells_expected,
            "cells_present": self.cells_present,
            "missing_bytes": self.missing_bytes,
            "keys": self.keys,
            "errors": list(self.errors),
        }

    def __getitem__(self, key):
        return self.as_dict()[key]


class BTree:
    def __init__(self, filename, val_size):
        self.val_size = val_size
        self.key_size = 4
        self.leaf_cell_size = self.key_size + self.val_size
        self.internal_cell_size = 8

        self.OFF_TYPE, self.OFF_ROOT, self.OFF_PARENT, self.OFF_CELLS, self.OFF_NEXT = 0, 1, 2, 6, 10
        self.header_size = 14
        self.max_leaf_cells = (PAGE_SIZE - self.header_size) // self.leaf_cell_size
        self.max_internal_cells = (PAGE_SIZE - self.header_size) // self.internal_cell_size

        self.pager = Pager(filename)
        if self.pager.file_length == 0:
            self._init_leaf(self.pager.get_page(0), is_root=True)

    def _init_leaf(self, node, is_root=False):
        struct.pack_into("BBII", node, 0, NODE_LEAF, 1 if is_root else 0, 0, 0)
        struct.pack_into("I", node, self.OFF_NEXT, 0)

    def _init_internal(self, node, is_root=False):
        struct.pack_into("BBII", node, 0, NODE_INTERNAL, 1 if is_root else 0, 0, 0)

    # --- physical truth about a page ---
    def page_extent(self, page_num):
        """Read exactly one page and describe how much of it reached disk."""
        return self.pager.page_extent(
            page_num,
            header_size=self.header_size,
            leaf_cell_size=self.leaf_cell_size,
            internal_cell_size=self.internal_cell_size,
        )

    page_status = page_extent
    inspect_page = page_extent

    def _extent_for_node(self, page_num, node):
        """Extent for an already-cached page without re-reading the file."""
        written = self.pager.physical_bytes(page_num)
        if written == 0:
            # A page allocated in this process has no physical extent yet; its
            # cached image is authoritative.
            return None
        raw = bytes(node[:written])
        return Pager.extent_from_bytes(
            page_num, raw, header_size=self.header_size,
            leaf_cell_size=self.leaf_cell_size,
            internal_cell_size=self.internal_cell_size,
        )

    def _cell_limit(self, node, page_num, expected):
        if page_num is None:
            return expected
        extent = self._extent_for_node(page_num, node)
        if extent is None:
            return expected
        if extent.cells_present is None:
            return 0
        return min(expected, extent.cells_present)

    # --- page <-> list-of-cells ---
    def _read_leaf(self, node, page_num=None):
        try:
            count = struct.unpack_from("I", node, self.OFF_CELLS)[0]
        except struct.error:
            return []
        count = min(count, self.max_leaf_cells)
        count = self._cell_limit(node, page_num, count)
        cells = []
        for i in range(count):
            off = self.header_size + i * self.leaf_cell_size
            cells.append((struct.unpack_from("I", node, off)[0], node[off + 4:off + self.leaf_cell_size]))
        return cells

    def _write_leaf(self, node, cells):
        struct.pack_into("I", node, self.OFF_CELLS, len(cells))
        for i, (k, v) in enumerate(cells):
            off = self.header_size + i * self.leaf_cell_size
            struct.pack_into("I", node, off, k)
            node[off + 4:off + self.leaf_cell_size] = v

    def _read_internal(self, node, page_num=None):
        try:
            count = struct.unpack_from("I", node, self.OFF_CELLS)[0]
        except struct.error:
            return []
        count = min(count, self.max_internal_cells)
        count = self._cell_limit(node, page_num, count)
        cells = []
        for i in range(count):
            off = self.header_size + i * self.internal_cell_size
            cells.append({"key": struct.unpack_from("I", node, off)[0], "ptr": struct.unpack_from("I", node, off + 4)[0]})
        return cells

    def _write_internal(self, node, cells):
        struct.pack_into("I", node, self.OFF_CELLS, len(cells))
        for i, c in enumerate(cells):
            off = self.header_size + i * self.internal_cell_size
            struct.pack_into("I", node, off, c["key"])
            struct.pack_into("I", node, off + 4, c["ptr"])

    # --- core ---
    def find_leaf_page(self, key):
        page_num = 0
        node = self.pager.get_page(page_num)
        while struct.unpack_from("B", node, self.OFF_TYPE)[0] == NODE_INTERNAL:
            extent = self._extent_for_node(page_num, node)
            if extent is not None and not extent.complete:
                return None
            cells = self._read_internal(node, page_num)
            if not cells:
                return None
            page_num = next((c["ptr"] for c in cells if key <= c["key"]), cells[-1]["ptr"])
            if page_num >= MAX_PAGES:
                return None
            if (page_num >= self.pager.num_pages or not self.pager.page_exists(page_num)) \
                    and self.pager.pages[page_num] is None:
                return None
            node = self.pager.get_page(page_num)
        return page_num

    def search(self, key):
        page_num = self.find_leaf_page(key)
        if page_num is None:
            return None
        node = self.pager.get_page(page_num)
        if struct.unpack_from("B", node, self.OFF_TYPE)[0] != NODE_LEAF:
            return None
        return next((v for k, v in self._read_leaf(node, page_num) if k == key), None)

    def insert(self, key, val_bytes):
        """Insert, or replace the value if the key exists.

        Replace-on-duplicate is what makes WAL replay idempotent: redoing an
        insert that already reached the data file changes nothing.
        """
        page_num = self.find_leaf_page(key)
        if page_num is None:
            raise RuntimeError("tree is damaged; rebuild it before inserting")
        node = self.pager.get_page(page_num)
        cells = self._read_leaf(node, page_num)

        for i, (k, _) in enumerate(cells):
            if k == key:
                cells[i] = (key, val_bytes)
                self._write_leaf(node, cells)
                return

        cells.append((key, val_bytes))
        cells.sort(key=lambda x: x[0])

        if len(cells) <= self.max_leaf_cells:
            self._write_leaf(node, cells)
            return

        # split the leaf
        split_idx = len(cells) // 2
        self._write_leaf(node, cells[:split_idx])

        new_page_num = self.pager.num_pages
        new_node = self.pager.get_page(new_page_num)
        self._init_leaf(new_node)
        self._write_leaf(new_node, cells[split_idx:])

        struct.pack_into("I", new_node, self.OFF_NEXT, struct.unpack_from("I", node, self.OFF_NEXT)[0])
        struct.pack_into("I", node, self.OFF_NEXT, new_page_num)
        left_max_key = cells[:split_idx][-1][0]

        if struct.unpack_from("B", node, self.OFF_ROOT)[0]:
            # root stays on page 0: move the left half out and turn page 0 into an internal node
            left_page_num = self.pager.num_pages
            left_node = self.pager.get_page(left_page_num)
            left_node[:] = node[:]
            struct.pack_into("B", left_node, self.OFF_ROOT, 0)

            self._init_internal(node, is_root=True)
            self._write_internal(node, [{"key": left_max_key, "ptr": left_page_num}, {"key": MAX_INT_KEY, "ptr": new_page_num}])
            struct.pack_into("I", left_node, self.OFF_PARENT, 0)
            struct.pack_into("I", new_node, self.OFF_PARENT, 0)
        else:
            parent_page = struct.unpack_from("I", node, self.OFF_PARENT)[0]
            struct.pack_into("I", new_node, self.OFF_PARENT, parent_page)
            self._insert_internal(parent_page, left_max_key, page_num, new_page_num)

    def _insert_internal(self, page_num, left_max_key, left_child, right_child):
        node = self.pager.get_page(page_num)
        cells = self._read_internal(node, page_num)

        for i, c in enumerate(cells):
            if c["ptr"] == left_child:
                old_key = c["key"]
                cells[i]["key"] = left_max_key
                cells.insert(i + 1, {"key": old_key, "ptr": right_child})
                break

        if len(cells) > self.max_internal_cells:
            raise RuntimeError("internal node is full: splitting internal nodes is not implemented")
        self._write_internal(node, cells)

    # --- salvage / diagnostics ---
    def scan_items(self, *, include_partial=True):
        """Return every row-like cell in every readable leaf page.

        This walks pages physically, not via parent pointers.  It is the right
        primitive for recovery: a truncated routing page must not hide intact
        leaf pages that are still present in the file.
        """
        items = []
        for page_num in range(self.pager.num_pages):
            raw = self.pager.read_page_exact(page_num)
            extent = Pager.extent_from_bytes(
                page_num, raw, header_size=self.header_size,
                leaf_cell_size=self.leaf_cell_size,
                internal_cell_size=self.internal_cell_size,
            )
            if extent.kind != "leaf" or extent.cells_present is None:
                continue
            if extent.cells_present == 0 and extent.cells_expected:
                continue
            if not include_partial and not extent.complete:
                continue
            node = bytearray(raw.ljust(PAGE_SIZE, b"\x00"))
            count = min(struct.unpack_from("I", node, self.OFF_CELLS)[0],
                        self.max_leaf_cells, extent.cells_present)
            for i in range(count):
                off = self.header_size + i * self.leaf_cell_size
                key = struct.unpack_from("I", node, off)[0]
                value = bytes(node[off + 4:off + self.leaf_cell_size])
                items.append((key, value))
        return sorted(items, key=lambda item: item[0])

    iter_items = scan_items
    items = scan_items

    def keys(self):
        return [key for key, _ in self.scan_items()]

    def verify_page(self, page_num):
        """Verify exactly one page; never reads or copies any other page."""
        raw = self.pager.read_page_exact(page_num)
        extent = Pager.extent_from_bytes(
            page_num, raw, header_size=self.header_size,
            leaf_cell_size=self.leaf_cell_size,
            internal_cell_size=self.internal_cell_size,
        )
        result = PageVerification(page_num=page_num, extent=extent,
                                   bytes_read=len(raw))
        if extent.error:
            result.errors.append(extent.error)
        if extent.cells_present is None:
            return result

        node = bytearray(raw.ljust(PAGE_SIZE, b"\x00"))
        try:
            count = min(struct.unpack_from("I", node, self.OFF_CELLS)[0],
                        extent.cells_expected or 0, extent.cells_present)
        except struct.error:
            result.errors.append("cell header is unreadable")
            return result
        if count < (extent.cells_expected or 0):
            result.errors.append(
                f"missing {extent.cells_expected - count} of {extent.cells_expected} cells")

        for i in range(count):
            if extent.kind == "leaf":
                off = self.header_size + i * self.leaf_cell_size
                try:
                    key = struct.unpack_from("I", node, off)[0]
                    value = bytes(node[off + 4:off + self.leaf_cell_size])
                except struct.error:
                    result.errors.append(f"cell {i} is unreadable")
                    break
                if i and key < result.cells[-1][0]:
                    result.errors.append(f"leaf keys out of order at cell {i}")
                result.cells.append((key, value))
            else:
                off = self.header_size + i * self.internal_cell_size
                try:
                    key = struct.unpack_from("I", node, off)[0]
                    ptr = struct.unpack_from("I", node, off + 4)[0]
                except struct.error:
                    result.errors.append(f"cell {i} is unreadable")
                    break
                if i and key < result.cells[-1]["key"]:
                    result.errors.append(f"internal keys out of order at cell {i}")
                if ptr >= MAX_PAGES:
                    result.errors.append(f"implausible child pointer {ptr} at cell {i}")
                elif ptr >= self.pager.num_pages or (
                        not self.pager.page_exists(ptr) and self.pager.pages[ptr] is None):
                    result.errors.append(f"child page {ptr} is absent at cell {i}")
                result.cells.append({"key": key, "ptr": ptr})
        return result

    validate_page = verify_page
    diagnose_page = verify_page
    recover_page = verify_page

    def page_extents(self, *, skip_complete=True):
        """Inspect all existing pages one at a time."""
        statuses = []
        for page_num in range(self.pager.num_pages):
            extent = self.page_extent(page_num)
            if skip_complete and extent.complete and extent.fully_written:
                continue
            statuses.append(extent)
        return statuses

    def reference_errors(self):
        """Find internal cells that point outside the pages present on disk."""
        errors = []
        if self.pager.file_length and not self.pager.page_exists(0):
            errors.append((0, None, "root page is absent"))
        for page_num in range(self.pager.num_pages):
            raw = self.pager.read_page_exact(page_num)
            extent = Pager.extent_from_bytes(
                page_num, raw, header_size=self.header_size,
                leaf_cell_size=self.leaf_cell_size,
                internal_cell_size=self.internal_cell_size,
            )
            if extent.kind != "internal" or extent.cells_present is None:
                continue
            node = bytearray(raw.ljust(PAGE_SIZE, b"\x00"))
            count = min(extent.cells_present, self.max_internal_cells,
                        struct.unpack_from("I", node, self.OFF_CELLS)[0])
            for i in range(count):
                ptr = struct.unpack_from("I", node, self.header_size + i * self.internal_cell_size + 4)[0]
                if ptr >= self.pager.num_pages or ptr >= MAX_PAGES:
                    errors.append((page_num, ptr, "child page is absent"))
        return errors

    def rebuild(self, items):
        """Replace the in-memory tree with a fresh tree built from items."""
        self.pager.reset_empty()
        self._init_leaf(self.pager.get_page(0), is_root=True)
        for key, value in items:
            self.insert(key, value)

    def close(self):
        self.pager.close()
