"""B-Tree over fixed-size pages: 4-byte integer keys, fixed-size values."""
import struct

from .pager import PAGE_SIZE, Pager

NODE_INTERNAL = 0
NODE_LEAF = 1
MAX_INT_KEY = 4294967295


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

    # --- page <-> list-of-cells ---
    def _read_leaf(self, node):
        cells = []
        for i in range(struct.unpack_from("I", node, self.OFF_CELLS)[0]):
            off = self.header_size + i * self.leaf_cell_size
            cells.append((struct.unpack_from("I", node, off)[0], node[off + 4:off + self.leaf_cell_size]))
        return cells

    def _write_leaf(self, node, cells):
        struct.pack_into("I", node, self.OFF_CELLS, len(cells))
        for i, (k, v) in enumerate(cells):
            off = self.header_size + i * self.leaf_cell_size
            struct.pack_into("I", node, off, k)
            node[off + 4:off + self.leaf_cell_size] = v

    def _read_internal(self, node):
        cells = []
        for i in range(struct.unpack_from("I", node, self.OFF_CELLS)[0]):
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
    def _find_leaf_node(self, key):
        page_num = 0
        node = self.pager.get_page(page_num)
        while struct.unpack_from("B", node, self.OFF_TYPE)[0] == NODE_INTERNAL:
            cells = self._read_internal(node)
            page_num = next((c["ptr"] for c in cells if key <= c["key"]), cells[-1]["ptr"])
            node = self.pager.get_page(page_num)
        return page_num, node

    def find_leaf_page(self, key):
        return self._find_leaf_node(key)[0]

    def search(self, key):
        _, node = self._find_leaf_node(key)
        while True:
            cells = self._read_leaf(node)
            for k, v in cells:
                if k == key:
                    return v
            if cells and cells[-1][0] > key:
                return None
            next_page = struct.unpack_from("I", node, self.OFF_NEXT)[0]
            if next_page == 0:
                return None
            node = self.pager.get_page(next_page)

    def search_all(self, key):
        """Return every value stored under ``key``.

        Duplicate keys stay adjacent in key order, but a leaf split can move
        some of them to the following leaf. The leaf chain is therefore used
        to collect the rest, stopping as soon as the key range is exhausted.
        """
        _, node = self._find_leaf_node(key)
        values = []
        while True:
            cells = self._read_leaf(node)
            values.extend(v for k, v in cells if k == key)
            if cells and cells[-1][0] > key:
                break
            next_page = struct.unpack_from("I", node, self.OFF_NEXT)[0]
            if next_page == 0:
                break
            node = self.pager.get_page(next_page)
        return values

    def insert(self, key, val_bytes):
        """Insert, or replace the value if the key exists.

        Replace-on-duplicate is what makes WAL replay idempotent: redoing an
        insert that already reached the data file changes nothing.
        """
        page_num, node = self._find_leaf_node(key)
        cells = self._read_leaf(node)

        for i, (k, _) in enumerate(cells):
            if k == key:
                cells[i] = (key, val_bytes)
                self._write_leaf(node, cells)
                return

        self._insert_new_cell(page_num, node, cells, key, val_bytes)

    def insert_duplicate(self, key, val_bytes):
        """Insert a value without replacing existing values for the same key.

        This is used by the secondary index so hash collisions form a bucket
        instead of overwriting each other. Re-inserting the exact same pair is
        a no-op, which keeps WAL replay idempotent.
        """
        if any(v == val_bytes for v in self.search_all(key)):
            return

        page_num, node = self._find_leaf_node(key)
        cells = self._read_leaf(node)
        self._insert_new_cell(page_num, node, cells, key, val_bytes)

    def _insert_new_cell(self, page_num, node, cells, key, val_bytes):
        """Append a cell, splitting the leaf when it is full."""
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

    def remove(self, key, val_bytes):
        """Remove one exact (key, value) pair. Returns whether it was present."""
        _, node = self._find_leaf_node(key)
        while True:
            cells = self._read_leaf(node)
            for i, (k, v) in enumerate(cells):
                if k == key and v == val_bytes:
                    del cells[i]
                    self._write_leaf(node, cells)
                    return True
            if cells and cells[-1][0] > key:
                return False
            next_page = struct.unpack_from("I", node, self.OFF_NEXT)[0]
            if next_page == 0:
                return False
            node = self.pager.get_page(next_page)

    def _insert_internal(self, page_num, left_max_key, left_child, right_child):
        node = self.pager.get_page(page_num)
        cells = self._read_internal(node)

        for i, c in enumerate(cells):
            if c["ptr"] == left_child:
                old_key = c["key"]
                cells[i]["key"] = left_max_key
                cells.insert(i + 1, {"key": old_key, "ptr": right_child})
                break

        if len(cells) > self.max_internal_cells:
            raise RuntimeError("internal node is full: splitting internal nodes is not implemented")
        self._write_internal(node, cells)

    def close(self):
        self.pager.close()
