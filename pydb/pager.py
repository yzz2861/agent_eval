"""Page cache. The only component that reads or writes a data file."""
import os
import struct

PAGE_SIZE = 8192
MAX_PAGES = 5000
JOURNAL_MAGIC = b"PYDBJRN1"
JOURNAL_COMMIT_1 = b"COMMIT01"
JOURNAL_COMMIT_2 = b"COMMIT02"


def fsync_dir(path):
    """Make a rename durable: the directory entry has to reach disk too."""
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _read_exact(file_obj, size):
    data = file_obj.read(size)
    if len(data) != size:
        raise ValueError("short read in checkpoint journal")
    return data


class RollbackJournal:
    def __init__(self, directory, filename="checkpoint.journal"):
        self.directory = directory
        self.path = os.path.join(directory, filename)
        self.tmp_path = self.path + ".tmp"

    def begin(self, targets):
        with open(self.tmp_path, "wb") as journal:
            journal.write(JOURNAL_MAGIC)
            journal.write(struct.pack("I", len(targets)))
            for name, pager in targets:
                encoded_name = name.encode("utf-8")
                journal.write(struct.pack("H", len(encoded_name)))
                journal.write(encoded_name)
                journal.write(struct.pack("Q", pager.disk_num_pages * PAGE_SIZE))
                existing_pages = sorted(page_num for page_num in pager.dirty_pages
                                        if page_num < pager.disk_num_pages)
                journal.write(struct.pack("I", len(existing_pages)))
                for page_num in existing_pages:
                    pager.file.seek(page_num * PAGE_SIZE)
                    old_page = _read_exact(pager.file, PAGE_SIZE)
                    journal.write(struct.pack("I", page_num))
                    journal.write(old_page)
            journal.write(JOURNAL_COMMIT_1)
            journal.flush()
            os.fsync(journal.fileno())
        os.replace(self.tmp_path, self.path)
        fsync_dir(self.directory)
        with open(self.path, "r+b") as journal:
            journal.seek(0, os.SEEK_END)
            journal.write(JOURNAL_COMMIT_2)
            journal.flush()
            os.fsync(journal.fileno())
        fsync_dir(self.directory)

    def commit(self):
        os.remove(self.path)
        fsync_dir(self.directory)

    @classmethod
    def recover(cls, directory, filename="checkpoint.journal"):
        journal = cls(directory, filename)
        if not os.path.exists(journal.path):
            return False
        try:
            journal._apply_rollback()
        except (OSError, ValueError, struct.error):
            if os.path.exists(journal.path):
                os.remove(journal.path)
                fsync_dir(directory)
            return False
        os.remove(journal.path)
        fsync_dir(directory)
        return True

    def _apply_rollback(self):
        with open(self.path, "rb") as journal:
            if _read_exact(journal, len(JOURNAL_MAGIC)) != JOURNAL_MAGIC:
                raise ValueError("bad checkpoint journal magic")
            file_count = struct.unpack("I", _read_exact(journal, 4))[0]
            for _ in range(file_count):
                name_length = struct.unpack("H", _read_exact(journal, 2))[0]
                name = _read_exact(journal, name_length).decode("utf-8")
                original_size = struct.unpack("Q", _read_exact(journal, 8))[0]
                page_count = struct.unpack("I", _read_exact(journal, 4))[0]
                data_path = os.path.join(self.directory, name)
                with open(data_path, "r+b") as data_file:
                    for _ in range(page_count):
                        page_num = struct.unpack("I", _read_exact(journal, 4))[0]
                        page_data = _read_exact(journal, PAGE_SIZE)
                        data_file.seek(page_num * PAGE_SIZE)
                        data_file.write(page_data)
                    data_file.truncate(original_size)
                    data_file.flush()
                    os.fsync(data_file.fileno())
            if _read_exact(journal, len(JOURNAL_COMMIT_1)) != JOURNAL_COMMIT_1:
                raise ValueError("checkpoint journal was not committed")
            if _read_exact(journal, len(JOURNAL_COMMIT_2)) != JOURNAL_COMMIT_2:
                raise ValueError("checkpoint journal commit was torn")
            if journal.read(1):
                raise ValueError("trailing data in checkpoint journal")


class Pager:
    def __init__(self, filename):
        self.filename = filename
        if not os.path.exists(filename):
            open(filename, "wb").close()
        self.file = open(filename, "rb")
        self.file_length = os.path.getsize(filename)
        self.num_pages = -(-self.file_length // PAGE_SIZE)
        self.disk_num_pages = self.num_pages
        self.pages = [None] * MAX_PAGES
        self.dirty_pages = set()
        self.page_loads = 0
        self.unchanged_page_loads = 0

    def mark_dirty(self, page_num):
        self.dirty_pages.add(page_num)

    def get_page(self, page_num):
        if page_num >= MAX_PAGES:
            raise RuntimeError(f"{self.filename} is full ({MAX_PAGES} pages)")
        if self.pages[page_num] is None:
            self.page_loads += 1
            if page_num < self.num_pages:
                self.unchanged_page_loads += 1
                self.file.seek(page_num * PAGE_SIZE)
                data = self.file.read(PAGE_SIZE)
                self.pages[page_num] = bytearray(data.ljust(PAGE_SIZE, b"\x00"))
            else:
                self.pages[page_num] = bytearray(PAGE_SIZE)
                self.num_pages = page_num + 1
                self.dirty_pages.add(page_num)
        return self.pages[page_num]

    def apply_checkpoint(self):
        with open(self.filename, "r+b") as out:
            for page_num in sorted(self.dirty_pages):
                out.seek(page_num * PAGE_SIZE)
                out.write(self.pages[page_num])
            out.flush()
            os.fsync(out.fileno())
        self.file.close()
        self.file = open(self.filename, "rb")
        self.file_length = os.path.getsize(self.filename)
        self.disk_num_pages = self.num_pages
        self.dirty_pages.clear()
        self.unchanged_page_loads = 0

    def checkpoint(self):
        directory = os.path.dirname(os.path.abspath(self.filename))
        journal = RollbackJournal(directory, os.path.basename(self.filename) + ".journal")
        journal.begin([(os.path.basename(self.filename), self)])
        self.apply_checkpoint()
        journal.commit()

    def close(self):
        self.file.close()
