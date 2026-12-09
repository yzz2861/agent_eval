from .io import write_pair, write_tombstone, read_records


class WAL:
    """
    Write-ahead logging.
    """

    def __init__(self, path):
        self.path = path
        self.wal = open(path, 'ab+')

    def __del__(self):
        self.wal.close()

    def close(self):
        self.wal.close()

    def set(self, key, value):
        write_pair(self.wal.write, key, value)
        self.wal.flush()

    def delete(self, key):
        write_tombstone(self.wal.write, key)
        self.wal.flush()

    def restore(self, memtable):
        self.wal.seek(0)
        read_fn = self.wal.read
        for key, record in read_records(read_fn):
            memtable[key] = record

    def clear(self):
        self.wal.truncate(0)
