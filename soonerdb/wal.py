from .io import encode_pair, read_committed_pairs


class WAL:
    """
    Write-ahead logging.
    """

    def __init__(self, path):
        self.path = path
        self.wal = open(path, 'ab+')

    def __del__(self):
        self.close()

    def set(self, key, value):
        self.wal.write(encode_pair(key, value))
        self.wal.flush()

    def restore(self, memtable):
        self.wal.seek(0)
        read_position = 0

        def read_counting(size):
            nonlocal read_position
            chunk = self.wal.read(size)
            read_position += len(chunk or b'')
            return chunk

        good_offset = 0
        for key, value in read_committed_pairs(read_counting):
            memtable[key] = value
            good_offset = read_position

        file_size = self.path.stat().st_size
        if good_offset < file_size:
            self.wal.truncate(good_offset)
            self.wal.flush()

    def clear(self):
        self.wal.truncate(0)

    def close(self):
        if not self.wal.closed:
            self.wal.close()
