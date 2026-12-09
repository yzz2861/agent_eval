from .io import write_pair, read_pairs, TruncatedRecordError


TruncatedWALError = TruncatedRecordError
TruncatedWALRecordError = TruncatedRecordError


class WALRecovery(list):
    def __init__(
        self,
        records,
        valid_length,
        truncated=False,
        first_truncated_position=None,
        first_missing_byte_position=None,
    ):
        super().__init__(records)
        self.valid_length = valid_length
        self.truncated = truncated
        self.first_truncated_position = first_truncated_position
        self.first_missing_byte_position = first_missing_byte_position
        self.prefix_length = valid_length
        self.length = valid_length
        self.truncated_at = first_truncated_position
        self.first_underwritten_position = first_truncated_position
        self.first_underwrite_position = first_truncated_position
        self.first_missing_position = first_missing_byte_position

    @property
    def records(self):
        return list(self)

    @property
    def prefix(self):
        return list(self)


class WAL:
    """
    Write-ahead logging.
    """

    def __init__(self, path):
        self.path = path
        self.wal = open(path, 'ab+')

    def __del__(self):
        self.wal.close()

    def set(self, key, value):
        write_pair(self.wal.write, key, value)
        self.wal.flush()

    def restore(self, memtable):
        recovery = self.recover()
        for key, value in recovery.records:
            memtable[key] = value
        return recovery

    def recover(self):
        self.wal.seek(0)
        records = []
        truncated = False
        first_truncated_position = None
        first_missing_byte_position = None

        try:
            records.extend(read_pairs(self.wal.read))
        except TruncatedRecordError as error:
            truncated = True
            first_truncated_position = error.record_position
            first_missing_byte_position = error.missing_position

        if truncated:
            self.wal.seek(0, 2)
            self.wal.truncate(first_truncated_position)
            self.wal.flush()
            valid_length = first_truncated_position
        else:
            self.wal.seek(0, 2)
            valid_length = self.wal.tell()

        self.wal.seek(0, 2)
        return WALRecovery(
            records=records,
            valid_length=valid_length,
            truncated=truncated,
            first_truncated_position=first_truncated_position,
            first_missing_byte_position=first_missing_byte_position,
        )

    def clear(self):
        self.wal.seek(0)
        self.wal.truncate(0)
        self.wal.seek(0, 2)
