from io import BytesIO

import fastavro
from fastavro.write import Writer


SCHEMA = {
    "type": "record",
    "name": "append_recovery",
    "fields": [{"name": "field", "type": "string"}],
}


class CountingIO:
    def __init__(self, stream, start_counting=None):
        self.stream = stream
        self.start_counting = start_counting
        self.read_bytes = 0
        self.written_bytes = 0
        self.read_min = None

    def seekable(self):
        return True

    def readable(self):
        return True

    def writable(self):
        return True

    def seek(self, offset, whence=0):
        return self.stream.seek(offset, whence)

    def tell(self):
        return self.stream.tell()

    def read(self, size=-1):
        position = self.stream.tell()
        data = self.stream.read(size)
        if data and (
            self.start_counting is None or position >= self.start_counting
        ):
            self.read_bytes += len(data)
            self.read_min = (
                position
                if self.read_min is None
                else min(self.read_min, position)
            )
        return data

    def write(self, data):
        size = self.stream.write(data)
        self.written_bytes += size
        return size

    def truncate(self, size=None):
        return self.stream.truncate(size)

    def flush(self):
        return self.stream.flush()


class PartialWriteIO(CountingIO):
    def __init__(self, stream, fail_after):
        super().__init__(stream)
        self.start_offset = stream.tell()
        self.fail_after = fail_after

    def write(self, data):
        remaining = self.fail_after - (self.stream.tell() - self.start_offset)
        if remaining <= 0:
            raise OSError("simulated interruption")
        size = min(len(data), remaining)
        written = super().write(data[:size])
        if written < len(data):
            raise OSError("simulated interruption")
        return written


class NoTruncateIO(CountingIO):
    truncate = None


def test_append_recovers_unfinished_tail_block():
    stream = BytesIO()
    fastavro.writer(stream, SCHEMA, [{"field": "old"}])
    committed_prefix = stream.getvalue()

    writer = Writer(stream, SCHEMA)
    writer.write({"field": "lost"})
    writer.flush()
    stream.truncate(stream.tell() - 1)

    recovery = Writer(stream, SCHEMA)
    assert recovery.confirmed_offset == len(committed_prefix)
    fastavro.writer(stream, SCHEMA, [{"field": "first"}, {"field": "second"}])

    stream.seek(0)
    assert list(fastavro.reader(stream)) == [
        {"field": "old"},
        {"field": "first"},
        {"field": "second"},
    ]
    assert stream.getvalue()[: len(committed_prefix)] == committed_prefix


def test_healthy_append_does_not_require_truncate():
    stream = BytesIO()
    fastavro.writer(stream, SCHEMA, [{"field": "old"}])

    writer = Writer(NoTruncateIO(stream), SCHEMA)
    writer.write({"field": "new"})
    writer.flush()

    stream.seek(0)
    assert list(fastavro.reader(stream)) == [
        {"field": "old"},
        {"field": "new"},
    ]


def test_append_recovery_reads_and_writes_only_tail_window():
    stream = BytesIO()
    record_size = 16 * 1024
    records = [{"field": "x" * record_size} for _ in range(4096)]
    fastavro.writer(stream, SCHEMA, records, sync_interval=record_size)
    committed_size = stream.tell()
    assert committed_size >= 64 * 1024 * 1024
    committed_prefix = stream.getvalue()

    writer = Writer(stream, SCHEMA, sync_interval=record_size)
    writer.write({"field": "y" * record_size})
    writer.flush()
    stream.truncate(stream.tell() - 1)
    partial_size = stream.tell()

    tail_start = partial_size - 256 * 1024 - 1
    counting_stream = CountingIO(stream, tail_start)
    recovery = Writer(counting_stream, SCHEMA, sync_interval=record_size)

    assert recovery.confirmed_offset == committed_size
    assert counting_stream.read_bytes <= 256 * 1024
    assert counting_stream.written_bytes <= 256 * 1024
    assert counting_stream.read_min >= tail_start
    assert stream.getvalue() == committed_prefix


def test_append_retry_after_interruption_before_confirmation():
    stream = BytesIO()
    fastavro.writer(stream, SCHEMA, [{"field": "old"}])
    committed_prefix = stream.getvalue()
    retry_records = [{"field": "first"}, {"field": "second"}]

    interrupted = PartialWriteIO(stream, 10)
    writer = Writer(interrupted, SCHEMA)
    for record in retry_records:
        writer.write(record)
    try:
        writer.flush()
    except OSError:
        pass
    else:
        raise AssertionError("simulated write interruption did not occur")

    recovery = Writer(stream, SCHEMA)
    assert recovery.confirmed_offset == len(committed_prefix)
    fastavro.writer(stream, SCHEMA, retry_records)

    stream.seek(0)
    assert list(fastavro.reader(stream)) == [
        {"field": "old"},
        *retry_records,
    ]
    assert stream.getvalue()[: len(committed_prefix)] == committed_prefix
