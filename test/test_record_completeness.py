import random
import tracemalloc

from io import BytesIO

from warcio.archiveiterator import (ArchiveIterator, COMPLETE,
                                    CONTENT_COMPLETE)
from warcio.warcwriter import BufferWARCWriter


def _payload(size, seed):
    rnd = random.Random(seed)
    try:
        return rnd.randbytes(size)
    except AttributeError:  # pragma: no cover - Python < 3.9
        return bytes(rnd.getrandbits(8) for _ in range(size))


def _make_warc(sizes):
    writer = BufferWARCWriter(gzip=True)
    for index, size in enumerate(sizes):
        payload = _payload(size, index)
        record = writer.create_warc_record(
            'http://example.com/%d' % index, 'resource',
            payload=BytesIO(payload), length=len(payload))
        writer.write_record(record)
    return writer.get_contents()


class _SequentialReader(object):
    """A read-only, forward-only stream which rejects any seek."""

    def __init__(self, data):
        self.data = data
        self.pos = 0
        self.bytes_read = 0

    def tell(self):
        return self.pos

    def read(self, size=-1):
        if size is None or size < 0:
            size = len(self.data) - self.pos
        end = min(self.pos + size, len(self.data))
        result = self.data[self.pos:end]
        self.pos = end
        self.bytes_read += len(result)
        return result

    def seek(self, *args):
        raise AssertionError('archive input was seeked')


def test_complete_records_keep_offsets_and_lengths():
    data = _make_warc([32 * 1024, 512 * 1024])
    records = list(ArchiveIterator(_SequentialReader(data)))

    assert [record.completeness for record in records] == [COMPLETE, COMPLETE]
    assert [record.complete for record in records] == [True, True]
    assert [record.content_complete for record in records] == [True, True]
    assert [record.record_offset for record in records] == [0, records[0].record_length]


def test_last_record_content_complete_without_gzip_trailer():
    data = _make_warc([32 * 1024, 512 * 1024])
    full_records = list(ArchiveIterator(BytesIO(data)))
    first_offset = full_records[0].record_offset
    first_length = full_records[0].record_length

    truncated = data[:-8]
    reader = _SequentialReader(truncated)
    it = ArchiveIterator(reader)
    seen = []
    for record in it:
        body = record.content_stream().read()
        seen.append((record.completeness, record.complete,
                     record.content_complete, record.gzip_complete,
                     record.record_offset, record.record_length, len(body)))

    assert len(seen) == 2
    assert seen[0][:4] == (COMPLETE, True, True, True)
    assert seen[0][4] == first_offset
    assert seen[0][5] == first_length
    assert seen[0][6] == 32 * 1024

    assert seen[1][:3] == (CONTENT_COMPLETE, False, True)
    assert seen[1][3] is False
    assert seen[1][6] == 512 * 1024
    assert it.record is None  # iterator exhausted and closed

    assert it.final_status == CONTENT_COMPLETE
    assert it.complete is False
    assert it.truncated is True

    # Forward-only, single-pass input: no seek, and no byte read twice.
    assert reader.bytes_read == len(truncated)


def test_completeness_scan_memory_is_bounded():
    data = _make_warc([32 * 1024, 512 * 1024])[:-8]

    tracemalloc.start()
    tracemalloc.reset_peak()
    try:
        it = ArchiveIterator(_SequentialReader(data))
        expected_sizes = [32 * 1024, 512 * 1024]
        for record in it:
            body = record.content_stream().read()
            assert len(body) == expected_sizes.pop(0)
            assert record.completeness is not None
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()

    assert peak < 1024 * 1024
