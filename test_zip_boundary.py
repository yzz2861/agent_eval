import io
import unittest
import zipfile

from stream_unzip import (
    ZipArchiveConsumer,
    ZipBoundaryError,
    ZipBoundaryStatus,
    ZipBoundaryTee,
    ZipConsumptionStatus,
    inspect_zip_boundary,
    stream_unzip,
    zip_archive_end_offset,
)
from stream_unzip.boundary import (
    CENTRAL_DIRECTORY_SIGNATURE,
    EOCD_SIGNATURE,
    RollingTail,
)


COMMENT_SIZE = 60000
RECEIPT = EOCD_SIGNATURE + b"RECEIPT-000000"


class CountingChunks:
    def __init__(self, data, chunk_size):
        self.data = data
        self.chunk_size = chunk_size
        self.position = 0
        self.bytes_read = 0

    def __iter__(self):
        return self

    def __next__(self):
        if self.position >= len(self.data):
            raise StopIteration
        chunk = self.data[self.position : self.position + self.chunk_size]
        self.position += len(chunk)
        self.bytes_read += len(chunk)
        return chunk


def make_comment():
    comment = bytearray(b"0123456789ABCDEF" * (COMMENT_SIZE // 16))
    comment[123:127] = EOCD_SIGNATURE
    comment[4096:4100] = CENTRAL_DIRECTORY_SIGNATURE
    comment[COMMENT_SIZE - 16 : COMMENT_SIZE - 12] = EOCD_SIGNATURE
    assert len(comment) == COMMENT_SIZE
    return bytes(comment)


def build_message(
    comment=None, receipt=RECEIPT, method=zipfile.ZIP_DEFLATED, contents=None
):
    if comment is None:
        comment = make_comment()
    if contents is None:
        contents = (
            ("stream.dat", b"x" * 1024),
            ("normal.dat", b"y" * 2048),
        )

    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=method) as archive:
        for name, data in contents:
            archive.writestr(name, data)
        archive.comment = comment

    zip_bytes = buffer.getvalue()
    return zip_bytes, comment, receipt, zip_bytes + receipt


def fixed_chunks(data, size):
    return [data[start : start + size] for start in range(0, len(data), size)]


def cut_chunks(data, cuts):
    cuts = sorted(set(cuts))
    return [data[start:end] for start, end in zip(cuts, cuts[1:]) if end > start]


def consume_consumer(chunks, **options):
    consumer = ZipArchiveConsumer(chunks, **options)
    files = {}
    for name, size, body in consumer:
        files[name.decode("utf-8")] = (size, b"".join(body))
    return consumer, consumer.report, files


class TestZipArchiveBoundary(unittest.TestCase):
    def test_60000_comment_and_18_byte_receipt_across_layouts(self):
        zip_bytes, comment, receipt, message = build_message()
        eocd_offset = len(zip_bytes) - 22 - COMMENT_SIZE

        layouts = {
            "single_chunk": [message],
            "zip_and_receipt_separate": [zip_bytes, receipt],
            "one_byte_chunks": fixed_chunks(message, 1),
            "seven_byte_chunks": fixed_chunks(message, 7),
            "structural_cuts": cut_chunks(
                message,
                [
                    0,
                    1,
                    eocd_offset,
                    eocd_offset + 1,
                    eocd_offset + 4,
                    eocd_offset + 21,
                    eocd_offset + 22,
                    eocd_offset + 23,
                    eocd_offset + 123,
                    eocd_offset + 4096,
                    eocd_offset + 30000,
                    len(zip_bytes) - 1,
                    len(zip_bytes),
                    len(message),
                ],
            ),
            "eocd_comment_receipt_same_chunk": [
                zip_bytes[: eocd_offset + 37],
                zip_bytes[eocd_offset + 37 :] + receipt,
            ],
            "receipt_cross_chunk": [
                zip_bytes[:-11],
                zip_bytes[-11:],
                receipt,
            ],
        }

        for label, chunks in layouts.items():
            with self.subTest(layout=label):
                consumer, report, files = consume_consumer(chunks)
                boundary = report.boundary

                self.assertEqual(report.status, ZipConsumptionStatus.COMPLETE.value)
                self.assertIsNone(report.error)
                self.assertEqual(boundary.status, ZipBoundaryStatus.COMPLETE.value)
                self.assertEqual(boundary.archive_end, len(zip_bytes))
                self.assertEqual(boundary.eocd_offset, eocd_offset)
                self.assertEqual(boundary.comment_offset, eocd_offset + 22)
                self.assertEqual(boundary.comment_length, COMMENT_SIZE)
                self.assertEqual(boundary.comment, comment)
                self.assertEqual(boundary.trailing, receipt)
                self.assertEqual(boundary.trailing_offset, len(zip_bytes))
                self.assertEqual(report.archive_end, len(zip_bytes))
                self.assertEqual(report.receipt, receipt)
                self.assertEqual(
                    boundary.central_directory_offset + boundary.central_directory_size,
                    eocd_offset,
                )

                self.assertEqual(
                    files,
                    {
                        "stream.dat": (1024, b"x" * 1024),
                        "normal.dat": (2048, b"y" * 2048),
                    },
                )
                self.assertEqual(
                    [entry.name for entry in report.files],
                    [b"stream.dat", b"normal.dat"],
                )
                self.assertTrue(
                    all(entry.status == "verified" for entry in report.files)
                )
                self.assertEqual(consumer.archive_end, len(zip_bytes))
                self.assertEqual(consumer.receipt, receipt)

    def test_existing_stream_unzip_can_combine_with_boundary_tee(self):
        zip_bytes, _comment, receipt, message = build_message()
        tee = ZipBoundaryTee(fixed_chunks(message, 13))
        files = {}

        for name, size, body in stream_unzip(tee):
            files[name] = (size, b"".join(body))

        boundary = tee.finish()
        self.assertEqual(boundary.status, ZipBoundaryStatus.COMPLETE.value)
        self.assertEqual(boundary.archive_end, len(zip_bytes))
        self.assertEqual(boundary.trailing, receipt)
        self.assertEqual(b"".join(tee.remaining_chunks()), receipt)
        self.assertEqual(tee.total_bytes, len(message))
        self.assertEqual(
            files,
            {
                b"stream.dat": (1024, b"x" * 1024),
                b"normal.dat": (2048, b"y" * 2048),
            },
        )

    def test_boundary_only_helpers(self):
        zip_bytes, _comment, receipt, message = build_message()
        boundary = inspect_zip_boundary(fixed_chunks(message, 29))

        self.assertEqual(boundary.archive_end, len(zip_bytes))
        self.assertEqual(boundary.trailing, receipt)
        self.assertEqual(
            zip_archive_end_offset(fixed_chunks(message, 101)),
            len(zip_bytes),
        )

    def test_tail_buffer_is_bounded_to_128_kib(self):
        tail = RollingTail(128 * 1024)
        data = b"abcdefgh" * 62500

        for start in range(0, len(data), 4096):
            tail.observe(data[start : start + 4096])
            self.assertLessEqual(tail.buffered_bytes, 128 * 1024)

        self.assertEqual(tail.total_bytes, len(data))
        self.assertEqual(tail.base_offset + tail.buffered_bytes, len(data))

    def test_first_file_chunk_is_available_before_outer_tail_is_read(self):
        content = b"early-file-body" * 700
        zip_bytes, _comment, _receipt, message = build_message(
            comment=b"E" * COMMENT_SIZE,
            receipt=b"",
            method=zipfile.ZIP_STORED,
            contents=(("early.dat", content),),
        )
        source = CountingChunks(message, 64)
        consumer = ZipArchiveConsumer(source, chunk_size=32)
        iterator = iter(consumer)

        name, size, body = next(iterator)
        self.assertEqual(name, b"early.dat")
        self.assertEqual(size, len(content))
        first_chunk = next(body)
        self.assertTrue(first_chunk)
        self.assertLess(source.bytes_read, len(message))

        remaining = b"".join(body)
        self.assertEqual(first_chunk + remaining, content)

        for _name, _size, remaining_body in iterator:
            b"".join(remaining_body)

        self.assertEqual(source.bytes_read, len(message))
        self.assertEqual(consumer.report.status, ZipConsumptionStatus.COMPLETE.value)
        self.assertEqual(consumer.archive_end, len(zip_bytes))

    def test_truncated_tail_keeps_verified_files_and_exposes_gap(self):
        zip_bytes, eocd_offset = self._damaged_fixture()
        damaged = zip_bytes[:-13]
        consumer, report, files = consume_consumer(fixed_chunks(damaged, 17))

        self.assertEqual(report.status, ZipConsumptionStatus.PARTIAL.value)
        self.assertEqual(set(files), {"keep.dat", "later.dat"})
        self.assertEqual(files["keep.dat"], (1600, b"verified-content" * 100))
        self.assertEqual(files["later.dat"], (550, b"second-file" * 50))
        self.assertEqual(
            {entry.name for entry in report.verified_files},
            {b"keep.dat", b"later.dat"},
        )

        boundary = report.boundary
        self.assertEqual(boundary.status, ZipBoundaryStatus.TRUNCATED.value)
        self.assertIsNone(boundary.archive_end)
        gap = boundary.unrecognized_tail
        self.assertIsNotNone(gap)
        self.assertEqual(gap.start_offset, eocd_offset)
        self.assertEqual(gap.end_offset, len(damaged))
        self.assertEqual(gap.content, damaged[eocd_offset:])
        self.assertIn("truncated", gap.reason)

    def test_corrupt_eocd_signature_localizes_unrecognized_interval(self):
        zip_bytes, eocd_offset = self._damaged_fixture()
        corrupted = bytearray(zip_bytes)
        corrupted[eocd_offset : eocd_offset + 4] = b"NOPE"
        corrupted = bytes(corrupted)

        consumer, report, files = consume_consumer(fixed_chunks(corrupted, 31))
        boundary = report.boundary
        gap = boundary.unrecognized_tail

        self.assertEqual(report.status, ZipConsumptionStatus.PARTIAL.value)
        self.assertEqual(set(files), {"keep.dat", "later.dat"})
        self.assertEqual(files["keep.dat"][1], b"verified-content" * 100)
        self.assertEqual(boundary.status, ZipBoundaryStatus.NOT_FOUND.value)
        self.assertIsNotNone(gap)
        self.assertEqual(gap.start_offset, eocd_offset)
        self.assertEqual(gap.end_offset, len(corrupted))
        self.assertEqual(gap.content[:4], b"NOPE")

        with self.assertRaises(ZipBoundaryError):
            zip_archive_end_offset(fixed_chunks(corrupted, 31))

    def test_corrupt_eocd_geometry_still_preserves_verified_files(self):
        zip_bytes, eocd_offset = self._damaged_fixture()
        corrupted = bytearray(zip_bytes)
        corrupted[eocd_offset + 12 : eocd_offset + 16] = (123456).to_bytes(4, "little")
        corrupted = bytes(corrupted)

        _consumer, report, files = consume_consumer(fixed_chunks(corrupted, 77))
        boundary = report.boundary

        self.assertEqual(report.status, ZipConsumptionStatus.PARTIAL.value)
        self.assertEqual(boundary.status, ZipBoundaryStatus.INVALID.value)
        self.assertIsNotNone(boundary.unrecognized_tail)
        self.assertEqual(set(files), {"keep.dat", "later.dat"})
        self.assertEqual(files["later.dat"][1], b"second-file" * 50)

    @staticmethod
    def _damaged_fixture():
        zip_bytes, _comment, _receipt, _message = build_message(
            comment=b"Z" * COMMENT_SIZE,
            receipt=b"",
            method=zipfile.ZIP_STORED,
            contents=(
                ("keep.dat", b"verified-content" * 100),
                ("later.dat", b"second-file" * 50),
            ),
        )
        eocd_offset = len(zip_bytes) - 22 - COMMENT_SIZE
        return zip_bytes, eocd_offset


if __name__ == "__main__":
    unittest.main()
