from io import BytesIO

from tests import TestCase
from mutagen.ogg import OggPage, OggPageIndex, OggPageHeader


def build_muxed_ogg():
    pages = []
    for sequence in range(32):
        page = OggPage()
        page.serial = 0
        page.sequence = sequence
        page.position = sequence * 100
        page.packets = [b"A" * 8192]
        pages.append(page)

    for sequence, position, data, at in (
            (7, 1, b"subtitle-one", 16),
            (8, 2, b"subtitle-two", None)):
        page = OggPage()
        page.serial = 1
        page.sequence = sequence
        page.position = position
        page.packets = [data]
        if at is None:
            pages.append(page)
        else:
            pages.insert(at, page)

    offsets = []
    body_ranges = []
    data = []
    offset = 0
    for page in pages:
        encoded = page.write()
        offsets.append(offset)
        body_size = sum(map(len, page.packets))
        body_offset = offset + page.size - body_size
        body_ranges.append((page.serial, body_offset,
                            body_offset + body_size))
        data.append(encoded)
        offset += len(encoded)
    return b"".join(data), offsets, body_ranges


class TrackingBytesIO(BytesIO):
    def __init__(self, data, write_limit=None):
        super().__init__(data)
        self.reads = []
        self.writes = []
        self.write_limit = write_limit

    def read(self, size=-1):
        start = self.tell()
        data = super().read(size)
        self.reads.append((start, start + len(data)))
        return data

    def write(self, data):
        if self.write_limit is not None and \
                len(self.writes) >= self.write_limit:
            raise IOError("interrupted")
        start = self.tell()
        written = super().write(data)
        self.writes.append((start, written))
        return written


def overlap(start, end, other_start, other_end):
    return max(0, min(end, other_end) - max(start, other_start))


class TRenumberOgg(TestCase):

    def test_only_selected_stream_headers_are_touched(self):
        data, offsets, body_ranges = build_muxed_ogg()
        fileobj = TrackingBytesIO(data)
        fileobj.seek(0)

        result = OggPage.renumber(fileobj, 1, 10)
        self.assertEqual([page.new_sequence for page in result.pages], [10, 11])
        self.assertTrue(result.complete)

        for serial, start, end in body_ranges:
            if serial == 0:
                for read_start, read_end in fileobj.reads:
                    self.assertEqual(
                        overlap(start, end, read_start, read_end), 0)

        for write_start, write_size in fileobj.writes:
            write_end = write_start + write_size
            self.assertTrue(any(
                write_start >= target_start and write_end <= target_end
                for target_start, target_end in (
                    (offsets[16], offsets[17]),
                    (offsets[33], len(data)))))
            for serial, start, end in body_ranges:
                if serial == 0:
                    self.assertEqual(
                        overlap(write_start, write_end, start, end), 0)

        written = fileobj.getvalue()
        index = OggPageIndex.scan(BytesIO(written))
        audio = index.pages_for_serial(0)
        subtitle = index.pages_for_serial(1)
        self.assertEqual([page.sequence for page in subtitle], [10, 11])
        self.assertEqual([page.position for page in subtitle], [1, 2])
        self.assertEqual([page.sequence for page in audio], list(range(32)))
        self.assertEqual([page.position for page in audio],
                         [sequence * 100 for sequence in range(32)])

        for page_number, (serial, _, _) in enumerate(body_ranges):
            if serial != 0:
                continue
            start = offsets[page_number]
            if page_number + 1 < len(offsets):
                end = offsets[page_number + 1]
            else:
                end = len(data)
            self.assertEqual(data[start:end], written[start:end])

    def test_interrupted_renumber_resumes_without_rewrite(self):
        data, offsets, _ = build_muxed_ogg()
        fileobj = TrackingBytesIO(data, write_limit=1)
        fileobj.seek(0)

        with self.assertRaises(IOError):
            OggPage.renumber(fileobj, 1, 10)
        interrupted = fileobj.getvalue()

        resumed = TrackingBytesIO(interrupted)
        resumed.seek(0)
        OggPage.renumber(resumed, 1, 10)

        self.assertEqual(len(resumed.writes), 1)
        self.assertEqual(resumed.writes[0][0], offsets[33])
        self.assertEqual(resumed.getvalue()[:offsets[33]],
                         interrupted[:offsets[33]])

    def test_renumber_status_reports_old_new_and_pending(self):
        data, offsets, _ = build_muxed_ogg()
        fileobj = TrackingBytesIO(data, write_limit=1)
        fileobj.seek(0)
        index = OggPageIndex.scan(fileobj)

        with self.assertRaises(IOError):
            OggPage.renumber(fileobj, 1, 10, index=index)

        status = OggPage.renumber_status(
            fileobj, 1, 10, index=index)
        self.assertEqual(
            [(page.old_sequence, page.new_sequence,
              page.current_sequence, page.status)
             for page in status.pages],
            [(7, 10, 10, "changed"), (8, 11, 8, "unchanged")])
        self.assertFalse(status.complete)
        self.assertEqual(status.pending_range,
                         (offsets[33], offsets[33] + status.pages[1].size))

    def test_truncated_tail_keeps_complete_packets(self):
        pages = []
        for sequence in range(5):
            page = OggPage()
            page.serial = 0
            page.sequence = sequence
            page.packets = [b"B" * 8192]
            pages.append(page)

        data = b"".join(page.write() for page in pages)
        truncated = data[:-4000]
        fileobj = BytesIO(truncated)
        index = OggPageIndex.scan(fileobj)

        self.assertTrue(index.truncated)
        self.assertEqual(len(index.pages), 5)
        self.assertEqual(index.extract_packets(fileobj, 0),
                         [b"B" * 8192] * 4)

    def test_truncated_tail_keeps_complete_packet_on_partial_page(self):
        pages = []
        for sequence in range(5):
            page = OggPage()
            page.serial = 0
            page.sequence = sequence
            page.packets = [b"B" * 8192]
            pages.append(page)

        tail = OggPage()
        tail.serial = 0
        tail.sequence = 5
        tail.packets = [b"C" * 100, b"D" * 300]
        tail_data = tail.write()
        header_size = OggPageHeader(BytesIO(tail_data)).body_offset

        data = (b"".join(page.write() for page in pages) +
                tail_data[:header_size + 150])
        fileobj = BytesIO(data)
        index = OggPageIndex.scan(fileobj)

        self.assertTrue(index.truncated)
        self.assertEqual(index.extract_packets(fileobj, 0),
                         [b"B" * 8192] * 5 + [b"C" * 100])
