import gzip
import io
import struct
import unittest

import rpmfile
from rpmfile.headers import RPMTAG_HEADERI18NTABLE, RPMTAG_SUMMARY


LEAD_MAGIC = b"\xed\xab\xee\xdb"
STRING_ARRAY = 8
I18N_STRING = 9
BINARY = 7
ICON_TAG = 1043
HEADER_MAGIC = b"\x8e\xad\xe8"


class TrackingBytesIO(io.BytesIO):
    def __init__(self, data):
        super().__init__(data)
        self.ranges = []

    def read(self, size=-1):
        start = self.tell()
        data = super().read(size)
        self.ranges.append((start, start + len(data)))
        return data

    def seek(self, offset, whence=0):
        result = super().seek(offset, whence)
        self.ranges.append((result, result))
        return result


def lead(name="localized-package-1.0-1"):
    return struct.pack(
        "!4sBBhh66shh16s",
        LEAD_MAGIC,
        3,
        0,
        0,
        1,
        name.encode().ljust(66, b"\x00"),
        -1,
        0,
        b"\x00" * 16,
    )


def header(entries, store):
    result = [
        HEADER_MAGIC,
        bytes([1]),
        b"\x00" * 4,
        struct.pack("!ii", len(entries), len(store)),
    ]
    for tag, entry_type, offset, count in entries:
        result.append(struct.pack("!iiii", tag, entry_type, offset, count))
    result.append(store)
    return b"".join(result)


def empty_signature_header():
    return header([], b"")


def build_store(entries, store_size=None):
    store = b"".join(data for _, _, _, data in entries)
    if store_size is not None:
        store = store[:store_size]
    index = []
    offset = 0
    for tag, entry_type, count, data in entries:
        index.append((tag, entry_type, offset, count))
        offset += len(data)
    return index, store


def build_rpm(
    languages, summaries, icon_size, store_size=None, language_count=None
):
    language_data = b"".join(language + b"\x00" for language in languages)
    summary_data = b"".join(summary + b"\x00" for summary in summaries)
    entries = [
        (
            RPMTAG_HEADERI18NTABLE,
            STRING_ARRAY,
            language_count or len(languages),
            language_data,
        ),
        (RPMTAG_SUMMARY, I18N_STRING, len(summaries), summary_data),
        (ICON_TAG, BINARY, icon_size, b"I" * icon_size),
    ]
    index, store = build_store(entries, store_size)
    main_header = header(index, store)
    payload = gzip.compress(
        cpio_archive(b"localized payload", b"localized payload")
    )
    return lead() + empty_signature_header() + main_header + payload


def pad4(position):
    return b"\x00" * ((4 - (position % 4)) % 4)


def cpio_archive(name, content):
    fields = [
        "070701",
        "00000001",
        "000081a4",
        "00000000",
        "00000000",
        "00000001",
        "00000001",
        "%08x" % len(content),
        "00000000",
        "00000000",
        "00000000",
        "00000000",
        "%08x" % (len(name) + 1),
        "00000000",
    ]
    entry = "".join(fields).encode() + name + b"\x00"
    entry += pad4(len(entry))
    entry += content
    entry += pad4(len(entry))

    trailer = "".join(["070701"] + ["00000000"] * 12).encode()
    trailer += b"TRAILER!!!\x00"
    trailer += pad4(len(trailer))
    return entry + trailer


def full_languages():
    languages = [b"C"]
    languages.extend(("lang%02d" % index).encode() for index in range(1, 32))
    return languages


def full_summaries():
    summaries = [b"original title"]
    summaries.extend(
        ("title %02d " % index).encode().ljust(256, b"T")
        for index in range(1, 32)
    )
    padding = 8 * 1024 - sum(len(summary) + 1 for summary in summaries)
    summaries[-1] += b"P" * padding
    return summaries


class LocalizedHeaderTest(unittest.TestCase):
    def setUp(self):
        self.languages = full_languages()
        self.summaries = full_summaries()
        self.summary_data = b"".join(
            summary + b"\x00" for summary in self.summaries
        )
        self.icon_size = 4 * 1024 * 1024
        self.data = build_rpm(self.languages, self.summaries, self.icon_size)

    def test_language_title_fallback_and_locations(self):
        source = TrackingBytesIO(self.data)
        with rpmfile.open(fileobj=source) as rpm:
            self.assertIsNone(rpm._data_file)
            self.assertEqual(rpm.get_languages(), tuple(self.languages))

            result = rpm.read_title("lang31", "lang01")
            self.assertIsNone(rpm._data_file)
            self.assertEqual(result.value, self.summaries[31])
            self.assertEqual(result.language, b"lang31")
            self.assertEqual(result.original_value, self.summaries[0])
            self.assertEqual(result.original_language, b"C")
            self.assertEqual(result.fallback_languages, (b"lang01",))
            self.assertEqual(result.unconfirmed_languages, ())

            fallback = rpm.read_title("missing", "lang07")
            self.assertEqual(fallback.value, self.summaries[7])
            self.assertEqual(fallback.language, b"lang07")

            plural = rpm.read_title(
                "missing", fallback_languages=(b"also-missing", b"lang09")
            )
            self.assertEqual(plural.value, self.summaries[9])
            self.assertEqual(
                plural.fallback_languages, (b"also-missing", b"lang09")
            )

            original = rpm.read_title("missing", "also-missing")
            self.assertEqual(original.value, self.summaries[0])
            self.assertEqual(original.language, b"C")
            self.assertTrue(original.is_original)

            icon_entry = rpm.headers.get_entry("icon")
            icon_start = rpm.headers.store_start + icon_entry.offset
            icon_end = icon_start + self.icon_size
            self.assertEqual(rpm.data_offset, rpm.header_range[1])
            self.assertEqual(result.location.header_end, rpm.data_offset)
            self.assertEqual(
                result.location.value_start,
                result.location.store_start + result.location.value_offset,
            )
            self.assertEqual(
                source.getvalue()[
                    result.location.value_start : result.location.value_end
                ],
                result.value,
            )
            self.assertGreaterEqual(icon_start, result.location.value_end)

        icon_bytes_read = sum(
            max(0, min(end, icon_end) - max(start, icon_start))
            for start, end in source.ranges
        )
        self.assertEqual(icon_bytes_read, 0)

    def test_language_order_determines_translation_mapping(self):
        reordered_languages = list(self.languages)
        reordered_summaries = list(self.summaries)
        reordered_languages[1], reordered_languages[2] = (
            reordered_languages[2],
            reordered_languages[1],
        )
        reordered_summaries[1], reordered_summaries[2] = (
            reordered_summaries[2],
            reordered_summaries[1],
        )
        data = build_rpm(reordered_languages, reordered_summaries, self.icon_size)
        with rpmfile.open(fileobj=io.BytesIO(data)) as rpm:
            result = rpm.read_title("lang02")
            self.assertEqual(result.language, b"lang02")
            self.assertEqual(result.value, reordered_summaries[1])

    def test_truncated_translation_reports_language_and_keeps_others(self):
        complete_store_size = (
            len(b"".join(language + b"\x00" for language in self.languages))
            + len(self.summary_data)
            + self.icon_size
        )
        truncated_size = complete_store_size - self.icon_size - 3
        data = build_rpm(
            self.languages,
            self.summaries,
            self.icon_size,
            store_size=truncated_size,
        )
        with rpmfile.open(fileobj=io.BytesIO(data)) as rpm:
            result = rpm.read_title("missing", "C")
            self.assertEqual(result.value, self.summaries[0])
            self.assertEqual(result.language, b"C")
            self.assertEqual(result.original_value, self.summaries[0])
            self.assertIn(b"lang31", result.unconfirmed_languages)
            self.assertEqual(result.translations[b"lang30"], self.summaries[30])
            self.assertNotIn(b"lang31", result.translations)

    def test_truncated_language_table_reports_unconfirmed_placeholder(self):
        truncated_languages = self.languages[:-1]
        data = build_rpm(
            truncated_languages,
            self.summaries,
            self.icon_size,
            language_count=len(self.languages),
        )
        with rpmfile.open(fileobj=io.BytesIO(data)) as rpm:
            result = rpm.read_title("missing", "C")
            self.assertEqual(result.value, self.summaries[0])
            self.assertEqual(result.translations[b"lang30"], self.summaries[30])
            self.assertIn(None, result.unconfirmed_languages)

    def test_ordinary_members_remain_available_after_lazy_headers(self):
        data = build_rpm(self.languages, self.summaries, 0)
        with rpmfile.open(fileobj=io.BytesIO(data)) as rpm:
            member = rpm.getmember("localized payload")
            with rpm.extractfile(member) as member_file:
                self.assertEqual(member_file.read(), b"localized payload")

    def test_translation_budget(self):
        self.assertEqual(len(self.languages), 32)
        self.assertEqual(len(self.summary_data), 8 * 1024)
        self.assertEqual(self.icon_size, 4 * 1024 * 1024)


if __name__ == "__main__":
    unittest.main()
