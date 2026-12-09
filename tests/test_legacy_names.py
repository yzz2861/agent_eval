"""Offline acceptance tests for RPM archives whose member names are not
valid UTF-8 (written by old production-line machines).

Builds synthetic RPM files in memory: 4,000 normal entries plus 4
legacy-encoded names, and verifies listing, per-member lookup by raw
bytes, consistent rejection of corrupt archives, and the directory
traversal budget.
"""

import gzip
import io
import struct
import unittest

import rpmfile

NORMAL_COUNT = 4000

# Four legacy (non UTF-8) names. The first two display almost the same
# but are different byte records.
LEGACY_NAMES = [
    b"./legacy/caf\xe9.txt",
    b"./legacy/caf\xe8.txt",
    b"./legacy/gros\xdf.dat",
    b"./legacy/\xff\xfe.bin",
]


def cpio_entry(name, data, mode=0o100644, magic=b"070701"):
    namesize = len(name) + 1
    fields = [1, mode, 0, 0, 1, 0, len(data), 0, 0, 0, 0, namesize, 0]
    entry = magic + b"".join(b"%08x" % field for field in fields)
    entry += name + b"\x00"
    entry += b"\x00" * ((4 - len(entry) % 4) % 4)
    entry += data
    entry += b"\x00" * ((4 - len(entry) % 4) % 4)
    return entry


def rpm_header(entries, store=b""):
    header = b"\x8e\xad\xe8" + b"\x01" + b"\x00" * 4
    header += struct.pack("!i", len(entries))
    header += struct.pack("!i", len(store))
    for entry in entries:
        header += struct.pack("!iiii", *entry)
    return header + store


def build_test_rpm(corrupt_at=None):
    """4,000 normal entries with 4 legacy-encoded names in the middle."""
    entries = []
    expected = {}

    def add(name, payload, magic=b"070701"):
        entries.append((name, payload, magic))
        expected[name] = payload

    for i in range(NORMAL_COUNT // 2):
        name = ("./data/file%05d.txt" % i).encode("ascii")
        add(name, b"payload-%05d\n" % i * 3)
    for i, raw in enumerate(LEGACY_NAMES):
        magic = b"070702" if corrupt_at == i else b"070701"
        add(raw, b"legacy-payload-%d\n" % i * 2, magic=magic)
    for i in range(NORMAL_COUNT // 2, NORMAL_COUNT):
        name = ("./data/file%05d.txt" % i).encode("ascii")
        add(name, b"payload-%05d\n" % i * 3)

    cpio = b"".join(
        cpio_entry(name, data, magic=magic) for name, data, magic in entries
    )
    cpio += cpio_entry(b"TRAILER!!!", b"", mode=0)

    lead = struct.pack(
        "!4sBBhh66shh16s",
        b"\xed\xab\xee\xdb",
        3,
        0,
        0,
        1,
        b"testpkg".ljust(66, b"\x00"),
        0,
        5,
        b"\x00" * 16,
    )
    signature = rpm_header([])
    signature += b"\x00" * ((8 - len(signature) % 8) % 8)
    main = rpm_header([(1000, 6, 0, 1)], store=b"testpkg\x00")
    return lead + signature + main + gzip.compress(cpio), expected


class CountingRead:
    """Context manager counting cpio entry reads (directory scans)."""

    def __init__(self):
        self.calls = 0
        self._orig = rpmfile.RPMInfo.__dict__["_read"]

    def __enter__(self):
        orig = self._orig.__func__
        counter = self

        def counting(cls, magic, fileobj):
            counter.calls += 1
            return orig(cls, magic, fileobj)

        rpmfile.RPMInfo._read = classmethod(counting)
        return self

    def __exit__(self, *excinfo):
        rpmfile.RPMInfo._read = self._orig


class LegacyNamesTest(unittest.TestCase):
    def setUp(self):
        rpm_bytes, self.expected = build_test_rpm()
        self.rpm = rpmfile.open(fileobj=io.BytesIO(rpm_bytes))
        # 4,000 normal + 4 legacy entries + TRAILER!!!
        self.full_scan_reads = NORMAL_COUNT + len(LEGACY_NAMES) + 1

    def test_listing_complete_with_legacy_names(self):
        members = self.rpm.getmembers()
        self.assertEqual(len(members), NORMAL_COUNT + len(LEGACY_NAMES))

        by_raw = {m.raw_name: m for m in members}
        # No legal name was dropped.
        for i in range(NORMAL_COUNT):
            name = ("./data/file%05d.txt" % i).encode("ascii")
            self.assertIn(name, by_raw)
        # Each legacy entry keeps a re-queryable raw-bytes identifier.
        for raw in LEGACY_NAMES:
            self.assertIn(raw, by_raw)
            member = by_raw[raw]
            self.assertEqual(member.raw_name, raw)
            self.assertEqual(
                member.name.encode("utf-8", "surrogateescape"), raw
            )

    def test_lookup_by_raw_bytes_and_str(self):
        self.rpm.getmembers()
        for raw in LEGACY_NAMES:
            by_bytes = self.rpm.getmember(raw)
            self.assertEqual(by_bytes.raw_name, raw)
            by_str = self.rpm.getmember(raw.decode("utf-8", "surrogateescape"))
            self.assertIs(by_bytes, by_str)
            with self.rpm.extractfile(raw) as fd:
                self.assertEqual(fd.read(), self.expected[raw])

    def test_similar_display_names_read_individually(self):
        self.rpm.getmembers()
        first = self.rpm.getmember(LEGACY_NAMES[0])
        second = self.rpm.getmember(LEGACY_NAMES[1])
        self.assertIsNot(first, second)
        self.assertNotEqual(first.raw_name, second.raw_name)
        with self.rpm.extractfile(first) as fd:
            self.assertEqual(fd.read(), self.expected[LEGACY_NAMES[0]])
        with self.rpm.extractfile(second) as fd:
            self.assertEqual(fd.read(), self.expected[LEGACY_NAMES[1]])

    def test_last_plain_english_member_intact(self):
        self.rpm.getmembers()
        last = ("./data/file%05d.txt" % (NORMAL_COUNT - 1)).encode("ascii")
        with self.rpm.extractfile(last) as fd:
            self.assertEqual(fd.read(), self.expected[last])

    def test_traversal_budget_for_sequential_queries(self):
        with CountingRead() as counter:
            members = self.rpm.getmembers()
            self.assertEqual(counter.calls, self.full_scan_reads)

            counter.calls = 0
            probes = []
            for i in range(0, NORMAL_COUNT, NORMAL_COUNT // 6):
                probes.append(("./data/file%05d.txt" % i).encode("ascii"))
            probes.extend(LEGACY_NAMES)
            probes = probes[:10]
            self.assertEqual(len(probes), 10)

            for raw in probes:
                with self.rpm.extractfile(raw) as fd:
                    self.assertEqual(fd.read(), self.expected[raw])
            # Also via an RPMInfo object directly.
            with self.rpm.extractfile(members[-1]) as fd:
                self.assertEqual(fd.read(), self.expected[members[-1].raw_name])

            # After the first successful listing, at most one extra full
            # directory traversal is allowed for the 10 member queries.
            self.assertLessEqual(counter.calls, self.full_scan_reads)

            # Listing again must be served from the cache.
            counter.calls = 0
            self.assertIs(self.rpm.getmembers(), members)
            self.assertEqual(counter.calls, 0)

    def test_corrupt_archive_rejected_consistently(self):
        rpm_bytes, _ = build_test_rpm(corrupt_at=2)
        rpm = rpmfile.open(fileobj=io.BytesIO(rpm_bytes))

        with self.assertRaises(Exception) as first:
            rpm.getmembers()
        # The failed scan must not be cached as a complete directory.
        self.assertIsNone(rpm._members)
        with self.assertRaises(Exception) as second:
            rpm.getmembers()
        self.assertEqual(str(first.exception), str(second.exception))
        self.assertEqual(type(first.exception), type(second.exception))
        # Member lookup on a rejected directory fails the same way.
        with self.assertRaises(Exception) as third:
            rpm.getmember("./data/file00000.txt")
        self.assertEqual(str(first.exception), str(third.exception))
        self.assertIsNone(rpm._members)


if __name__ == "__main__":
    unittest.main()
