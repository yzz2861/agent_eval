#!/usr/bin/env python
# -*- coding: utf-8 -*-
#
# Copyright (C) 2026 Richard Hughes <richard@hughsie.com>
#
# SPDX-License-Identifier: LGPL-2.1+

import gc
import hashlib
import os
import random
import sys
import tracemalloc
import unittest

# allows us to run this from the project root, matching test_misc.py
sys.path.append(os.path.realpath("."))

from cabarchive import (
    CabArchive,
    CabFile,
    CabinetSequenceReader,
    CabinetSignatureError,
    CabinetTruncatedError,
    iter_cabinets,
    receive_cabinets,
)

DATA_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "data")
MIB = 1024 * 1024


def _deterministic_bytes(seed: int, size: int) -> bytes:
    rng = random.Random(seed)
    if hasattr(rng, "randbytes"):
        return rng.randbytes(size)
    return bytes(rng.getrandbits(8) for _ in range(size))


def _make_cabinet(members, compress: bool = True, set_id: int = 0) -> bytes:
    archive = CabArchive()
    archive.set_id = set_id
    for name, payload in members:
        cab_file = CabFile(payload)
        cab_file.date = None
        cab_file.time = None
        archive[name] = cab_file
    return archive.save(compress=compress)


def _read_fixture(filename: str) -> bytes:
    with open(os.path.join(DATA_DIR, filename), "rb") as handle:
        return handle.read()


class TestSequentialCabinets(unittest.TestCase):
    def test_empty_buffer(self) -> None:
        report = receive_cabinets(b"")
        self.assertEqual(report.deliveries, [])
        self.assertIsNone(report.truncation)
        self.assertTrue(report.ok)

    def test_two_concatenated_same_member_name(self) -> None:
        first_payload = b"first-archive-payload-" * 64
        second_payload = b"second-archive-payload!!" * 64
        cab1 = _make_cabinet(
            [("shared.txt", first_payload), ("only-first.txt", b"one")],
            set_id=0x1111,
        )
        cab2 = _make_cabinet(
            [("shared.txt", second_payload), ("only-second.txt", b"two")],
            set_id=0x2222,
        )
        blob = cab1 + cab2

        report = receive_cabinets(blob, source="two-cabs")
        self.assertTrue(report.ok)
        self.assertEqual(len(report), 2)
        self.assertEqual(
            report.names_by_archive(),
            [
                ["only-first.txt", "shared.txt"],
                ["only-second.txt", "shared.txt"],
            ],
        )

        first, second = report.deliveries
        self.assertEqual((first.index, first.ordinal), (0, 1))
        self.assertEqual((second.index, second.ordinal), (1, 2))
        self.assertEqual(first.offset, 0)
        self.assertEqual(first.size, len(cab1))
        self.assertEqual(second.offset, len(cab1))
        self.assertEqual(second.size, len(cab2))
        self.assertEqual(first.identifier.set_id, 0x1111)
        self.assertEqual(second.identifier.set_id, 0x2222)
        self.assertEqual(first.identifier.source, "two-cabs")
        self.assertIsNotNone(first.identifier.digest)

        # Same member name in two independent CABs stays in its own archive.
        self.assertEqual(first["shared.txt"].buf, first_payload)
        self.assertEqual(second["shared.txt"].buf, second_payload)
        self.assertEqual(first["only-first.txt"].buf, b"one")
        self.assertEqual(second["only-second.txt"].buf, b"two")
        self.assertNotIn("only-second.txt", first.archive)
        self.assertNotIn("only-first.txt", second.archive)

        # The stateful cursor API consumes the same buffer one archive at a time.
        reader = CabinetSequenceReader(bytearray(blob))
        cursor_first = reader.read_next()
        cursor_second = reader.read_next()
        self.assertEqual(cursor_first["shared.txt"].buf, first_payload)
        self.assertEqual(cursor_second["shared.txt"].buf, second_payload)
        self.assertTrue(reader.at_end)
        with self.assertRaises(StopIteration):
            reader.read_next()

        # The generator API yields the same deliveries.
        yielded = list(iter_cabinets(blob))
        self.assertEqual([delivery.ordinal for delivery in yielded], [1, 2])

    def test_three_cabinets_last_short_by_127(self) -> None:
        payloads = [_deterministic_bytes(100 + index, 256 * 1024) for index in range(3)]
        names = "shared-member.bin"
        cabinets = [
            _make_cabinet([(names, payloads[index])], set_id=0x1300 + index)
            for index in range(3)
        ]
        blob = cabinets[0] + cabinets[1] + cabinets[2][:-127]

        report = receive_cabinets(blob)
        self.assertEqual(len(report.complete), 2)
        truncation = report.truncation
        self.assertIsNotNone(truncation)
        assert truncation is not None
        self.assertEqual((truncation.index, truncation.ordinal), (2, 3))
        self.assertEqual(truncation.missing_bytes, 127)
        self.assertEqual(truncation.stage, "cabinet-size")
        self.assertEqual(truncation.declared_size, len(cabinets[2]))
        self.assertEqual(truncation.offset, len(cabinets[0]) + len(cabinets[1]))
        self.assertEqual(truncation.available_size, len(cabinets[2]) - 127)

        # The two complete deliveries remain independently verifiable.
        for index, delivery in enumerate(report.deliveries):
            self.assertEqual(delivery.names, [names])
            digest = hashlib.sha256(delivery[names].buf).hexdigest()
            self.assertEqual(digest, hashlib.sha256(payloads[index]).hexdigest())

        # strict mode surfaces the same structured error after delivery.
        with self.assertRaises(CabinetTruncatedError) as context:
            receive_cabinets(blob, strict=True)
        error = context.exception
        self.assertEqual(error.ordinal, 3)
        self.assertEqual(error.index, 2)
        self.assertEqual(error.missing_bytes, 127)

        # Pull iteration yields the first two and then reports archive #3.
        iterator = iter_cabinets(blob)
        self.assertEqual(next(iterator).ordinal, 1)
        self.assertEqual(next(iterator).ordinal, 2)
        with self.assertRaises(CabinetTruncatedError) as context:
            next(iterator)
        self.assertEqual(context.exception.missing_bytes, 127)

    def test_truncated_header_and_bad_signature(self) -> None:
        cabinet = _make_cabinet([("a.txt", b"hello cabinet")])

        for cut, missing in ((10, 26), (35, 1)):
            report = receive_cabinets(cabinet[:cut])
            self.assertEqual(len(report.deliveries), 0)
            truncation = report.truncation
            self.assertIsNotNone(truncation)
            assert truncation is not None
            self.assertEqual(truncation.stage, "cfheader")
            self.assertEqual(truncation.missing_bytes, missing)
            self.assertEqual(truncation.ordinal, 1)

        with self.assertRaises(CabinetSignatureError) as context:
            receive_cabinets(cabinet + b"NOTMSCF" + b"\x00" * 100)
        self.assertEqual(context.exception.offset, len(cabinet))

    def test_matches_all_bundled_cabinet_fixtures(self) -> None:
        for filename in sorted(os.listdir(DATA_DIR)):
            if not filename.endswith(".cab"):
                continue
            path = os.path.join(DATA_DIR, filename)
            with open(path, "rb") as handle:
                raw = handle.read()

            report = receive_cabinets(raw)
            self.assertTrue(
                report.ok,
                f"{filename}: unexpected truncation {report.truncation}",
            )
            self.assertEqual(len(report), 1, filename)
            delivery = report[0]
            baseline = CabArchive(raw)
            self.assertEqual(
                sorted(delivery.archive.keys()), sorted(baseline.keys()), filename
            )
            for name in baseline:
                got = hashlib.sha256(delivery[name].buf).digest()
                expected = hashlib.sha256(baseline[name].buf).digest()
                self.assertEqual(got, expected, f"{filename}:{name}")

        flattened = receive_cabinets(_read_fixture("multi-folder.cab"), flatten=True)[0]
        self.assertEqual(sorted(flattened.archive.keys()), ["example.jpg", "test.txt"])

    def test_heavy_three_four_mib_cabs_peak_under_ten_mib(self) -> None:
        member_size = 4 * MIB
        member_name = "shared-member.bin"
        payloads = [
            _deterministic_bytes(20261212 + index, member_size) for index in range(3)
        ]
        cabinets = [
            _make_cabinet(
                [(member_name, payloads[index])],
                compress=True,
                set_id=0x1300 + index,
            )
            for index in range(3)
        ]
        self.assertGreater(len(cabinets[0]), member_size)

        # The input buffer is created once, up front, and consumed by cursor.
        input_buffer = bytearray(cabinets[0] + cabinets[1] + cabinets[2][:-127])
        self.assertEqual(
            len(input_buffer),
            len(cabinets[0]) + len(cabinets[1]) + len(cabinets[2]) - 127,
        )

        gc.collect()
        tracemalloc.start(25)
        try:
            report = receive_cabinets(input_buffer)
            _current, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()

        self.assertEqual(len(report.deliveries), 2)
        truncation = report.truncation
        self.assertIsNotNone(truncation)
        assert truncation is not None
        self.assertEqual((truncation.index, truncation.ordinal), (2, 3))
        self.assertEqual(truncation.missing_bytes, 127)
        for index, delivery in enumerate(report.deliveries):
            actual = hashlib.sha256(delivery[member_name].buf).digest()
            expected = hashlib.sha256(payloads[index]).digest()
            self.assertEqual(actual, expected, f"cabinet {index + 1} content")

        peak_mib = peak / MIB
        print(f"\nheavy 4 MiB sequence tracemalloc peak: {peak_mib:.3f} MiB")
        self.assertLessEqual(
            peak,
            10 * MIB,
            f"Python heap peak {peak_mib:.2f} MiB exceeded 10 MiB",
        )


if __name__ == "__main__":
    unittest.main()
