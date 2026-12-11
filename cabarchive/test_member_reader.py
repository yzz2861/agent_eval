#!/usr/bin/env python
# -*- coding: utf-8 -*-

import random
import struct
import tracemalloc
import unittest
import zlib
from pathlib import Path

from cabarchive import CabArchive, CabFile, CorruptionError, read_member
from cabarchive.member_reader import CabMemberReader
from cabarchive.utils import (
    FMT_CFHEADER,
    FMT_CFFILE,
    FMT_CFFOLDER,
    FMT_CFDATA,
    _checksum_compute,
)
from cabarchive.writer import CabArchiveWriter

DATA_DIR = Path(__file__).resolve().parent.parent / "data"
RECEIPT = b"R" * 24 + b"M" * 28
TAIL = bytes(range(100))
LINEAR_DATA = RECEIPT + TAIL
BLOCK_SIZE = 40


def _mszip_block(chunk: bytes, previous_output: bytes) -> bytes:
    if previous_output:
        compressor = zlib.compressobj(
            9,
            zlib.DEFLATED,
            -zlib.MAX_WBITS,
            8,
            zlib.Z_DEFAULT_STRATEGY,
            zdict=previous_output,
        )
    else:
        compressor = zlib.compressobj(9, zlib.DEFLATED, -zlib.MAX_WBITS)
    payload = b"CK" + compressor.compress(chunk) + compressor.flush()
    checksum = _checksum_compute(payload)
    checksum = _checksum_compute(struct.pack("<HH", len(payload), len(chunk)), checksum)
    return struct.pack(FMT_CFDATA, checksum, len(payload), len(chunk)) + payload


def _build_small_cab():
    chunks = [
        LINEAR_DATA[pos : pos + BLOCK_SIZE]
        for pos in range(0, len(LINEAR_DATA), BLOCK_SIZE)
    ]
    records = []
    previous_output = b""
    for chunk in chunks:
        record = _mszip_block(chunk, previous_output)
        records.append(record)
        previous_output = chunk

    file_table = b""
    file_layout = [
        ("receipt.dat", 0, len(RECEIPT)),
        ("tail.bin", len(RECEIPT), len(TAIL)),
    ]
    for filename, offset, size in file_layout:
        file_table += (
            struct.pack(FMT_CFFILE, size, offset, 0, 0, 0, 0x20)
            + filename.encode("ascii")
            + b"\x00"
        )

    cffile_offset = struct.calcsize(FMT_CFHEADER) + struct.calcsize(FMT_CFFOLDER)
    data_offset = cffile_offset + len(file_table)
    folder = struct.pack(FMT_CFFOLDER, data_offset, len(chunks), 1)
    cfdata = b"".join(records)
    archive_size = (
        struct.calcsize(FMT_CFHEADER) + len(folder) + len(file_table) + len(cfdata)
    )
    header = struct.pack(
        FMT_CFHEADER,
        b"MSCF",
        archive_size,
        cffile_offset,
        3,
        1,
        1,
        len(file_layout),
        0,
        0,
        0,
    )
    cab = header + folder + file_table + cfdata

    block_offsets = []
    position = data_offset
    for record in records:
        block_offsets.append(position)
        _checksum, compressed_size, _uncompressed_size = struct.unpack_from(
            FMT_CFDATA, record, 0
        )
        position += struct.calcsize(FMT_CFDATA) + compressed_size
    return cab, block_offsets


class MemberReaderTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cab, cls.block_offsets = _build_small_cab()

    def test_receipt_spans_two_mszip_blocks(self):
        self.assertEqual(len(RECEIPT), 52)
        self.assertEqual(read_member(self.cab, "receipt.dat"), RECEIPT)
        reader = CabMemberReader(self.cab)
        self.assertEqual(reader["receipt.dat"], RECEIPT)

        archive = CabArchive(self.cab)
        self.assertEqual(archive["receipt.dat"].buf, RECEIPT)
        self.assertEqual(archive["tail.bin"].buf, TAIL)

    def test_real_chained_mszip_member(self):
        cab = (DATA_DIR / "multi-folder-compressed.cab").read_bytes()
        name = "test\\example.jpg"
        expected = CabArchive(cab)[name].buf
        self.assertEqual(read_member(cab, name), expected)

    def test_uncompressed_member(self):
        cab = (DATA_DIR / "simple.cab").read_bytes()
        self.assertEqual(read_member(cab, "test.txt"), b"test123")

    def test_rear_corruption_does_not_block_member_read(self):
        corrupt = bytearray(self.cab)
        offset = self.block_offsets[3] + struct.calcsize(FMT_CFDATA) + 4
        corrupt[offset] ^= 0x01
        corrupt = bytes(corrupt)

        self.assertEqual(read_member(corrupt, "receipt.dat"), RECEIPT)
        with self.assertRaises(CorruptionError):
            CabArchive(corrupt)
        with self.assertRaises(CorruptionError):
            read_member(corrupt, "tail.bin")

    def test_corrupt_preceding_block_fails_without_partial_record(self):
        corrupt = bytearray(self.cab)
        offset = self.block_offsets[0] + struct.calcsize(FMT_CFDATA) + 4
        corrupt[offset] ^= 0x01
        corrupt = bytes(corrupt)

        with self.assertRaises(CorruptionError):
            read_member(corrupt, "receipt.dat")
        with self.assertRaises(CorruptionError):
            CabArchive(corrupt)

    def test_half_written_second_block_fails(self):
        second_header = self.block_offsets[1]
        _checksum, compressed_size, _uncompressed = struct.unpack_from(
            FMT_CFDATA, self.cab, second_header
        )
        truncated_length = (
            second_header + struct.calcsize(FMT_CFDATA) + max(1, compressed_size // 2)
        )
        truncated = self.cab[:truncated_length]

        with self.assertRaises(CorruptionError):
            read_member(truncated, "receipt.dat")
        with self.assertRaises(CorruptionError):
            CabArchive(truncated)


class TwelveMiBAcceptanceTests(unittest.TestCase):
    def test_receipt_at_about_9_4_mib_with_two_mib_allocation_limit(self):
        total_size = 12 * 1024 * 1024
        boundary = 301 * 32768
        receipt_offset = boundary - 24
        receipt = b"RECEIPT:" + b"0123456789ABCDEF" * 2 + b"0123456789" + b"OK"
        self.assertEqual(len(receipt), 52)
        prefix = random.Random(20261212).randbytes(receipt_offset)
        suffix_size = total_size - receipt_offset - len(receipt)
        suffix = random.Random(20261213).randbytes(suffix_size)

        archive = CabArchive()
        archive["prefix.bin"] = CabFile(prefix)
        archive["receipt.dat"] = CabFile(receipt)
        archive["suffix.bin"] = CabFile(suffix)
        cab = CabArchiveWriter(archive, compress=True, sort=False).write()

        tracemalloc.start()
        try:
            result = read_member(cab, "receipt.dat")
            _current, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        self.assertEqual(result, receipt)
        self.assertLessEqual(
            peak, 2 * 1024 * 1024, f"member read peak was {peak} bytes"
        )

        folder = CabMemberReader(cab).metadata.folders[0]
        block_offsets = []
        position = folder.data_offset
        for _ in range(folder.block_count):
            block_offsets.append(position)
            _checksum, compressed_size, _uncompressed = struct.unpack_from(
                FMT_CFDATA, cab, position
            )
            position += struct.calcsize(FMT_CFDATA) + compressed_size

        rear_corrupt = bytearray(cab)
        rear_offset = block_offsets[350] + struct.calcsize(FMT_CFDATA) + 100
        rear_corrupt[rear_offset] ^= 0x01
        rear_corrupt = bytes(rear_corrupt)

        tracemalloc.start()
        try:
            rear_result = read_member(rear_corrupt, "receipt.dat")
            _current, rear_peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        self.assertEqual(rear_result, receipt)
        self.assertLessEqual(rear_peak, 2 * 1024 * 1024)
        with self.assertRaises(CorruptionError):
            CabArchive(rear_corrupt)

        prefix_corrupt = bytearray(cab)
        prefix_offset = block_offsets[300] + struct.calcsize(FMT_CFDATA) + 100
        prefix_corrupt[prefix_offset] ^= 0x01
        prefix_corrupt = bytes(prefix_corrupt)
        with self.assertRaises(CorruptionError):
            read_member(prefix_corrupt, "receipt.dat")

        half_second = cab[: block_offsets[301] + struct.calcsize(FMT_CFDATA) + 16390]
        with self.assertRaises(CorruptionError):
            read_member(half_second, "receipt.dat")


if __name__ == "__main__":
    unittest.main()
