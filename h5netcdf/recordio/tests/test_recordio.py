"""Tests for streaming netCDF classic compound-record projection."""

from __future__ import annotations

import os
import struct
import tracemalloc
import unittest

from h5netcdf.recordio import (
    IncompleteProjection,
    NetCDFFormatError,
    RecordVariable,
    project_record_column,
    project_records,
    read_records,
)
from h5netcdf.recordio.io import DEFAULT_BLOCK_SIZE
from h5netcdf.recordio.types import NC_DOUBLE, NC_FLOAT, NC_INT
from h5netcdf.recordio.tests.nc3writer import NetCDF3Writer

N_RECORDS = 100_000
M_LEN = 255  # 255 doubles = 2040 bytes; padded record chunk = 2048
RECORD_BYTES = 2040
INDEX_BYTES = 4
RECORD_STRIDE = RECORD_BYTES + INDEX_BYTES  # no extra padding needed at 4B
SMALL_RECORDS = 37


def build_compound_file(path: str, n_records: int) -> tuple[list[int], list[float]]:
    writer = NetCDF3Writer()
    writer.add_dim("rec", n_records, unlimited=True)
    writer.add_dim("m", M_LEN)
    indices = [(i * 7) % 1000 - 500 for i in range(n_records)]
    measurements = [
        float(i * M_LEN + j) for i in range(n_records) for j in range(M_LEN)
    ]
    writer.add_var("index", NC_INT, ["rec"], indices)
    writer.add_var("measurements", NC_DOUBLE, ["rec", "m"], measurements)
    writer.write(path)
    return indices, measurements


def build_mixed_file(path: str, n_records: int = 12) -> None:
    writer = NetCDF3Writer()
    writer.add_dim("rec", n_records, unlimited=True)
    writer.add_dim("m", 4)
    writer.add_dim("k", 6)
    writer.add_var("fixed_meta", NC_FLOAT, ["k"], [float(x) for x in range(6)])
    writer.add_var("index", NC_INT, ["rec"], list(range(n_records)))
    writer.add_var("wave", NC_FLOAT, ["rec", "m", "k"], [
        float(i * 24 + j) for i in range(n_records) for j in range(24)
    ])
    writer.write(path)


class RecordProjectionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.path = os.path.join(os.environ["TMPDIR"], "recordio_case.nc")
        self.indices, self.measurements = build_compound_file(
            self.path, SMALL_RECORDS
        )

    def test_header_layout(self) -> None:
        with RecordVariable(self.path) as view:
            header = view.header
            self.assertEqual(header.num_records, SMALL_RECORDS)
            self.assertEqual(header.record_size, RECORD_STRIDE)
            index_var = view.variable("index")
            measure_var = view.variable("measurements")
            self.assertTrue(index_var.is_record)
            self.assertEqual(index_var.chunk_size, 4)
            self.assertEqual(measure_var.chunk_size, M_LEN * 8)

    def test_index_column_matches_full_read(self) -> None:
        full = read_records(self.path)
        result = project_record_column(self.path, "index")
        self.assertTrue(result.complete)
        self.assertEqual(result.verified_count, SMALL_RECORDS)
        self.assertEqual(result.values, list(full["index"]))
        self.assertEqual(result.values, self.indices)

    def test_full_read_keeps_semantics(self) -> None:
        full = read_records(self.path)
        self.assertEqual(len(full["index"]), SMALL_RECORDS)
        self.assertEqual(len(full["measurements"]), SMALL_RECORDS)
        first_wave = full["measurements"][0]
        self.assertEqual(len(first_wave), M_LEN)
        self.assertEqual(first_wave[0], 0.0)
        self.assertEqual(first_wave[-1], float(M_LEN - 1))

    def test_subfield_projection(self) -> None:
        with RecordVariable(self.path) as view:
            result = view.project_column(("measurements", [3]))
        expected = [
            struct.unpack(">d", struct.pack(">d", float(i * M_LEN + 3)))[0]
            for i in range(SMALL_RECORDS)
        ]
        self.assertTrue(result.complete)
        self.assertEqual(result.values, expected)

    def test_multi_field_and_record_range(self) -> None:
        with RecordVariable(self.path) as view:
            rows = list(
                view.project(
                    ["index", ("measurements", [0])], start=5, stop=10
                )
        )
        self.assertEqual(len(rows), 5)
        self.assertEqual(rows[0]["index"], self.indices[5])
        self.assertEqual(rows[0]["measurements"], float(5 * M_LEN))

    def test_truncation_reports_verified_prefix_and_affected_range(self) -> None:
        truncated = self.path + ".trunc"
        with RecordVariable(self.path) as view:
            base = view._record_base
        # Record 7's index is complete; most of its measurement vector is
        # missing, but the first element is still verifiable.
        cut = base + 7 * RECORD_STRIDE + INDEX_BYTES + 37
        with open(self.path, "rb") as src, open(truncated, "wb") as dst:
            dst.write(src.read(cut))

        with self.assertRaises(IncompleteProjection) as ctx:
            project_record_column(truncated, ("measurements", [0]))
        result = ctx.exception.result
        self.assertFalse(result.complete)
        # Element [0] needs only 8 bytes, so records 0..7 verify; record 8
        # is the first one whose requested field cannot be read.
        self.assertEqual(result.verified_count, 8)
        self.assertEqual(len(result.values), 8)
        self.assertIsNone(result.partial_record)
        self.assertEqual(result.affected[0].start, 8)
        self.assertEqual(result.affected[0].field, "measurements[0]")

        partial = project_record_column(
            truncated, ["index", "measurements"], on_incomplete="partial"
        )
        self.assertFalse(partial.complete)
        self.assertEqual(partial.verified_count, 7)
        self.assertEqual(partial.partial_index, 7)
        self.assertIn("index", partial.partial_record)
        self.assertNotIn("measurements", partial.partial_record)
        self.assertEqual(partial.partial_record["index"], self.indices[7])
        affected = {item.field for item in partial.affected}
        self.assertEqual(affected, {"measurements"})

        dropped = list(
            project_records(truncated, "index", on_incomplete="drop")
        )
        self.assertEqual(len(dropped), 8)

    def test_independent_fixed_block_still_reads(self) -> None:
        mixed = self.path + ".mixed"
        build_mixed_file(mixed)
        truncated = mixed + ".trunc"
        with RecordVariable(mixed) as view:
            base = view._record_base
        cut = base + 3 * view.header.record_size
        with open(mixed, "rb") as src, open(truncated, "wb") as dst:
            dst.write(src.read(cut))
        with RecordVariable(truncated) as view:
            fixed = view.read_fixed("fixed_meta")
            self.assertEqual(fixed, tuple(float(x) for x in range(6)))
            rows = list(view.project("index", on_incomplete="drop"))
        self.assertEqual(rows, list(range(3)))

    def test_reads_never_span_more_than_two_blocks(self) -> None:
        with RecordVariable(self.path, block_size=DEFAULT_BLOCK_SIZE) as view:
            first = next(iter(view.project("index")))
            self.assertEqual(first, self.indices[0])
            self.assertLessEqual(
                view.blocked.stats.max_blocks_per_read, 2
            )
            for _ in view.project("index"):
                pass
            self.assertLessEqual(
                view.blocked.stats.max_blocks_per_read, 2
            )

    def test_field_range_end_is_half_open(self) -> None:
        truncated = self.path + ".range"
        with RecordVariable(self.path) as view:
            base = view._record_base
        cut = base + 4 * RECORD_STRIDE + INDEX_BYTES + 2
        with open(self.path, "rb") as src, open(truncated, "wb") as dst:
            dst.write(src.read(cut))
        with self.assertRaises(IncompleteProjection) as ctx:
            project_record_column(truncated, "measurements")
        affected = ctx.exception.result.affected[0]
        self.assertEqual(affected.start, 4)
        self.assertEqual(affected.end, 5)

    def test_file_without_record_dimension(self) -> None:
        fixed_only = self.path + ".fixed"
        writer = NetCDF3Writer()
        writer.add_dim("k", 3)
        writer.add_var("ticks", NC_INT, ["k"], [10, 20, 30])
        writer.write(fixed_only)
        with RecordVariable(fixed_only) as view:
            self.assertEqual(view.header.num_records, 0)
            self.assertEqual(view.read_all(), {})
            self.assertEqual(view.read_fixed("ticks"), (10, 20, 30))

    def test_64bit_offset_variant(self) -> None:
        offset_path = self.path + ".off64"
        writer = NetCDF3Writer()
        writer.add_dim("rec", 5, unlimited=True)
        writer.add_var("index", NC_INT, ["rec"], [1, 2, 3, 4, 5])
        writer.write(offset_path, offset64=True)
        with RecordVariable(offset_path) as view:
            self.assertEqual(view.header.version, 2)
            self.assertTrue(view.header.stream)
            self.assertEqual(
                view.project_column("index").values, [1, 2, 3, 4, 5]
            )

    def test_bad_magic_and_truncated_header(self) -> None:
        bad = self.path + ".bad"
        with open(bad, "wb") as fh:
            fh.write(b"NOPE\x00\x00")
        with self.assertRaises(NetCDFFormatError):
            RecordVariable(bad)
        cut = self.path + ".headcut"
        with open(self.path, "rb") as src, open(cut, "wb") as dst:
            dst.write(src.read(12))
        with self.assertRaises(NetCDFFormatError):
            RecordVariable(cut)

    def test_field_path_bounds(self) -> None:
        with RecordVariable(self.path) as view:
            with self.assertRaises(IndexError):
                view.project_column(("measurements", [M_LEN]))
            with self.assertRaises(ValueError):
                view.project_column(("index", [0]))

    def test_first_batch_arrives_before_whole_file_scanned(self) -> None:
        big = os.path.join(os.environ["TMPDIR"], "recordio_big.nc")
        indices, _ = build_compound_file(big, N_RECORDS)
        file_size = os.path.getsize(big)
        self.assertGreater(file_size, N_RECORDS * RECORD_STRIDE)
        with RecordVariable(big) as view:
            iterator = view.project("index")
            first_value = next(iterator)
            touched = view.blocked.stats.bytes_read
        self.assertEqual(first_value, indices[0])
        self.assertLess(touched, 2 * 1024 * 1024)

    def test_100k_column_extra_memory_under_one_mib(self) -> None:
        big = os.path.join(os.environ["TMPDIR"], "recordio_big.nc")
        build_compound_file(big, N_RECORDS)
        tracemalloc.start()
        base_current, _ = tracemalloc.get_traced_memory()
        peak_extra = 0
        with RecordVariable(big) as view:
            seen = 0
            for value in view.project("index"):
                self.assertEqual(value, self._expected_index(seen))
                seen += 1
                current, peak = tracemalloc.get_traced_memory()
                peak_extra = max(peak_extra, peak - base_current)
        self.assertEqual(seen, N_RECORDS)
        tracemalloc.stop()
        self.assertLess(peak_extra, 1024 * 1024)
        self.assertLessEqual(view.blocked.stats.max_blocks_per_read, 2)

    @staticmethod
    def _expected_index(record_index: int) -> int:
        return (record_index * 7) % 1000 - 500


if __name__ == "__main__":
    unittest.main()
