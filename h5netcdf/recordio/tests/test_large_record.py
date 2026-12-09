"""Records larger than the two-block read window must still project."""

from __future__ import annotations

import os
import unittest

from h5netcdf.recordio import RecordVariable, read_records
from h5netcdf.recordio.types import NC_DOUBLE, NC_INT
from h5netcdf.recordio.tests.nc3writer import NetCDF3Writer


class LargeRecordTests(unittest.TestCase):
    def test_record_spanning_many_blocks(self) -> None:
        path = os.path.join(os.environ["TMPDIR"], "recordio_large.nc")
        n_records = 4
        m_len = 4000  # 32,000 bytes per record, far beyond two 4 KiB blocks
        writer = NetCDF3Writer()
        writer.add_dim("rec", n_records, unlimited=True)
        writer.add_dim("m", m_len)
        writer.add_var("index", NC_INT, ["rec"], list(range(n_records)))
        writer.add_var(
            "measurements",
            NC_DOUBLE,
            ["rec", "m"],
            [
                float(i * m_len + j)
                for i in range(n_records)
                for j in range(m_len)
            ],
        )
        writer.write(path)

        with RecordVariable(path, block_size=4096) as view:
            indices = list(view.project("index"))
            self.assertEqual(indices, list(range(n_records)))
            self.assertLessEqual(view.blocked.stats.max_blocks_per_read, 2)

            middle = view.project_column(("measurements", [m_len - 1]))
        expected = [
            float(i * m_len + m_len - 1) for i in range(n_records)
        ]
        self.assertEqual(middle.values, expected)

        full = read_records(path)
        self.assertEqual(full["index"], list(range(n_records)))
        self.assertEqual(len(full["measurements"][0]), m_len)


if __name__ == "__main__":
    unittest.main()
