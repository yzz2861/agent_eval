"""Direct tests for the two-block read contract."""

from __future__ import annotations

import io
import os
import unittest

from h5netcdf.recordio.io import BlockedFile, WindowReader


class BlockedIOTests(unittest.TestCase):
    def setUp(self) -> None:
        self.path = os.path.join(os.environ["TMPDIR"], "blocked_io.bin")
        self.block_size = 16
        payload = bytes(range(256)) * 4
        with open(self.path, "wb") as fh:
            fh.write(payload)

    def test_read_never_exceeds_two_blocks(self) -> None:
        with open(self.path, "rb") as fh:
            blocked = BlockedFile(fh, block_size=self.block_size)
            data = blocked.read_range(15, 16)
            self.assertEqual(len(data), 16)
            self.assertEqual(blocked.stats.max_blocks_per_read, 2)
            with self.assertRaises(ValueError):
                blocked.read_range(0, 3 * self.block_size + 1)

    def test_cache_avoids_repeat_reads(self) -> None:
        with open(self.path, "rb") as fh:
            blocked = BlockedFile(fh, block_size=self.block_size)
            first = blocked.read_range(2, 4)
            calls = blocked.stats.read_calls
            second = blocked.read_range(3, 2)
            self.assertEqual(blocked.stats.read_calls, calls)
            self.assertEqual(second, first[1:3])

    def test_window_reader_short_read_at_eof(self) -> None:
        with open(self.path, "rb") as fh:
            reader = WindowReader(BlockedFile(fh, block_size=self.block_size))
            reader.seek(os.path.getsize(self.path) - 3)
            data, complete = reader.read_exact(10)
            self.assertFalse(complete)
            self.assertEqual(len(data), 3)

    def test_rejects_negative_seek(self) -> None:
        blocked = BlockedFile(io.BytesIO(b"abc"), block_size=self.block_size)
        with self.assertRaises(ValueError):
            WindowReader(blocked).seek(-1)


if __name__ == "__main__":
    unittest.main()
