import os
import tempfile
import tracemalloc
import unittest
from unittest import mock

import numpy as np

from mrcfile.mrcmemmap import MrcMemmap


class ExtendedHeaderResizeTest(unittest.TestCase):
    def setUp(self):
        self.test_output = tempfile.TemporaryDirectory()
        self.addCleanup(self.test_output.cleanup)
        self.mrc_name = os.path.join(self.test_output.name, "volume.mrc")
        self.shape = (192, 384, 384)
        self.dtype = np.dtype("<i2")

    def _create_volume(self):
        extended_header = np.arange(16, dtype=np.uint8)
        with MrcMemmap(self.mrc_name, "w+", overwrite=True) as mrc:
            mrc.set_extended_header(extended_header)
            mrc._open_memmap(self.dtype, self.shape)
            mrc.update_header_from_data()
            mrc.data[0, 0, :4] = (101, 102, 103, 104)
            mrc.data[-1, -1, -4:] = (2309, 2310, 2311, 2312)
            mrc.flush()

    def test_extended_header_grows_and_shrinks_without_changing_voxels(self):
        self._create_volume()

        with MrcMemmap(self.mrc_name, "r+") as mrc:
            mrc.set_extended_header(np.arange(272, dtype=np.uint8))
            assert mrc.header.nsymbt == 272
            assert mrc.extended_header.nbytes == 272
            np.testing.assert_array_equal(
                mrc.data[0, 0, :4], (101, 102, 103, 104)
            )
            np.testing.assert_array_equal(
                mrc.data[-1, -1, -4:], (2309, 2310, 2311, 2312)
            )

        with MrcMemmap(self.mrc_name, "r") as mrc:
            assert mrc.header.nsymbt == 272
            assert mrc.extended_header.nbytes == 272
            np.testing.assert_array_equal(
                mrc.data[0, 0, :4], (101, 102, 103, 104)
            )

        with MrcMemmap(self.mrc_name, "r+") as mrc:
            mrc.set_extended_header(np.arange(16, dtype=np.uint8))
            assert mrc.header.nsymbt == 16

        with MrcMemmap(self.mrc_name, "r") as mrc:
            expected_size = 1024 + 16 + np.prod(self.shape) * self.dtype.itemsize
            assert os.path.getsize(self.mrc_name) == expected_size
            assert mrc.header.nsymbt == 16
            assert mrc.data.shape == self.shape
            assert mrc.data.dtype == self.dtype
            np.testing.assert_array_equal(
                mrc.data[0, 0, :4], (101, 102, 103, 104)
            )
            np.testing.assert_array_equal(
                mrc.data[-1, -1, -4:], (2309, 2310, 2311, 2312)
            )

    def test_existing_reader_keeps_old_layout_until_reopened(self):
        self._create_volume()

        with MrcMemmap(self.mrc_name, "r") as old_reader:
            original_inode = os.fstat(old_reader._iostream.fileno()).st_ino
            with MrcMemmap(self.mrc_name, "r+") as writer:
                original_copy = writer._copy_data_block

                def observe_old_layout_after_copy_start(*args):
                    result = original_copy(*args)
                    assert old_reader.header.nsymbt == 16
                    np.testing.assert_array_equal(
                        old_reader.data[0, 0, :4], (101, 102, 103, 104)
                    )
                    return result

                with mock.patch.object(
                    writer,
                    "_copy_data_block",
                    side_effect=observe_old_layout_after_copy_start,
                ):
                    writer.set_extended_header(np.arange(272, dtype=np.uint8))

            assert old_reader.header.nsymbt == 16
            np.testing.assert_array_equal(
                old_reader.data[0, 0, :4], (101, 102, 103, 104)
            )
            current_inode = os.fstat(old_reader._iostream.fileno()).st_ino
            assert current_inode == original_inode

        with MrcMemmap(self.mrc_name, "r") as new_reader:
            assert new_reader.header.nsymbt == 272
            np.testing.assert_array_equal(
                new_reader.data[0, 0, :4], (101, 102, 103, 104)
            )

    def test_equal_size_replacement_does_not_read_or_write_data_block(self):
        self._create_volume()

        with MrcMemmap(self.mrc_name, "r+") as mrc:
            original_seek = mrc._iostream.seek
            data_offset = 1024 + 16
            observed_positions = []

            def record_seek(offset, whence=os.SEEK_SET):
                position = original_seek(offset, whence)
                if position >= data_offset:
                    observed_positions.append(position)
                return position

            with mock.patch.object(
                mrc._iostream, "seek", side_effect=record_seek
            ):
                with mock.patch.object(
                    mrc._iostream,
                    "readinto",
                    side_effect=AssertionError("data read"),
                ):
                    mrc.set_extended_header(
                        np.arange(16, 240, dtype=np.uint8)[:16]
                    )
            mrc.flush()

        assert observed_positions == []
        with MrcMemmap(self.mrc_name, "r") as mrc:
            np.testing.assert_array_equal(
                mrc.extended_header.view(np.uint8),
                np.arange(16, 32, dtype=np.uint8),
            )
            np.testing.assert_array_equal(
                mrc.data[0, 0, :4], (101, 102, 103, 104)
            )

    def test_interrupted_resize_leaves_complete_original_file(self):
        self._create_volume()
        with open(self.mrc_name, "rb") as original_file:
            original_bytes = original_file.read()

        with MrcMemmap(self.mrc_name, "r+") as mrc:
            with mock.patch.object(
                mrc, "_copy_data_block", side_effect=RuntimeError("stopped")
            ):
                with self.assertRaisesRegex(RuntimeError, "stopped"):
                    mrc.set_extended_header(np.arange(272, dtype=np.uint8))

        with open(self.mrc_name, "rb") as current_file:
            assert current_file.read() == original_bytes
        temporary_files = [
            name
            for name in os.listdir(self.test_output.name)
            if name.endswith(".tmp")
        ]
        assert not temporary_files
        with MrcMemmap(self.mrc_name, "r") as mrc:
            assert mrc.header.nsymbt == 16
            assert mrc.extended_header.nbytes == 16
            np.testing.assert_array_equal(
                mrc.data[0, 0, :4], (101, 102, 103, 104)
            )

    def test_resize_uses_bounded_copy_buffer(self):
        self._create_volume()

        with MrcMemmap(self.mrc_name, "r+") as mrc:
            assert mrc._data_copy_chunk_size <= 1024 * 1024
            sizes = []
            original_readinto = mrc._iostream.readinto

            def record_buffer_size(buffer):
                sizes.append(len(buffer))
                return original_readinto(buffer)

            with mock.patch.object(
                mrc._iostream, "readinto", side_effect=record_buffer_size
            ):
                mrc.set_extended_header(np.arange(272, dtype=np.uint8))

        assert sizes
        assert max(sizes) <= 2 * 1024 * 1024

    def test_resize_python_memory_peak_is_bounded(self):
        self._create_volume()
        tracemalloc.start()
        try:
            with MrcMemmap(self.mrc_name, "r+") as mrc:
                before = tracemalloc.take_snapshot()
                mrc.set_extended_header(np.arange(272, dtype=np.uint8))
                after = tracemalloc.take_snapshot()
                allocated = sum(
                    stat.size_diff
                    for stat in after.compare_to(before, "lineno")
                    if stat.size_diff > 0
                )
        finally:
            tracemalloc.stop()
        assert allocated <= 2 * 1024 * 1024


if __name__ == "__main__":
    unittest.main()
