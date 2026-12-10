# Copyright (c) 2016, Science and Technology Facilities Council
# This software is distributed under a BSD licence. See LICENSE.txt.
"""
mrcmemmap
---------

Module which exports the :class:`MrcMemmap` class.

Classes:
    :class:`MrcMemmap`: An MrcFile subclass that uses a memory-mapped data
    array.

"""

from __future__ import annotations

import contextlib
import mmap
import os
import warnings
from typing import BinaryIO

import numpy as np

from . import utils
from .mrcfile import MrcFile


class MrcMemmap(MrcFile):
    """MrcFile subclass that uses a :class:`numpy memmap array <numpy.memmap>`
    for the data.

    Using a memmap means that the disk access is done lazily: the data array
    will only be read or written in small chunks when required. To access the
    contents of the array, use the array slice operator.

    Usage is the same as for :class:`~mrcfile.mrcfile.MrcFile`.

    Note that memmap arrays use a fairly small chunk size and so performance
    could be poor on file systems that are optimised for infrequent large I/O
    operations.

    If required, it is possible to create a very large empty file by creating a
    new MrcMemmap and then calling :meth:`_open_memmap` to create the memmap
    array, which can then be filled slice-by-slice. Be aware that the contents
    of a new, empty memmap array depend on your platform: the data values
    could be garbage or zeros.

    """

    #: Data array attribute overridden to specify memmap type
    _data: np.memmap | None

    _data_copy_chunk_size = 1024 * 1024

    def __repr__(self) -> str:
        """Return a string representation of the MrcMemmap object."""
        name = getattr(self._iostream, "name", "<unnamed stream>")
        return f"MrcMemmap('{name}', mode='{self._mode}')"

    def set_extended_header(self, extended_header: np.ndarray) -> None:
        """Replace the file's extended header.

        If the extended header size changes, the replacement is committed
        atomically by writing a new file beside the original and renaming it
        over the original. Readers which already opened the original file keep
        using it unchanged, while readers opened after the rename see the new
        header and original voxel values. The data block is copied in fixed
        size chunks rather than read into memory as a whole.
        """
        if self.header is None or self._iostream is None:
            raise RuntimeError(
                "Cannot set extended header on an uninitialised or closed MRC object"
            )
        self._check_writeable()
        if extended_header.nbytes > np.iinfo(np.int32).max:
            raise ValueError(
                f"New extended header is too large! It has {extended_header.nbytes}"
                f" bytes. The maximum allowed is {np.iinfo(np.int32).max}."
            )

        old_ext_header_size = int(self.header.nsymbt)
        if extended_header.nbytes == old_ext_header_size:
            super().set_extended_header(extended_header)
            return

        self._replace_extended_header_with_resize(extended_header)

    def _replace_extended_header_with_resize(
        self, extended_header: np.ndarray
    ) -> None:
        """Resize the extended header without copying the whole data block."""
        if self.header is None or self._iostream is None or self._data is None:
            raise RuntimeError(
                "Cannot set extended header on an uninitialised or closed MRC object"
            )

        original_name = self._iostream.name
        self.flush()
        os.fsync(self._iostream.fileno())

        header_bytes = bytearray(self.header.tobytes())
        header = np.frombuffer(header_bytes, dtype=self.header.dtype).view(
            np.recarray
        )
        header.nsymbt = extended_header.nbytes

        old_header_nbytes = self.header.nbytes + int(self.header.nsymbt)
        data_nbytes = self._data.nbytes
        if data_nbytes == 0:
            temporary_name = self._make_temporary_name(original_name)
            temporary_file = open(temporary_name, "w+b")
            try:
                temporary_file.write(header_bytes)
                temporary_file.write(np.ascontiguousarray(extended_header))
                temporary_file.flush()
                os.fsync(temporary_file.fileno())
                self._replace_file(original_name, temporary_name, temporary_file)
                self._close_data()
                self._reopen_replacement(original_name)
                self._read()
            except Exception:
                with contextlib.suppress(OSError):
                    temporary_file.close()
                with contextlib.suppress(OSError):
                    os.unlink(temporary_name)
                raise
            return

        temporary_name = self._make_temporary_name(original_name)
        temporary_file = open(temporary_name, "w+b")

        try:
            temporary_file.write(header_bytes)
            temporary_file.write(np.ascontiguousarray(extended_header))
            self._copy_data_block(temporary_file, old_header_nbytes, data_nbytes)
            temporary_file.truncate(
                self.header.nbytes + extended_header.nbytes + data_nbytes
            )
            temporary_file.flush()
            os.fsync(temporary_file.fileno())
            self._replace_file(original_name, temporary_name, temporary_file)
        except Exception:
            with contextlib.suppress(OSError):
                temporary_file.close()
            with contextlib.suppress(OSError):
                os.unlink(temporary_name)
            raise

        self._data = None
        self._reopen_replacement(original_name)
        self._read()

    def _copy_data_block(
        self, destination: BinaryIO, data_offset: int, data_nbytes: int
    ) -> None:
        """Copy the data block using a bounded user-space buffer."""
        remaining = data_nbytes
        chunk_size = self._data_copy_chunk_size
        while remaining:
            count = min(remaining, chunk_size)
            buffer = bytearray(count)
            chunk = memoryview(buffer)
            self._iostream.seek(
                data_offset + data_nbytes - remaining, os.SEEK_SET
            )
            bytes_read = self._iostream.readinto(chunk)
            if bytes_read != count:
                raise OSError(
                    f"Expected to read {count} bytes but read {bytes_read}"
                )
            destination.write(chunk[:bytes_read])
            remaining -= count

    @staticmethod
    def _make_temporary_name(name: str) -> str:
        """Return a unique temporary name in the same directory as the file."""
        directory, filename = os.path.split(name)
        temporary_name = f".{filename}.{os.getpid()}.tmp"
        counter = 0
        while os.path.lexists(temporary_name):
            counter += 1
            temporary_name = f".{filename}.{os.getpid()}.{counter}.tmp"
        return os.path.join(directory, temporary_name)

    def _replace_file(
        self,
        original_name: str,
        temporary_name: str,
        temporary_file: BinaryIO,
    ) -> None:
        """Persist and atomically move the replacement into place."""
        try:
            original_mode = os.stat(original_name).st_mode
            os.chmod(temporary_name, original_mode)
        except OSError:
            pass
        if not temporary_file.closed:
            temporary_file.close()
        os.replace(temporary_name, original_name)
        with contextlib.suppress(OSError):
            directory_fd = os.open(
                os.path.dirname(original_name) or ".", os.O_RDONLY
            )
            try:
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)

    def _reopen_replacement(self, original_name: str) -> None:
        """Keep the old inode open and open the replacement as this object."""
        old_stream = self._iostream
        self._iostream = open(original_name, "r+b")
        if old_stream is not None:
            old_stream.close()

    def flush(self) -> None:
        """Flush the header and data arrays to the file buffer."""
        if not self._read_only and self._iostream is not None:
            header_nbytes = self.header.nbytes + int(self.header.nsymbt)
            self._iostream.seek(0)
            self._iostream.write(self.header)  # type: ignore[arg-type, call-overload]  # https://github.com/numpy/numpy/issues/26783
            self._iostream.write(self.extended_header)  # type: ignore[arg-type, call-overload]  # https://github.com/numpy/numpy/issues/26783

            if self._data is None:
                data_nbytes = 0
            else:
                # Flushing the file before the mmap makes the mmap flush faster
                self._iostream.flush()
                self._data.flush()

            self._iostream.flush()

            # Leave the stream at the start of the data block, as after a read.
            self._iostream.seek(header_nbytes, os.SEEK_SET)

    def _read_data(self) -> None:
        """Read the data block from the file.

        This method first calculates the parameters needed to read the data
        (block start position, endian-ness, file mode, array shape) and then
        opens the data as a numpy memmap array.
        """
        if self.header is None:
            raise RuntimeError(
                "Cannot read data from an uninitialised or closed MRC object"
            )
        try:
            dtype = utils.data_dtype_from_header(self.header)
        except ValueError as err:
            if self._permissive:
                warnings.warn(f"{err} - data block not read", RuntimeWarning)
                self._data = None
                return
            else:
                raise

        shape = utils.data_shape_from_header(self.header)

        self._open_memmap(dtype, shape)

    def _open_memmap(self, dtype: np.dtype, shape: tuple) -> None:
        """Open a new memmap array pointing at the file's data block."""
        if self.header is None or self._iostream is None:
            raise RuntimeError(
                "Cannot open memmap for an uninitialised or closed MRC object"
            )
        acc_mode = "r" if self._read_only else "r+"
        # Need to use self.header.nsymbt rather than self.extended_header.nbytes because
        # self.extended_header might be None in permissive read mode. Need to convert to
        # Python int (rather than numpy int32) to avoid possible overflow.
        header_nbytes = self.header.nbytes + int(self.header.nsymbt)

        self._iostream.flush()
        try:
            self._data = np.memmap(  # type: ignore[call-overload]
                self._iostream,  # type: ignore[arg-type]  # awkward IO types
                dtype=dtype,
                mode=acc_mode,
                offset=header_nbytes,
                shape=shape,
            )
        except Exception:
            if self._permissive:
                warnings.warn("Error opening memmap", RuntimeWarning)
                self._data = None
            else:
                raise

        # Check if the file is the expected size.
        if self.data is not None:
            file_size = self._get_file_size()
            remaining_file_size = file_size - header_nbytes
            data_size = self.data.nbytes

            # Workaround for https://github.com/ccpem/mrcfile/issues/65
            if data_size == 0 and header_nbytes % mmap.ALLOCATIONGRANULARITY == 0:
                # Expect a file one byte larger here to avoid triggering mmap error
                data_size = 1

            if data_size < remaining_file_size:
                msg = (
                    f"MRC file is {remaining_file_size - data_size} bytes larger than"
                    " expected"
                )
                warnings.warn(msg, RuntimeWarning)

    def _close_data(self) -> None:
        """Delete the existing memmap array, if it exists.

        The array is flagged as read-only before deletion, so if a reference to
        it has been kept elsewhere, changes to it should no longer be able to
        change the file contents.
        """
        if self._data is not None:
            self._data.flush()
            self._data.flags.writeable = False
            self._data = None

    def _set_new_data(self, data: np.ndarray) -> None:
        """Override of :meth:`_set_new_data` to handle opening a new memmap and
        copying data into it."""
        if self.header is None or self._iostream is None:
            raise RuntimeError(
                "Cannot set data on an uninitialised or closed MRC object"
            )
        # Need to use self.header.nsymbt rather than self.extended_header.nbytes because
        # self.extended_header might be None in permissive read mode. Need to convert to
        # Python int (rather than numpy int32) to avoid possible overflow.
        file_size = self.header.nbytes + int(self.header.nsymbt) + data.nbytes
        self._iostream.truncate(file_size)
        self._open_memmap(data.dtype, data.shape)
        if self._data is None:
            raise RuntimeError(
                "Cannot set data on an uninitialised or closed MRC object"
            )
        np.copyto(self._data, data, casting="no")
