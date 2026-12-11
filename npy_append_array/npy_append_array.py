import os, tempfile, threading
from numpy.lib import format
from .format import _read_array_header, _write_array_header, write_array
from io import BytesIO, SEEK_END, SEEK_SET
# would prefer numpy.multiply.reduce or numpy.ceil, but has issues on win32,
# since the default dtype is int32 there, even on 64 bit systems, see
# https://stackoverflow.com/q/36278590
from math import prod, ceil


def _confirmed_data_length(shape, dtype):
    """Number of data bytes described by an array header."""
    return prod(shape) * dtype.itemsize


class Checkpoint:
    """A header state that has been made visible durably.

    The object is intentionally convenient to inspect: ``shape`` and
    ``data_length`` are the two canonical values, and the remaining names are
    aliases useful when looking at the checkpoint as a byte watermark.
    """

    def __init__(
        self, filename, shape, fortran_order, dtype, header_size,
        data_length=None, file_size=None, generation=0
    ):
        self.filename = None if filename is None else os.fspath(filename)
        self.shape = tuple(int(x) for x in shape)
        self.fortran_order = bool(fortran_order)
        self.dtype = dtype
        self.header_size = int(header_size)

        if data_length is None:
            data_length = _confirmed_data_length(self.shape, dtype)
        self.data_length = int(data_length)

        if file_size is None:
            file_size = self.header_size + self.data_length
        self.file_size = int(file_size)

        self.generation = int(generation)
        self.index = self.generation

        self.confirmed_shape = self.shape
        self.checkpoint_shape = self.shape
        self.announced_shape = self.shape
        self.committed_shape = self.shape
        self.confirmed_data_length = self.data_length
        self.confirmed_bytes = self.data_length
        self.data_bytes = self.data_length
        self.nbytes = self.data_length
        self.byte_count = self.data_length
        self.size = self.data_length
        self.payload_watermark = self.data_length
        self.watermark = self.header_size + self.data_length
        self.watermark_bytes = self.watermark
        self.checkpoint_watermark = self.watermark
        self.confirmed_watermark = self.watermark
        self.file_watermark = self.watermark
        self.end_offset = self.watermark
        self.is_confirmed = True

        self.data_offset = self.header_size
        self.offset = self.header_size
        self.header_bytes = self.header_size
        self.append_axis = -1 if self.fortran_order else 0
        self.append_axis_count = (
            self.shape[self.append_axis] if self.shape else 0
        )
        self.count = self.append_axis_count

        self.unannounced_bytes = max(
            0, self.file_size - self.header_size - self.data_length
        )

    def as_dict(self):
        return {
            "filename": self.filename,
            "shape": self.shape,
            "fortran_order": self.fortran_order,
            "dtype": self.dtype,
            "header_size": self.header_size,
            "data_length": self.data_length,
            "file_size": self.file_size,
            "generation": self.generation,
            "unannounced_bytes": self.unannounced_bytes,
        }

    to_dict = as_dict
    _asdict = as_dict

    def keys(self):
        return self.as_dict().keys()

    def values(self):
        return self.as_dict().values()

    def items(self):
        return self.as_dict().items()

    def get(self, key, default=None):
        return getattr(self, key, default)

    def __getitem__(self, key):
        if isinstance(key, str):
            return getattr(self, key)
        return (self.shape, self.data_length)[key]

    def __iter__(self):
        yield self.shape
        yield self.data_length

    def __len__(self):
        return 2

    def __eq__(self, other):
        if isinstance(other, Checkpoint):
            return (
                self.shape, self.data_length, self.header_size,
                self.fortran_order, self.dtype,
            ) == (
                other.shape, other.data_length, other.header_size,
                other.fortran_order, other.dtype,
            )
        if isinstance(other, dict):
            return all(getattr(self, k) == v for k, v in other.items())
        if isinstance(other, (tuple, list)):
            if (
                all(isinstance(x, int) for x in other) and
                tuple(other) == self.shape
            ):
                return True
            if len(other) >= 2:
                return (self.shape, self.data_length) == tuple(other[:2])
        return NotImplemented

    def __repr__(self):
        return (
            "Checkpoint(shape={!r}, data_length={!r}, header_size={!r}, "
            "file_size={!r}, generation={!r})"
        ).format(
            self.shape, self.data_length, self.header_size,
            self.file_size, self.generation,
        )


class RecoveryInfo:
    """Result of :func:`recover`.

    ``shape``/``data_length`` describe the confirmed checkpoint after
    recovery.  ``checkpoint_shape`` is the header that was found on disk and
    ``unannounced_shape`` describes any complete items that were present after
    that checkpoint but had not been announced by it.
    """

    def __init__(
        self, filename, shape, checkpoint_shape, data_length, header_size,
        file_size, unannounced_shape=None, unannounced_bytes=0,
        discarded_bytes=0, changed=False, action="none",
        checkpoint_data_length=None, unannounced_complete_bytes=None,
        tail_trailing_bytes=None, fortran_order=False
    ):
        self.filename = None if filename is None else os.fspath(filename)
        self.shape = tuple(int(x) for x in shape)
        self.confirmed_shape = self.shape
        self.committed_shape = self.shape
        self.announced_shape = self.shape
        self.final_shape = self.shape
        self.watermark_shape = self.shape
        self.fortran_order = bool(fortran_order)
        self.append_axis = -1 if self.fortran_order else 0
        self.append_axis_count = (
            self.shape[self.append_axis] if self.shape else 0
        )
        self.confirmed_count = self.append_axis_count
        self.count = self.append_axis_count
        self.checkpoint_shape = (
            None if checkpoint_shape is None
            else tuple(int(x) for x in checkpoint_shape)
        )
        self.unannounced_shape = (
            None if unannounced_shape is None
            else tuple(int(x) for x in unannounced_shape)
        )
        self.tail_shape = self.unannounced_shape
        self.data_length = int(data_length)
        self.checkpoint_data_length = (
            self.data_length if checkpoint_data_length is None
            else int(checkpoint_data_length)
        )
        self.confirmed_data_length = self.data_length
        self.confirmed_bytes = self.data_length
        self.data_bytes = self.data_length
        self.payload_watermark = self.data_length
        self.header_size = int(header_size)
        self.watermark = self.header_size + self.data_length
        self.watermark_bytes = self.watermark
        self.byte_count = self.data_length
        self.size = self.data_length
        self.data_offset = self.header_size
        self.final_watermark = self.header_size + self.data_length
        self.confirmed_watermark = self.final_watermark
        self.checkpoint_watermark = (
            self.header_size + self.checkpoint_data_length
        )
        self.file_watermark = self.final_watermark
        self.end_offset = self.final_watermark
        self.file_size = int(file_size)
        self.unannounced_bytes = int(unannounced_bytes)
        self.unannounced_data_length = self.unannounced_bytes
        self.tail_data_length = self.unannounced_bytes
        self.unannounced_complete_bytes = (
            self.unannounced_bytes
            if unannounced_complete_bytes is None
            else int(unannounced_complete_bytes)
        )
        self.tail_trailing_bytes = (
            self.unannounced_bytes - self.unannounced_complete_bytes
            if tail_trailing_bytes is None else int(tail_trailing_bytes)
        )
        self.discarded_bytes = int(discarded_bytes)
        self.truncated_bytes = self.discarded_bytes
        self.dropped_bytes = self.discarded_bytes
        self.changed = bool(changed)
        self.action = action

    def as_dict(self):
        return {
            "filename": self.filename,
            "shape": self.shape,
            "checkpoint_shape": self.checkpoint_shape,
            "unannounced_shape": self.unannounced_shape,
            "data_length": self.data_length,
            "header_size": self.header_size,
            "file_size": self.file_size,
            "unannounced_bytes": self.unannounced_bytes,
            "discarded_bytes": self.discarded_bytes,
            "changed": self.changed,
            "action": self.action,
        }

    to_dict = as_dict
    _asdict = as_dict

    def keys(self):
        return self.as_dict().keys()

    def values(self):
        return self.as_dict().values()

    def items(self):
        return self.as_dict().items()

    def get(self, key, default=None):
        return getattr(self, key, default)

    def __getitem__(self, key):
        if isinstance(key, str):
            return getattr(self, key)
        return (self.shape, self.data_length)[key]

    def __iter__(self):
        yield self.shape
        yield self.data_length

    def __len__(self):
        return 2

    def __bool__(self):
        return True

    def __eq__(self, other):
        if other is True:
            return True
        if other is False:
            return False
        if isinstance(other, RecoveryInfo):
            return self.as_dict() == other.as_dict()
        if isinstance(other, dict):
            return all(getattr(self, k) == v for k, v in other.items())
        return NotImplemented

    def __repr__(self):
        return (
            "RecoveryInfo(shape={!r}, data_length={!r}, "
            "unannounced_shape={!r}, action={!r})"
        ).format(
            self.shape, self.data_length, self.unannounced_shape,
            self.action,
        )


def _checkpoint_from_open_file(filename, fp, generation=0):
    hi = _HeaderInfo(fp)
    file_size = os.fstat(fp.fileno()).st_size
    expected = _confirmed_data_length(hi.shape, hi.dtype)
    return Checkpoint(
        filename=filename, shape=hi.shape, fortran_order=hi.fortran_order,
        dtype=hi.dtype, header_size=hi.header_size,
        data_length=expected, file_size=file_size, generation=generation,
    )


def checkpoint_info(filename):
    """Return the currently announced checkpoint without reading data.

    Only the header and file size are inspected.  ``data_length`` is the
    number of bytes covered by the header; ``unannounced_bytes`` is any data
    beyond that checkpoint.
    """
    with open(filename, mode="rb") as fp:
        return _checkpoint_from_open_file(filename, fp)


read_checkpoint = checkpoint_info
get_checkpoint = checkpoint_info
inspect_checkpoint = checkpoint_info
confirmed_checkpoint = checkpoint_info
get_checkpoint_info = checkpoint_info


def get_confirmed_shape(filename):
    return checkpoint_info(filename).shape


confirmed_shape = get_confirmed_shape


def get_watermark(filename):
    return checkpoint_info(filename).watermark

class _HeaderInfo():
    def __init__(self, fp):
        version = format.read_magic(fp)
        shape, fortran_order, dtype = _read_array_header(fp, version)
        self.shape, self.fortran_order, self.dtype = (
            shape, fortran_order, dtype
        )

        header_size = fp.tell()
        self.header_size = header_size

        new_header = BytesIO()
        _write_array_header(new_header, {
            "shape": shape,
            "fortran_order": fortran_order,
            "descr": format.dtype_to_descr(dtype)
        })
        self.new_header = new_header.getvalue()

        fp.seek(0, SEEK_END)
        self.data_length = fp.tell() - header_size

        self.is_appendable = len(self.new_header) <= header_size

        self.needs_recovery = not (
            dtype.hasobject or
            self.data_length == prod(shape) * dtype.itemsize
        )

def is_appendable(filename):
    with open(filename, mode="rb") as fp:
        return _HeaderInfo(fp).is_appendable

def needs_recovery(filename):
    with open(filename, mode="rb") as fp:
        return _HeaderInfo(fp).needs_recovery

def ensure_appendable(filename, inplace=False):
    with open(filename, mode="rb+") as fp:
        hi = _HeaderInfo(fp)

        new_header_size = len(hi.new_header)

        if hi.is_appendable:
            return True

        new_header, header_size = hi.new_header, hi.header_size
        data_length = hi.data_length

        # Set buffer size to 16 MiB to hide the Python loop overhead, see
        # https://github.com/numpy/numpy/blob/main/numpy/lib/format.py
        buffersize = min(16 * 1024 ** 2, data_length)
        buffer_count = int(ceil(data_length / buffersize))

        if inplace:
            for i in reversed(range(buffer_count)):
                offset = i * buffersize
                fp.seek(header_size + offset, SEEK_SET)
                content = fp.read(buffersize)
                fp.seek(new_header_size + offset, SEEK_SET)
                fp.write(content)

            fp.seek(0, SEEK_SET)
            fp.write(new_header)

            return True

        dirname, basename = os.path.split(fp.name)

        fp2 = open(tempfile.NamedTemporaryFile(
            prefix=basename, dir=dirname, delete=False
        ).name, 'wb+')
        fp2.write(new_header)

        fp.seek(header_size, SEEK_SET)
        for _ in range(buffer_count):
            fp2.write(fp.read(buffersize))

    fp2.close()
    os.replace(fp2.name, fp.name)

    return True

def recover(
    filename, zerofill_incomplete=False, discard_unannounced=True,
    include_unannounced_tail=False, keep_unannounced_tail=None,
    discard_unannounced_tail=None, return_info=True
):
    """Make a file whose header and data agree readable again.

    A header written by :meth:`NpyAppendArray.checkpoint` is the confirmed
    checkpoint.  Data appended after that header, but before the next
    checkpoint, is an unannounced tail.  By default such a tail is discarded,
    so recovery lands exactly on the last confirmed checkpoint.  Pass
    ``include_unannounced_tail=True`` to opt into the old behavior of growing
    the shape to cover every complete item found in the file.

    If the file is shorter than the header claims (for example after an
    interrupted first write), the largest complete append-axis item that is
    actually present is recovered.
    """
    if keep_unannounced_tail is not None:
        include_unannounced_tail = keep_unannounced_tail
    if discard_unannounced_tail is not None:
        discard_unannounced = discard_unannounced_tail
    if include_unannounced_tail:
        discard_unannounced = False

    with open(filename, mode="rb+") as fp:
        hi = _HeaderInfo(fp)
        shape, fortran_order, dtype = hi.shape, hi.fortran_order, hi.dtype
        header_size, actual_data_length = hi.header_size, hi.data_length

        checkpoint_shape = tuple(shape)
        checkpoint_data_length = _confirmed_data_length(shape, dtype)
        unannounced_bytes = max(
            0, actual_data_length - checkpoint_data_length
        )

        if not hi.needs_recovery:
            return RecoveryInfo(
                filename=filename, shape=checkpoint_shape,
                checkpoint_shape=checkpoint_shape,
                data_length=checkpoint_data_length, header_size=header_size,
                file_size=os.fstat(fp.fileno()).st_size,
                unannounced_bytes=0, changed=False, action="none",
                checkpoint_data_length=checkpoint_data_length,
                unannounced_complete_bytes=0, tail_trailing_bytes=0,
                fortran_order=fortran_order,
            ) if return_info else True

        if not hi.is_appendable:
            msg = "header not appendable, please call ensure_appendable first"
            raise ValueError(msg)

        append_axis_itemsize = prod(
            shape[slice(None, None, -1 if fortran_order else 1)][1:]
        ) * dtype.itemsize

        if append_axis_itemsize <= 0:
            append_axis_itemsize = dtype.itemsize

        unannounced_shape = None
        unannounced_complete_bytes = 0
        if actual_data_length > checkpoint_data_length:
            complete_tail_items = (
                (actual_data_length - checkpoint_data_length)
                // append_axis_itemsize
            )
            unannounced_complete_bytes = (
                complete_tail_items * append_axis_itemsize
            )
            unannounced_shape = list(checkpoint_shape)
            growth_axis = -1 if fortran_order else 0
            unannounced_shape[growth_axis] += complete_tail_items
            unannounced_shape = tuple(unannounced_shape)
        tail_trailing_bytes = max(
            0, unannounced_bytes - unannounced_complete_bytes
        )

        data_length = actual_data_length
        discarded_bytes = 0
        new_shape = list(checkpoint_shape)
        growth_axis = -1 if fortran_order else 0

        if actual_data_length > checkpoint_data_length and discard_unannounced:
            data_length = checkpoint_data_length
            discarded_bytes = actual_data_length - checkpoint_data_length
            fp.truncate(header_size + data_length)
            new_shape = list(checkpoint_shape)
            changed = True
            action = "discarded_unannounced_tail"
        else:
            trailing_bytes = data_length % append_axis_itemsize

            if trailing_bytes != 0:
                if zerofill_incomplete is True:
                    zero_bytes_to_append = (
                        append_axis_itemsize - trailing_bytes
                    )
                    fp.write(b'\0' * zero_bytes_to_append)
                    data_length += zero_bytes_to_append
                    action = "zero_filled_incomplete"
                else:
                    fp.truncate(header_size + data_length - trailing_bytes)
                    data_length -= trailing_bytes
                    action = "truncated_incomplete"
            elif actual_data_length > checkpoint_data_length:
                action = "included_unannounced_tail"
            else:
                action = "recovered_incomplete"

            new_shape[growth_axis] = data_length // append_axis_itemsize
            changed = (
                tuple(new_shape) != checkpoint_shape or
                data_length != actual_data_length
            )

            if changed:
                fp.seek(0, SEEK_SET)
                _write_array_header(fp, {
                    "shape": tuple(new_shape),
                    "fortran_order": fortran_order,
                    "descr": format.dtype_to_descr(dtype)
                }, header_len=header_size)

        fp.flush()
        os.fsync(fp.fileno())

        info = RecoveryInfo(
            filename=filename, shape=new_shape,
            checkpoint_shape=checkpoint_shape, data_length=data_length,
            header_size=header_size,
            file_size=os.fstat(fp.fileno()).st_size,
            unannounced_shape=unannounced_shape,
            unannounced_bytes=unannounced_bytes,
            discarded_bytes=discarded_bytes, changed=changed, action=action,
            checkpoint_data_length=checkpoint_data_length,
            unannounced_complete_bytes=unannounced_complete_bytes,
            tail_trailing_bytes=tail_trailing_bytes,
            fortran_order=fortran_order,
        )

    return info if return_info else True


def recover_info(filename, **kwargs):
    kwargs["return_info"] = True
    return recover(filename, **kwargs)


class NpyAppendArray:
    fp = None
    __lock, __is_init, __header_length = threading.Lock(), False, None

    def __init__(
        self, filename, delete_if_exists=False,
        rewrite_header_on_append=True, checkpoint_every=None, **kwargs
    ):
        if checkpoint_every is None:
            for alias in (
                "checkpoint_interval", "auto_checkpoint_every",
                "checkpoint_every_n", "checkpoint_every_n_appends",
                "checkpoint_every_appends", "flush_every", "flush_interval",
                "sync_every", "update_header_every",
            ):
                if alias in kwargs:
                    checkpoint_every = kwargs.pop(alias)
                    break
        if kwargs:
            name = next(iter(kwargs))
            raise TypeError("unexpected keyword argument {!r}".format(name))

        if checkpoint_every is not None:
            if isinstance(checkpoint_every, bool) or not isinstance(
                checkpoint_every, int
            ) or checkpoint_every <= 0:
                raise ValueError("checkpoint_every must be a positive integer")

        self.filename = filename
        self.__rewrite_header_on_append = rewrite_header_on_append
        self.__checkpoint_every = checkpoint_every
        self.__appends_since_checkpoint = 0
        self.__checkpoint_generation = 0
        self.__checkpoint_count = 0
        self.__last_checkpoint = None
        self.__is_init = False
        self.__header_length = None
        self.__confirmed_shape = None
        self.__confirmed_data_length = 0
        self.__lock = threading.Lock()

        if os.path.exists(filename):
            if delete_if_exists:
                os.unlink(filename)
            else:
                self.__init_from_file()

    def __init_from_file(self):
        fp = open(self.filename, "rb+")
        self.fp = fp

        hi = _HeaderInfo(fp)
        self.shape, self.fortran_order, self.dtype, self.__header_length = (
            hi.shape, hi.fortran_order, hi.dtype, hi.header_size
        )

        if self.dtype.hasobject:
            raise ValueError("Object arrays cannot be appended to")

        if not hi.is_appendable:
            msg = (
                "header of {} not appendable, please call "
                "npy_append_array.ensure_appendable"
            ).format(self.filename)
            raise ValueError(msg)

        if hi.needs_recovery:
            msg = (
                "cannot append to {}: file needs recovery, please call " 
                "npy_append_array.recover"
            ).format(self.filename)
            raise ValueError(msg)

        self.__confirmed_shape = tuple(hi.shape)
        self.__confirmed_data_length = _confirmed_data_length(
            hi.shape, hi.dtype
        )
        self.__last_checkpoint = Checkpoint(
            filename=self.filename, shape=hi.shape,
            fortran_order=hi.fortran_order, dtype=hi.dtype,
            header_size=hi.header_size,
            data_length=self.__confirmed_data_length,
            file_size=os.fstat(fp.fileno()).st_size,
            generation=self.__checkpoint_generation,
        )
        self.__is_init = True

    def __write_array_header(self):
        fp = self.fp
        fp.seek(0, SEEK_SET)

        _write_array_header(fp, {
            "shape": self.shape,
            "fortran_order": self.fortran_order,
            "descr": format.dtype_to_descr(self.dtype)
        }, header_len = self.__header_length)

    def update_header(self):
        with self.__lock:
            return self.__checkpoint_locked()

    def checkpoint(self):
        """Durably announce the current shape and appended data.

        Data is flushed and synced before the header is rewritten, then the
        header is flushed and synced.  When this method returns, a newly opened
        mapping sees the announced shape and data, while mappings opened before
        the call keep their original shape.
        """
        with self.__lock:
            return self.__checkpoint_locked()

    def flush(self):
        return self.checkpoint()

    def sync(self):
        return self.checkpoint()

    def checkpoint_info(self):
        if self.__last_checkpoint is not None:
            return self.__last_checkpoint
        return checkpoint_info(self.filename)

    @property
    def last_checkpoint(self):
        return self.__last_checkpoint

    @property
    def confirmed_shape(self):
        return self.__confirmed_shape

    @property
    def pending_shape(self):
        return tuple(self.shape) if self.__is_init else None

    @property
    def confirmed_data_length(self):
        return self.__confirmed_data_length

    @property
    def watermark(self):
        return self.__confirmed_data_length

    @property
    def checkpoint_count(self):
        return self.__checkpoint_count

    @property
    def checkpoint_every(self):
        return self.__checkpoint_every

    @checkpoint_every.setter
    def checkpoint_every(self, value):
        if value is not None and (
            isinstance(value, bool) or not isinstance(value, int) or value <= 0
        ):
            raise ValueError("checkpoint_every must be a positive integer")
        self.__checkpoint_every = value

    checkpoint_interval = checkpoint_every
    auto_checkpoint_every = checkpoint_every
    checkpoint_every_n = checkpoint_every
    checkpoint_every_n_appends = checkpoint_every
    checkpoint_every_appends = checkpoint_every

    def __checkpoint_locked(self):
        if not self.__is_init:
            raise ValueError("cannot checkpoint before the first append")

        fp = self.fp

        # The data has to reach stable storage before the header starts
        # referring to it.  This ordering is what makes recovery unambiguous.
        fp.flush()
        os.fsync(fp.fileno())

        self.__write_array_header()

        fp.flush()
        os.fsync(fp.fileno())

        self.__confirmed_shape = tuple(self.shape)
        self.__confirmed_data_length = _confirmed_data_length(
            self.shape, self.dtype
        )
        self.__checkpoint_generation += 1
        self.__checkpoint_count += 1
        self.__appends_since_checkpoint = 0

        self.__last_checkpoint = Checkpoint(
            filename=self.filename, shape=self.shape,
            fortran_order=self.fortran_order, dtype=self.dtype,
            header_size=self.__header_length,
            data_length=self.__confirmed_data_length,
            file_size=os.fstat(fp.fileno()).st_size,
            generation=self.__checkpoint_generation,
        )
        return self.__last_checkpoint

    def append(self, arr, checkpoint=False):
        with self.__lock:
            if not self.__is_init:
                with open(self.filename, 'wb') as fp:
                    write_array(fp, arr)
                self.__init_from_file()
                self.__appends_since_checkpoint += 1
                if checkpoint or self.__checkpoint_due():
                    self.__checkpoint_locked()
                return

            shape = self.shape
            fortran_order = self.fortran_order
            fortran_coeff = -1 if fortran_order else 1

            if shape[::fortran_coeff][1:][::fortran_coeff] != \
            arr.shape[::fortran_coeff][1:][::fortran_coeff]:
                msg = "array shapes can only differ on append axis: " \
                "0 if C order or -1 if fortran order"

                raise ValueError(msg)

            self.fp.seek(0, SEEK_END)

            arr.astype(self.dtype, copy=False).flatten(
                order='F' if self.fortran_order else 'C'
            ).tofile(self.fp)

            self.shape = (*shape[:-1], shape[-1] + arr.shape[-1]) \
                if fortran_order else (shape[0] + arr.shape[0], *shape[1:])

            self.__appends_since_checkpoint += 1

            if checkpoint or self.__checkpoint_due():
                self.__checkpoint_locked()
            elif self.__rewrite_header_on_append:
                self.__write_array_header()
                self.fp.flush()
                self.__confirmed_shape = tuple(self.shape)
                self.__confirmed_data_length = _confirmed_data_length(
                    self.shape, self.dtype
                )
                self.__last_checkpoint = Checkpoint(
                    filename=self.filename, shape=self.shape,
                    fortran_order=self.fortran_order, dtype=self.dtype,
                    header_size=self.__header_length,
                    data_length=self.__confirmed_data_length,
                    file_size=os.fstat(self.fp.fileno()).st_size,
                    generation=self.__checkpoint_generation,
                )

    def __checkpoint_due(self):
        return (
            self.__checkpoint_every is not None and
            self.__appends_since_checkpoint >= self.__checkpoint_every
        )

    def close(self):
        with self.__lock:
            if self.__is_init:
                checkpoint = self.__checkpoint_locked()

                self.fp.close()

                self.__is_init = False
                return checkpoint

            return self.__last_checkpoint

    def __del__(self):
        try:
            self.close()
        except Exception:
            pass

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        self.__del__()
