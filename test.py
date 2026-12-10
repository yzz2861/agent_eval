import os, io, npy_append_array, threading, hashlib
import numpy as np
from itertools import product
from pathlib import Path
from npy_append_array import NpyAppendArray
from npy_append_array.format import _write_array_header

tmpfile = Path('./tmp/tmp.npy')
tmpfile.unlink(missing_ok=True)

tmpfile.parent.mkdir(exist_ok=True)

total_array_size = 16 * 1024**2 + 17
half_array_size = total_array_size // 2

for fortran_order in [False, True]:
    shape = (27, 11, -1) if fortran_order else (-1, 11, 27)
    order = 'F' if fortran_order else 'C'
    dtype_base = np.uint64
    arr = np.arange(total_array_size, dtype=dtype_base)
    arr = arr.reshape(shape, order=order)

    append_axis_item_count = np.multiply.reduce(arr.shape[
        slice(None, None, -1 if arr.flags.fnc else 1)
    ][1:])

    # very simple method, may break in the future and might need fixing then
    def get_array_header_bytes_from_file():
        npy_bytes = tmpfile.read_bytes()
        possible_sizes = [64, 128, 192]
        header_size = [x for x in possible_sizes if npy_bytes[x-1:x] == b'\n']

        assert(len(header_size) == 1)
        
        return npy_bytes[:header_size[0]]

    # ensure_appendable
    for inplace in [False, True]:
        # "fortran_order": True uses one byte less than "fortran_order": False
        dtype_template = np.dtype([(
            '_'*(24+(1 if fortran_order else 0)), dtype_base
        )])

        np.save(tmpfile, arr.astype(dtype=dtype_template))
        orig_header = get_array_header_bytes_from_file()
         
        with open(tmpfile, 'rb+') as fp:
            # overwrite with a non-appendable header
            space_to_remove = len(orig_header) - 127
            fp.write(orig_header.replace(
                b' ' * space_to_remove + b'\n', b'\n'
            ).replace(b'\'_', b'\'_' + b'_' * space_to_remove))

        assert not npy_append_array.is_appendable(tmpfile)

        npy_append_array.ensure_appendable(tmpfile, inplace=inplace)

        assert npy_append_array.is_appendable(tmpfile)
        assert np.all(arr == np.load(tmpfile).astype(dtype_base))

    # recover
    for zerofill_incomplete in [False, True]:
        np.save(tmpfile, arr)

        os.truncate(tmpfile, (
            tmpfile.stat().st_size + len(get_array_header_bytes_from_file())
        ) // 2)

        npy_append_array.recover(tmpfile, zerofill_incomplete)

        data_length = int((np.ceil if zerofill_incomplete else np.floor)(
            half_array_size / append_axis_item_count
        )) * append_axis_item_count

        arr2 = np.load(tmpfile).flatten(order=order)

        assert data_length == arr2.shape[0]
        assert np.all(arr2[half_array_size + 1:] == 0)
        assert np.all((
            arr.flatten(order=order)[:data_length] == arr2
        )[:half_array_size if zerofill_incomplete else data_length])

tmpfile.unlink()

# zero-width arrays store only a header. Their logical shape must remain
# recoverable even when unrelated bytes are appended after that header.
def write_zero_width_header(path, shape, fortran_order, header_size=None):
    with open(path, 'wb' if header_size is None else 'rb+') as fp:
        if header_size is not None:
            fp.seek(0)
        _write_array_header(fp, {
            'shape': shape,
            'fortran_order': fortran_order,
            'descr': '<i8'
        }, header_len=header_size)
        return fp.tell()

class ZeroWidthShape:
    def __init__(self, shape, dtype):
        self.shape = shape
        self.dtype = np.dtype(dtype)

    def astype(self, dtype, copy=False):
        return self

    def flatten(self, order=None):
        return self

    def tofile(self, fp):
        return None

for fortran_order in [False, True]:
    zero_width_shapes = (
        [(0, 5), (0, 8), (0, 11)] if fortran_order
        else [(5, 0), (8, 0), (11, 0)]
    )
    zero_row_shape = (7, 0) if fortran_order else (0, 7)
    header_size = write_zero_width_header(
        tmpfile, zero_width_shapes[0], fortran_order
    )

    report = npy_append_array.recover(tmpfile, return_report=True)
    assert report.confirmed_shape == zero_width_shapes[0]
    assert report.expected_data_length == 0
    assert report.data_length == 0
    assert report.isolated_tail_size == 0
    assert report.unconfirmed_shape_change is False
    assert report.header_rewritten is False
    assert tmpfile.stat().st_size == header_size

    write_zero_width_header(
        tmpfile, zero_row_shape, fortran_order, header_size
    )
    zero_row_report = npy_append_array.recover(tmpfile, return_report=True)
    assert zero_row_report.confirmed_shape == zero_row_shape
    assert zero_row_report.unconfirmed_shape_change is False
    assert zero_row_report.header_rewritten is False

    for shape_index, shape in enumerate(zero_width_shapes):
        write_zero_width_header(tmpfile, shape, fortran_order, header_size)

        first_report = npy_append_array.recover(
            tmpfile, return_report=True
        )
        second_report = npy_append_array.recover(
            tmpfile, return_report=True
        )
        with NpyAppendArray(tmpfile) as npaa:
            assert npaa.shape == shape
            assert npaa.fortran_order == fortran_order

        assert first_report.confirmed_shape == shape
        assert second_report.confirmed_shape == shape
        assert first_report.expected_data_length == 0
        assert second_report.data_length == 0
        assert first_report.isolated_tail_size == 0
        assert second_report.isolated_tail_size == 0
        assert first_report.unconfirmed_shape_change is False
        assert second_report.unconfirmed_shape_change is False
        assert npy_append_array.recover(tmpfile) is True
        assert tmpfile.stat().st_size == header_size

        if shape_index < len(zero_width_shapes) - 1:
            next_shape = zero_width_shapes[shape_index + 1]
            append_shape = (
                (*next_shape[:-1], next_shape[-1] - shape[-1]) if fortran_order
                else (next_shape[0] - shape[0], *next_shape[1:])
            )
            with NpyAppendArray(tmpfile) as npaa:
                npaa.append(ZeroWidthShape(append_shape, np.int64))
            with NpyAppendArray(tmpfile) as npaa:
                assert npaa.shape == next_shape
                assert npaa.fortran_order == fortran_order
            assert tmpfile.stat().st_size == header_size

    for shape in zero_width_shapes:
        write_zero_width_header(tmpfile, shape, fortran_order, header_size)
        with open(tmpfile, 'ab') as fp:
            fp.write(b'abc')

        report = npy_append_array.recover(tmpfile, return_report=True)
        repeated_report = npy_append_array.recover(
            tmpfile, return_report=True
        )

        assert report.confirmed_shape == shape
        assert report.expected_data_length == 0
        assert report.data_length == 0
        assert report.isolated_tail_size == 3
        assert report.isolated_tail_sha256 == hashlib.sha256(
            b'abc'
        ).hexdigest()
        assert report.unconfirmed_shape_change is True
        assert report.header_rewritten is False
        assert Path(report.isolated_tail_path).read_bytes() == b'abc'
        assert repeated_report.confirmed_shape == shape
        assert repeated_report.isolated_tail_size == 0
        assert repeated_report.unconfirmed_shape_change is False
        assert tmpfile.stat().st_size == header_size

        with NpyAppendArray(tmpfile) as npaa:
            assert npaa.shape == shape
            assert npaa.fortran_order == fortran_order

        Path(report.isolated_tail_path).unlink()

tmpfile.unlink(missing_ok=True)

# test regular append for C order and Fortran arrays
for (
    use_np_save, rewrite_header_on_append, delete_if_exists,
    is_fortran_array1, is_fortran_array2
) in product(*[[False, True]]*5):    
    dtype1 = None
    dtype2 = None
    
    order1 = 'F' if is_fortran_array1 else 'C'
    order2 = 'F' if is_fortran_array2 else 'C'
    # We need at least three shape entries, none being 1, especially to
    # test what happens if one appends a fortran to a non-fortran array
    # and vice versa.
    shape1 = (2,3,4)
    shape2 = (2,3,5) if is_fortran_array1 else (5,3,4)
    product1 = np.multiply.reduce(shape1)
    product2 = np.multiply.reduce(shape2)

    arr1 = np.arange(product1, dtype=dtype1).reshape(shape1, order=order1)
    arr2 = np.arange(
        product1, product1 + product2, dtype=dtype2
    ).reshape(shape2, order=order2)

    arr2_append_count = 10
    threads = []

    if use_np_save:
        np.save(tmpfile, arr1)

    with NpyAppendArray(
        tmpfile, delete_if_exists=delete_if_exists,
        rewrite_header_on_append=rewrite_header_on_append
    ) as npaa:
        if delete_if_exists or not use_np_save:
            npaa.append(arr1)

        def task():
            npaa.append(arr2)

        for i in range(arr2_append_count):
            thread = threading.Thread(target=task)
            threads += [thread]
            thread.start()
    
        # make sure to join threads within the "with NpyAppendArray ..."
        for thread in threads:
            thread.join()

    arr = np.load(tmpfile)
    arr_ref = np.concatenate(
        [arr1, *[arr2]*arr2_append_count],
        axis = -1 if is_fortran_array1 else 0,
        dtype = arr1.dtype
    )

    assert np.all(arr == arr_ref)

    tmpfile.unlink(missing_ok=True)

for i in range(40):
    with NpyAppendArray(tmpfile) as npaa:
        npaa.append(np.zeros((50000, 76, 3)))

tmpfile.unlink(missing_ok=True)
