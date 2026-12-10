# Copyright (c) 2016, Science and Technology Facilities Council
# This software is distributed under a BSD licence. See LICENSE.txt.

"""
utils
-----

Utility functions used by the other modules in the mrcfile package.

Functions
---------

* :func:`data_dtype_from_header`: Work out the data :class:`dtype
  <numpy.dtype>` from an MRC header.
* :func:`data_shape_from_header`: Work out the data array shape from an MRC
  header
* :func:`mode_from_dtype`: Convert a :class:`numpy dtype <numpy.dtype>` to an
  MRC mode number.
* :func:`dtype_from_mode`: Convert an MRC mode number to a :class:`numpy dtype
  <numpy.dtype>`.
* :func:`pretty_machine_stamp`: Get a nicely-formatted string from a machine
  stamp.
* :func:`machine_stamp_from_byte_order`: Get a machine stamp from a byte order
  indicator.
* :func:`byte_orders_equal`: Compare two byte order indicators for equal
  endianness.
* :func:`normalise_byte_order`: Convert a byte order indicator to ``<`` or
  ``>``.
* :func:`spacegroup_is_volume_stack`: Identify if a space group number
  represents a volume stack.

"""

from __future__ import annotations

import string
import sys
from dataclasses import dataclass
from typing import Literal

import numpy as np

from .constants import IMAGE_STACK_SPACEGROUP


def data_dtype_from_header(header: np.recarray) -> np.dtype:
    """Return the data dtype indicated by the given header.

    This function calls :func:`dtype_from_mode` to get the basic dtype, and
    then makes sure that the byte order of the new dtype matches the byte order
    of the header's ``mode`` field.

    Args:
        header: An MRC header as a :class:`numpy record array
            <numpy.recarray>`.

    Returns:
        The :class:`numpy dtype <numpy.dtype>` object for the data array
        corresponding to the given header.

    Raises:
        :exc:`ValueError`: If there is no corresponding dtype for the given
            mode.
    """
    mode = header.mode
    return dtype_from_mode(mode).newbyteorder(mode.dtype.byteorder)


def data_shape_from_header(
    header: np.recarray,
) -> tuple[int, int] | tuple[int, int, int] | tuple[int, int, int, int]:
    """Return the data shape indicated by the given header.

    Args:
        header: An MRC header as a :class:`numpy record array
            <numpy.recarray>`.

    Returns:
        The shape tuple for the data array corresponding to the given header.
    """
    nx = int(header.nx)
    ny = int(header.ny)
    nz = int(header.nz)
    mz = int(header.mz)

    shape: tuple[int, int] | tuple[int, int, int] | tuple[int, int, int, int]
    if spacegroup_is_volume_stack(header.ispg):
        shape = (nz // mz, mz, ny, nx)
    elif header.ispg == IMAGE_STACK_SPACEGROUP and nz == 1:
        # Use a 2D array for a single image
        shape = (ny, nx)
    else:
        shape = (nz, ny, nx)

    return shape


_dtype_to_mode = {"f2": 12, "f4": 2, "i1": 0, "i2": 1, "u1": 6, "u2": 6, "c8": 4}


def mode_from_dtype(dtype: np.dtype) -> int:
    """Return the MRC mode number corresponding to the given :class:`numpy
    dtype <numpy.dtype>`.

    The conversion is as follows:

    * float16   -> mode 12
    * float32   -> mode 2
    * int8      -> mode 0
    * int16     -> mode 1
    * uint8     -> mode 6 (data will be widened to 16 bits in the file)
    * uint16    -> mode 6
    * complex64 -> mode 4

    Note that there is no numpy dtype which corresponds to MRC mode 3.

    Args:
        dtype: A :class:`numpy dtype <numpy.dtype>` object.

    Returns:
        The MRC mode number.

    Raises:
        :exc:`ValueError`: If there is no corresponding MRC mode for the given
            dtype.
    """
    kind_and_size = dtype.kind + str(dtype.itemsize)
    if kind_and_size in _dtype_to_mode:
        return _dtype_to_mode[kind_and_size]
    raise ValueError(f"dtype '{dtype}' cannot be converted to an MRC file mode")


_mode_to_dtype = {
    0: np.int8,
    1: np.int16,
    2: np.float32,
    4: np.complex64,
    6: np.uint16,
    12: np.float16,
}


def dtype_from_mode(mode: int) -> np.dtype:
    """Return the :class:`numpy dtype <numpy.dtype>` corresponding to the given
    MRC mode number.

    The mode parameter may be given as a Python scalar, numpy scalar or
    single-item numpy array.

    The conversion is as follows:

    * mode 0 -> int8
    * mode 1 -> int16
    * mode 2 -> float32
    * mode 4 -> complex64
    * mode 6 -> uint16
    * mode 12 -> float16

    Note that modes 3 and 101 are not supported as there is no matching numpy dtype.

    Args:
        mode: The MRC mode number. This may be given as any type which can be
            converted to an int, for example a Python scalar (``int`` or
            ``float``), a numpy scalar or a single-item numpy array.

    Returns:
        The :class:`numpy dtype <numpy.dtype>` object corresponding to the
        given mode.

    Raises:
        :exc:`ValueError`: If there is no corresponding dtype for the given
            mode, or if ``mode`` is an array and does not contain exactly one
            item.
    """
    if isinstance(mode, np.ndarray):
        if mode.size != 1:
            raise ValueError("Mode array should contain exactly one item")
        mode = mode.item()
    if mode in _mode_to_dtype:
        return np.dtype(_mode_to_dtype[mode])
    else:
        raise ValueError(f"Unrecognised mode '{mode}'")


def pretty_machine_stamp(machst: bytes) -> str:
    """Return a human-readable hex string for a machine stamp."""
    return " ".join(f"0x{byte:02x}" for byte in machst)


def byte_order_from_machine_stamp(machst: bytes) -> Literal["<", ">"]:
    """Return the byte order corresponding to the given machine stamp.

    Args:
        machst: The machine stamp, as a :class:`bytearray` or a :class:`numpy
            array <numpy.ndarray>` of bytes.

    Returns:
        ``<`` if the machine stamp represents little-endian data, or ``>`` if
        it represents big-endian.

    Raises:
        :exc:`ValueError`: If the machine stamp is invalid.
    """
    if machst[0] == 0x44 and machst[1] in (0x44, 0x41):
        return "<"
    elif machst[0] == 0x11 and machst[1] == 0x11:
        return ">"
    else:
        pretty_bytes = pretty_machine_stamp(machst)
        raise ValueError("Unrecognised machine stamp: " + pretty_bytes)


_byte_order_to_machine_stamp = {
    "<": bytearray((0x44, 0x44, 0, 0)),
    ">": bytearray((0x11, 0x11, 0, 0)),
}


def machine_stamp_from_byte_order(byte_order: str = "=") -> bytearray:
    """Return the machine stamp corresponding to the given byte order
    indicator.

    Args:
        byte_order: The byte order indicator: one of ``=``, ``<`` or ``>``, as
            defined and used by numpy dtype objects.

    Returns:
        The machine stamp which corresponds to the given byte order, as a
        :class:`bytearray`. This will be either ``(0x44, 0x44, 0, 0)`` for
        little-endian or ``(0x11, 0x11, 0, 0)`` for big-endian. If the given
        byte order indicator is ``=``, the native byte order is used.

    Raises:
        :exc:`ValueError`: If the byte order indicator is unrecognised.
    """
    # If byte order is '=', replace it with the system-native order
    byte_order = normalise_byte_order(byte_order)
    return _byte_order_to_machine_stamp[byte_order]


def byte_orders_equal(a: str, b: str) -> bool:
    """Work out if the byte order indicators represent the same endianness.

    Args:
        a: The first byte order indicator: one of ``=``, ``<`` or ``>``, as
            defined and used by :class:`numpy dtype <numpy.dtype>` objects.
        b: The second byte order indicator.

    Returns:
        :data:`True` if the byte order indicators represent the same
        endianness.

    Raises:
        :exc:`ValueError`: If the byte order indicator is not recognised.
    """
    return normalise_byte_order(a) == normalise_byte_order(b)


def normalise_byte_order(byte_order: str) -> Literal["<", ">"]:
    """Convert a numpy byte order indicator to one of ``<`` or ``>``.

    Args:
        byte_order: One of ``=``, ``<`` or ``>``.

    Returns:
        ``<`` if the byte order indicator represents little-endian data, or
        ``>`` if it represents big-endian. Therefore on a little-endian
        machine, ``=`` will be converted to ``<``, but on a big-endian machine
        it will be converted to ``>``.

    Raises:
        :exc:`ValueError`: If ``byte_order`` is not one of ``=``, ``<`` or
            ``>``.
    """
    if byte_order == "<":
        return "<"
    elif byte_order == ">":
        return ">"
    elif byte_order == "=":
        return "<" if sys.byteorder == "little" else ">"
    else:
        raise ValueError(f"Unrecognised byte order indicator '{byte_order}'")


class ByteOrderAmbiguityError(ValueError):
    """Raised when both byte orders are plausible for an MRC header."""


class ByteOrderInconsistencyError(ValueError):
    """Raised when no plausible byte order agrees with the file boundary."""


@dataclass(frozen=True)
class ByteOrderCandidate:
    """Details of one possible interpretation of an MRC header."""

    byte_order: Literal["<", ">"]
    mode: int | None
    nsymbt: int | None
    shape: tuple[int, ...] | None
    expected_size: int | None
    fields_valid: bool
    size_fits: bool
    exact_size: bool
    problems: tuple[str, ...]


@dataclass(frozen=True)
class ByteOrderDiagnosis:
    """The result of interpreting an MRC header in both byte orders."""

    byte_order: Literal["<", ">"] | None
    status: Literal["certain", "ambiguous", "inconsistent", "invalid"]
    reason: str
    file_size: int | None
    machine_stamp_byte_order: Literal["<", ">"] | None
    candidates: tuple[ByteOrderCandidate, ...]

    @property
    def selected_candidate(self) -> ByteOrderCandidate | None:
        """Return the candidate selected by the diagnosis, if there is one."""
        if self.byte_order is None:
            return None
        for candidate in self.candidates:
            if candidate.byte_order == self.byte_order:
                return candidate
        return None


_VALID_MODES = (0, 1, 2, 4, 6, 12)


def _header_shape(header: np.recarray, nx: int, ny: int, nz: int, mx: int, mz: int) -> tuple[int, ...]:
    """Return the array shape implied by a header without allocating data."""
    if spacegroup_is_volume_stack(int(header.ispg)) and mx > 0 and nz % mz == 0:
        return (nz // mz, mz, ny, nx)
    if int(header.ispg) == IMAGE_STACK_SPACEGROUP and nz == 1:
        return (ny, nx)
    return (nz, ny, nx)


def _candidate_from_header(
    header_bytes: bytes | bytearray, byte_order: Literal["<", ">"], file_size: int | None
) -> ByteOrderCandidate:
    """Evaluate one candidate endianness for an MRC header."""
    from .dtypes import HEADER_DTYPE  # avoid a circular import at module load time

    header = (
        np.frombuffer(header_bytes, dtype=HEADER_DTYPE.newbyteorder(byte_order))
        .reshape(())
        .view(np.recarray)
    )
    problems: list[str] = []
    mode: int | None = None
    nsymbt: int | None = None
    shape: tuple[int, ...] | None = None
    expected_size: int | None = None

    try:
        mode = int(header.mode)
        dtype_from_mode(mode)
    except (TypeError, ValueError):
        problems.append(f"unsupported mode {int(header.mode)}" if header.mode is not None else "missing mode")

    nx = int(header.nx)
    ny = int(header.ny)
    nz = int(header.nz)
    mx = int(header.mx)
    my = int(header.my)
    mz = int(header.mz)
    if nx <= 0 or ny <= 0 or nz <= 0:
        problems.append(f"non-positive dimensions {nx} x {ny} x {nz}")

    nsymbt = int(header.nsymbt)
    if nsymbt < 0:
        problems.append(f"negative extended-header size {nsymbt}")
    if file_size is not None and nsymbt > file_size:
        problems.append(
            f"extended-header size {nsymbt} exceeds file size {file_size}"
        )
    if file_size is None and nsymbt > np.iinfo(np.int32).max:
        problems.append(f"implausible extended-header size {nsymbt}")

    # These fields are useful corroborating evidence when present, but old
    # exporters sometimes leave them unset.  Do not reject a layout solely
    # because one of them is unusual.
    if int(header.nlabl) < 0 or int(header.nlabl) > 10:
        problems.append(f"implausible label count {int(header.nlabl)}")
    if int(header.ispg) < 0 or int(header.ispg) > 630:
        problems.append(f"implausible space group {int(header.ispg)}")

    fields_valid = mode is not None and nx > 0 and ny > 0 and nz > 0 and nsymbt >= 0
    if file_size is not None and nsymbt > file_size:
        fields_valid = False
    if file_size is None and nsymbt > np.iinfo(np.int32).max:
        fields_valid = False

    if mode is not None and nx > 0 and ny > 0 and nz > 0:
        shape = _header_shape(header, nx, ny, nz, mx, mz)
        try:
            item_size = dtype_from_mode(mode).itemsize
            voxel_count = 1
            for axis_length in shape:
                voxel_count *= axis_length
            expected_size = 1024 + nsymbt + voxel_count * item_size
        except (ValueError, TypeError):
            expected_size = None

    size_fits = (
        file_size is None
        or (expected_size is not None and 1024 + nsymbt <= file_size and expected_size <= file_size)
    )
    exact_size = file_size is not None and expected_size is not None and expected_size == file_size

    return ByteOrderCandidate(
        byte_order=byte_order,
        mode=mode,
        nsymbt=nsymbt,
        shape=shape,
        expected_size=expected_size,
        fields_valid=fields_valid,
        size_fits=size_fits,
        exact_size=exact_size,
        problems=tuple(problems),
    )


def _describe_candidate(candidate: ByteOrderCandidate) -> str:
    """Return a compact human-readable description of a candidate layout."""
    if candidate.shape is None:
        dimensions = "unknown dimensions"
    else:
        dims = candidate.shape
        nx = dims[-1]
        ny = dims[-2] if len(dims) >= 2 else 1
        nz = dims[-3] if len(dims) >= 3 else 1
        dimensions = f"{nx} x {ny} x {nz} (nx={nx}, ny={ny}, nz={nz})"
    if candidate.expected_size is None:
        size = "unknown expected size"
    else:
        size = f"expected {candidate.expected_size} bytes"
    order_name = "little-endian" if candidate.byte_order == "<" else "big-endian"
    return f"{order_name} ({candidate.byte_order}): {dimensions}, {size}"


def _choose_candidate(
    candidates: list[ByteOrderCandidate],
    file_size: int | None,
    machine_stamp_byte_order: Literal["<", ">"] | None,
) -> tuple[ByteOrderCandidate | None, Literal["certain", "ambiguous", "inconsistent", "invalid"], str, str]:
    """Select a byte order from candidate evidence.

    Returns a 4-tuple of (candidate, status, reason, diagnostic kind).
    """
    valid = [candidate for candidate in candidates if candidate.fields_valid]
    fitting = [candidate for candidate in valid if candidate.size_fits]

    if len(fitting) == 1:
        chosen = fitting[0]
        return chosen, "certain", _describe_candidate(chosen), "certain"

    if len(fitting) > 1:
        exact = [candidate for candidate in fitting if candidate.exact_size]
        if len(exact) == 1:
            chosen = exact[0]
            return (
                chosen,
                "certain",
                _describe_candidate(chosen) + "; its expected size exactly matches the file",
                "certain",
            )
        descriptions = "; ".join(_describe_candidate(candidate) for candidate in fitting)
        reason = f"Ambiguous byte order: both interpretations fit the file ({descriptions})"
        if machine_stamp_byte_order is not None:
            reason += (
                "; machine stamp suggests "
                + ("little-endian" if machine_stamp_byte_order == "<" else "big-endian")
            )
        return None, "ambiguous", reason, "ambiguous"

    if len(valid) == 1:
        chosen = valid[0]
        reason = _describe_candidate(chosen)
        if file_size is not None:
            reason += f"; file size is {file_size} bytes"
        return chosen, "certain", reason, "uncertain_size"

    if len(valid) > 1:
        descriptions = "; ".join(_describe_candidate(candidate) for candidate in valid)
        reason = (
            "Inconsistent byte order: neither interpretation fits the file boundary"
            f" (file size {file_size} bytes; {descriptions})"
        )
        return None, "inconsistent", reason, "inconsistent"

    reason = "No plausible MRC header layout was found in either byte order"
    return None, "invalid", reason, "invalid"


def diagnose_byte_order(
    header_bytes: bytes | bytearray,
    file_size: int | None = None,
) -> ByteOrderDiagnosis:
    """Diagnose the byte order of an MRC header from header and boundary evidence.

    The MRC machine stamp is not sufficient on its own: old exporters sometimes
    write a stamp that disagrees with the body, and 8-bit files whose ``mode`` is
    0 look valid in either byte order.  This function therefore evaluates the
    header under both byte orders and uses the declared dimensions, data type,
    extended-header size and the actual file size to decide which interpretation
    is possible.

    The header must be at least 1024 bytes long.  No file data is read here.

    Args:
        header_bytes: The raw 1024-byte MRC header.
        file_size: The actual size of the file in bytes, if known.

    Returns:
        A :class:`ByteOrderDiagnosis` describing the selected byte order and
        the evidence for it.  ``diagnosis.byte_order`` is :data:`None` when the
        evidence is ambiguous, inconsistent or invalid.

    Raises:
        :exc:`ValueError`: If ``header_bytes`` is shorter than 1024 bytes.
    """
    if len(header_bytes) < 1024:
        raise ValueError("Couldn't read enough bytes for MRC header")

    try:
        machine_stamp_byte_order = byte_order_from_machine_stamp(
            header_bytes[212:216]
        )
    except (IndexError, TypeError, ValueError):
        machine_stamp_byte_order = None

    candidates = [
        _candidate_from_header(header_bytes, byte_order, file_size)
        for byte_order in ("<", ">")
    ]
    candidate, status, reason, kind = _choose_candidate(
        candidates, file_size, machine_stamp_byte_order
    )

    if machine_stamp_byte_order is None:
        pretty = pretty_machine_stamp(header_bytes[212:216])
        reason = f"Unrecognised machine stamp: {pretty}; {reason}"
    elif candidate is not None and candidate.byte_order != machine_stamp_byte_order:
        stamp_name = "little-endian" if machine_stamp_byte_order == "<" else "big-endian"
        chosen_name = "little-endian" if candidate.byte_order == "<" else "big-endian"
        reason += (
            f"; machine stamp indicates {stamp_name}, but header and file-size"
            f" evidence select {chosen_name}"
        )
    elif candidate is not None:
        stamp_name = "little-endian" if machine_stamp_byte_order == "<" else "big-endian"
        reason += f"; agrees with the {stamp_name} machine stamp"

    return ByteOrderDiagnosis(
        byte_order=candidate.byte_order if candidate is not None else None,
        status=status,
        reason=reason,
        file_size=file_size,
        machine_stamp_byte_order=machine_stamp_byte_order,
        candidates=tuple(candidates),
    )


def spacegroup_is_volume_stack(ispg: int) -> bool:
    """Identify if the given space group number represents a volume stack.

    Args:
        ispg: The space group number, as an integer, numpy scalar or single-
            element numpy array.

    Returns:
        :data:`True` if the space group number is in the range 401--630.
    """
    return 401 <= ispg <= 630


printable_chars = " " + string.ascii_letters + string.digits + string.punctuation


def is_printable_ascii(string_: str) -> bool:
    """Check if a string is entirely composed of printable ASCII characters."""
    return str.isprintable(string_) and str.isascii(string_)


def printable_string_from_bytes(bytes_: bytes) -> str:
    """Convert bytes into a printable ASCII string.

    Non-printable characters are removed.
    """
    string_ = bytes.decode(bytes_, encoding="ascii", errors="ignore")
    if not is_printable_ascii(string_):
        string_ = "".join([s for s in string_ if is_printable_ascii(s)])
    return string_
