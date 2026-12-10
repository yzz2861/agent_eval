"""
I/O for the STL format, cf.
<https://en.wikipedia.org/wiki/STL_(file_format)>.
"""

from __future__ import annotations

import os
import struct
from dataclasses import dataclass, fields

import numpy as np

from ..__about__ import __version__
from .._common import warn
from .._exceptions import CorruptionError, ReadError
from .._files import open_file
from .._helpers import register_format
from .._mesh import CellBlock, Mesh


_HEADER_SIZE = 80
_COUNT_SIZE = 4
_DATA_OFFSET = _HEADER_SIZE + _COUNT_SIZE
_RECORD_SIZE = 50
_PARTIAL_GEOMETRY_SIZE = 48
_PREFIX_PROBE_SIZE = 512
_SUFFIX_PROBE_SIZE = 64

# Public layout constants; useful when checking records by physical position.
HEADER_SIZE = _HEADER_SIZE
DATA_OFFSET = _DATA_OFFSET
RECORD_SIZE = _RECORD_SIZE
BINARY_RECORD_SIZE = _RECORD_SIZE

_BINARY_RECORD_DTYPE = np.dtype(
    [("normal", "<f4", (3,)), ("facet", "<f4", (3, 3)), ("attr count", "<i2")]
)
_PARTIAL_RECORD_DTYPE = np.dtype(
    [("normal", "<f4", (3,)), ("facet", "<f4", (3, 3))]
)


@dataclass(frozen=True)
class StlInfo:
    """The result of a bounded STL format probe.

    Only the file size and small byte ranges at the beginning and end of the
    file are inspected.  ``corruption_offset`` is a physical byte offset and
    ``corrupt_record`` is a zero-based physical record index.
    """

    format: str
    file_size: int
    header: bytes = b""
    triangle_count: int | None = None
    expected_size: int | None = None
    data_offset: int = _DATA_OFFSET
    record_size: int = _RECORD_SIZE
    complete_records: int | None = None
    remainder: int = 0
    trailing_bytes: int = 0
    truncated: bool = False
    truncated_bytes: int = 0
    corrupt_record: int | None = None
    corruption_offset: int | None = None
    status: str = "ok"

    @property
    def kind(self) -> str:
        return self.format

    @property
    def format_name(self) -> str:
        return self.format

    @property
    def num_triangles(self) -> int | None:
        return self.triangle_count

    @property
    def declared_records(self) -> int | None:
        return self.triangle_count

    @property
    def available_records(self) -> int | None:
        return self.complete_records

    @property
    def record_index(self) -> int | None:
        return self.corrupt_record

    @property
    def corrupt_record_index(self) -> int | None:
        return self.corrupt_record

    @property
    def record_number(self) -> int | None:
        """One-based number of the corrupt record, for human reports."""
        return None if self.corrupt_record is None else self.corrupt_record + 1

    @property
    def offset(self) -> int | None:
        return self.corruption_offset

    @property
    def corruption_position(self) -> int | None:
        return self.corruption_offset

    @property
    def corruption(self) -> int | None:
        return self.corruption_offset

    @property
    def damaged_record(self) -> int | None:
        return self.corrupt_record

    @property
    def damaged_offset(self) -> int | None:
        return self.corruption_offset

    @property
    def physical_record(self) -> int | None:
        return self.corrupt_record

    @property
    def physical_record_index(self) -> int | None:
        return self.corrupt_record

    @property
    def physical_offset(self) -> int | None:
        return self.corruption_offset

    @property
    def record_count(self) -> int | None:
        return self.triangle_count

    @property
    def truncated_offset(self) -> int:
        return self.file_size

    @property
    def missing_offset(self) -> int:
        return self.file_size

    @property
    def truncated_at(self) -> int:
        return self.file_size

    @property
    def end_offset(self) -> int:
        return self.file_size

    def record_offset(self, index: int) -> int:
        return self.data_offset + index * self.record_size

    def keys(self):
        return (
            "format",
            "kind",
            "format_name",
            "file_size",
            "header",
            "triangle_count",
            "num_triangles",
            "expected_size",
            "data_offset",
            "record_size",
            "complete_records",
            "available_records",
            "remainder",
            "trailing_bytes",
            "truncated",
            "truncated_bytes",
            "corrupt_record",
            "record_index",
            "corrupt_record_index",
            "record_number",
            "corruption_offset",
            "offset",
            "corruption_position",
            "corruption",
            "damaged_record",
            "damaged_offset",
            "physical_record",
            "physical_record_index",
            "physical_offset",
            "record_count",
            "truncated_offset",
            "missing_offset",
            "truncated_at",
            "end_offset",
            "status",
        )

    def __getitem__(self, key):
        try:
            return getattr(self, key)
        except AttributeError:
            raise KeyError(key) from None

    def get(self, key, default=None):
        try:
            return self[key]
        except KeyError:
            return default

    def __iter__(self):
        # Convenient for ``fmt, offset = probe(...)``; dict(info) uses keys().
        return iter((self.format, self.corruption_offset))

    def __eq__(self, other):
        if isinstance(other, str):
            return self.format == other
        if isinstance(other, StlInfo):
            return all(
                getattr(self, f.name) == getattr(other, f.name) for f in fields(self)
            )
        return NotImplemented

    def as_dict(self):
        return {key: self[key] for key in self.keys()}


class StlFormat(str):
    """A string subclass carrying the full probe result as attributes."""

    def __new__(cls, value: str, **info):
        obj = super().__new__(cls, value)
        info = {"format": value, "kind": value, "format_name": value, **info}
        obj._info = info
        obj.value = value
        for key, item in info.items():
            setattr(obj, key, item)
        return obj

    def keys(self):
        return self._info.keys()

    def __getitem__(self, key):
        if isinstance(key, str):
            try:
                return self._info[key]
            except KeyError:
                raise KeyError(key) from None
        return super().__getitem__(key)

    def get(self, key, default=None):
        return self._info.get(key, default)

    def as_dict(self):
        return dict(self._info)


def _starts_with_solid(prefix: bytes) -> bool:
    stripped = prefix.lstrip(b"\xef\xbb\xbf \t\r\n")
    return stripped[:5].lower() == b"solid"


def _has_ascii_markers(prefix: bytes, suffix: bytes) -> bool:
    blob = (prefix + suffix).lower()
    return (b"facet" in blob and b"vertex" in blob) or b"endsolid" in blob


def _classify(size: int, prefix: bytes, suffix: bytes) -> StlInfo:
    header = prefix[:_HEADER_SIZE]
    starts_solid = _starts_with_solid(prefix)

    triangle_count = None
    expected_size = None
    if len(prefix) >= _DATA_OFFSET:
        triangle_count = struct.unpack_from("<I", prefix, _HEADER_SIZE)[0]
        expected_size = _DATA_OFFSET + triangle_count * _RECORD_SIZE

    if triangle_count is not None:
        if expected_size == size:
            return StlInfo(
                format="binary",
                file_size=size,
                header=header,
                triangle_count=triangle_count,
                expected_size=expected_size,
                complete_records=triangle_count,
            )

        # ASCII files have arbitrary bytes at offset 80.  If they carry clear
        # text markers and are not just a binary record short, the count is an
        # accident of the text, not a declared triangle count.
        short_tail = 0 < expected_size - size < _RECORD_SIZE
        if starts_solid and not short_tail and _has_ascii_markers(prefix, suffix):
            return StlInfo(format="ascii", file_size=size, header=header)

        if size > expected_size:
            trailing = size - expected_size
            return StlInfo(
                format="binary",
                file_size=size,
                header=header,
                triangle_count=triangle_count,
                expected_size=expected_size,
                complete_records=triangle_count,
                trailing_bytes=trailing,
                corrupt_record=triangle_count,
                corruption_offset=expected_size,
                status="extra-tail",
            )

        missing = expected_size - size
        payload_size = max(0, size - _DATA_OFFSET)
        complete_records = payload_size // _RECORD_SIZE
        remainder = payload_size % _RECORD_SIZE
        corruption_offset = _DATA_OFFSET + complete_records * _RECORD_SIZE
        return StlInfo(
            format="binary",
            file_size=size,
            header=header,
            triangle_count=triangle_count,
            expected_size=expected_size,
            complete_records=complete_records,
            remainder=remainder,
            truncated=True,
            truncated_bytes=missing,
            corrupt_record=complete_records,
            corruption_offset=corruption_offset,
            status="truncated",
        )

    # Too short to contain the binary count.  Only accept ASCII when it really
    # looks like text; everything else is better reported as damaged binary
    # than decoded as UTF-8 float noise.
    if starts_solid or _has_ascii_markers(prefix, suffix) or size == 0:
        return StlInfo(format="ascii", file_size=size, header=header)

    return StlInfo(
        format="binary",
        file_size=size,
        header=header,
        complete_records=0,
        remainder=max(0, size),
        truncated=True,
        truncated_bytes=max(0, _DATA_OFFSET - size),
        corrupt_record=0,
        corruption_offset=0,
        status="truncated-header",
    )


def probe(filename) -> StlInfo:
    """Determine the STL flavour without reading the whole payload.

    The probe examines the file size plus at most 512 bytes from the front and
    64 bytes from the back.  Both healthy and truncated binary files are
    reported as ``"binary"`` together with their physical damage position.
    """
    with open_file(filename, "rb") as f:
        f.seek(0, os.SEEK_END)
        size = f.tell()
        f.seek(0)
        prefix = f.read(min(size, _PREFIX_PROBE_SIZE))
        if size > len(prefix):
            f.seek(max(0, size - _SUFFIX_PROBE_SIZE))
            suffix = f.read(_SUFFIX_PROBE_SIZE)
        else:
            suffix = prefix[-_SUFFIX_PROBE_SIZE:]
        f.seek(0)
    return _classify(size, prefix, suffix)


def _format_reply(info: StlInfo) -> StlFormat:
    return StlFormat(info.format, **info.as_dict())


def detect_format(filename) -> StlFormat:
    """Return ``"ascii"`` or ``"binary"``, with probe details attached."""
    return _format_reply(probe(filename))


def _option_enabled(kwargs, *names) -> bool:
    return any(bool(kwargs.pop(name)) for name in names if name in kwargs)


def _apply_truncation_policy(strict, allow_truncated, include_partial, kwargs):
    value = kwargs.pop("truncated", None)
    for key in ("on_truncated", "truncation", "truncation_policy", "policy"):
        if key in kwargs:
            value = kwargs.pop(key)
    if isinstance(value, str):
        mode = value.lower().replace("-", "_").replace(" ", "_")
        if mode in {"error", "raise", "strict", "fail"}:
            strict = True
            allow_truncated = False
        elif mode in {"complete", "complete_only", "records", "drop", "drop_incomplete"}:
            allow_truncated = True
            include_partial = False
        elif mode in {"geometry", "partial", "repair", "recover", "allow", "lenient"}:
            allow_truncated = True
            include_partial = True
        elif value:
            allow_truncated = True
    elif value:
        allow_truncated = True
    return strict, allow_truncated, include_partial


def read(
    filename,
    *,
    strict: bool = True,
    allow_truncated: bool = False,
    include_partial: bool | None = None,
    binary: bool | None = None,
    return_info: bool = False,
    **kwargs,
):
    """Read an STL file.

    A binary file which is missing only the last two bytes of a record is
    identified as binary, not as UTF-8 text.  By default it raises
    :class:`CorruptionError` with ``format``, ``offset`` and ``record_index``
    attributes.  Pass ``allow_truncated=True`` to read the faces whose normal
    and vertices survived (for a two-byte short tail this is the final face;
    only its attribute count is missing).  Use ``complete_only=True`` to keep
    just whole 50-byte records.  Original physical record numbers are retained
    either way.
    """
    if "strict" in kwargs:
        strict = bool(kwargs.pop("strict"))
    if "return_info" in kwargs:
        return_info = bool(kwargs.pop("return_info"))
    if "with_info" in kwargs:
        return_info = bool(kwargs.pop("with_info"))
    complete_only = _option_enabled(kwargs, "complete_only")
    partial_option = _option_enabled(kwargs, "partial", "allow_partial")
    if partial_option:
        include_partial = True
    if complete_only:
        include_partial = False
    strict, allow_truncated, include_partial = _apply_truncation_policy(
        strict, allow_truncated, include_partial, kwargs
    )
    allow_truncated = allow_truncated or partial_option or _option_enabled(
        kwargs,
        "recover",
        "tolerant",
        "lenient",
        "ignore_truncated",
        "drop_incomplete",
    )
    if "mode" in kwargs:
        mode = str(kwargs.pop("mode")).lower().replace("-", "_")
        if mode in {"truncated", "truncate", "recover", "lenient", "complete"}:
            allow_truncated = True
        elif mode in {"strict", "error", "fail", "full"}:
            strict = True

    info = probe(filename)
    if binary is not None:
        info = StlInfo(
            format="binary" if binary else "ascii",
            file_size=info.file_size,
            header=info.header,
            triangle_count=info.triangle_count if binary else None,
            expected_size=info.expected_size if binary else None,
            complete_records=info.complete_records if binary else None,
            remainder=info.remainder if binary else 0,
            truncated=info.truncated if binary else False,
            truncated_bytes=info.truncated_bytes if binary else 0,
            corrupt_record=info.corrupt_record if binary else None,
            corruption_offset=info.corruption_offset if binary else None,
            status=info.status if binary else "ok",
        )

    with open_file(filename, "rb") as f:
        if info.format == "ascii":
            mesh = _read_ascii(f)
        else:
            mesh = _read_binary(
                f,
                info=info,
                strict=strict,
                allow_truncated=allow_truncated,
                include_partial=include_partial,
            )
    return (mesh, info) if return_info else mesh


def read_ascii(filename):
    """Read the ASCII STL entry point explicitly."""
    with open_file(filename, "rb") as f:
        return _read_ascii(f)


def read_binary(
    filename,
    num_triangles: int | None = None,
    *,
    strict: bool = False,
    allow_truncated: bool = False,
    include_partial: bool | None = None,
    **kwargs,
):
    """Read the binary STL entry point explicitly."""
    if "strict" in kwargs:
        strict = bool(kwargs.pop("strict"))
    if num_triangles is None:
        for key in ("record_count", "triangle_count", "count"):
            if key in kwargs:
                num_triangles = int(kwargs.pop(key))
                break
    complete_only = _option_enabled(kwargs, "complete_only")
    partial_option = _option_enabled(kwargs, "partial", "allow_partial")
    if partial_option:
        include_partial = True
    if complete_only:
        include_partial = False
    strict, allow_truncated, include_partial = _apply_truncation_policy(
        strict, allow_truncated, include_partial, kwargs
    )
    allow_truncated = allow_truncated or partial_option or _option_enabled(
        kwargs, "recover", "tolerant", "lenient"
    )

    info = probe(filename)
    with open_file(filename, "rb") as f:
        return _read_binary(
            f,
            num_triangles=num_triangles,
            info=info,
            strict=strict,
            allow_truncated=allow_truncated,
            include_partial=include_partial,
        )


def read_with_info(filename, **kwargs):
    """Read a file and return ``(mesh, StlInfo)``."""
    info = probe(filename)
    mesh = read(filename, **kwargs)
    return mesh, info


def read_complete(filename, **kwargs):
    """Read all physically complete binary records from a short-tailed file."""
    kwargs["allow_truncated"] = True
    return read(filename, **kwargs)


def read_truncated(filename, **kwargs):
    """Explicit alias for recovering complete records from a damaged file."""
    kwargs["allow_truncated"] = True
    return read(filename, **kwargs)


# np.loadtxt is super slow
# Code adapted from <https://stackoverflow.com/a/8964779/353337>.
def iter_loadtxt(
    infile,
    skiprows: int = 0,
    comments: str | tuple[str, ...] = "#",
    dtype=float,
    usecols: tuple[int] | None = None,
):
    def iter_func():
        items = None
        line_offsets = []
        try:
            for _ in range(skiprows):
                infile.readline()
        except StopIteration:
            raise ReadError("EOF Skipped too many rows")

        while True:
            offset = infile.tell()
            line = infile.readline()
            if not line:
                break
            decoded = line.decode().strip()
            if not decoded:
                continue
            if decoded.lower().startswith(comments) or decoded.startswith(("#", ";")):
                continue
            # remove all text
            items = decoded.split()[-3:]
            if len(items) < 3:
                continue
            usecols_ = range(len(items)) if usecols is None else usecols
            for idx in usecols_:
                yield dtype(items[idx])
            line_offsets.append(offset)

        if items is None:
            iter_loadtxt.rowlength = 3
        else:
            iter_loadtxt.rowlength = len(items) if usecols is None else len(usecols)
        iter_loadtxt.line_offsets = line_offsets

    data = np.fromiter(iter_func(), dtype=dtype)
    return data.reshape((-1, iter_loadtxt.rowlength))


def _read_ascii(f):
    # The file has the form
    # ```
    # solid foo
    #   facet normal 0.455194 -0.187301 -0.870469
    #    outer loop
    #     vertex 266.36 234.594 14.6145
    #     vertex 268.582 234.968 15.6956
    #     vertex 267.689 232.646 15.7283
    #    endloop
    #   endfacet
    #   # [...] more facets [...]
    # endsolid
    # ```
    # In the interest of speed, don't verify the format and instead just skip the text.

    data = iter_loadtxt(
        f,
        comments=(
            "#",
            "solid",
            "outer loop",
            "endloop",
            "endfacet",
            "endsolid",
        ),
    )
    line_offsets = np.asarray(getattr(iter_loadtxt, "line_offsets", []), dtype=np.int64)

    if data.shape[0] % 4 != 0:
        raise ReadError(
            "STL ASCII facet data is incomplete: expected groups of four rows "
            f"(normal plus three vertices), found {data.shape[0]} numeric rows."
        )

    # split off the facet normals
    facet_rows = np.zeros(len(data), dtype=bool)
    facet_rows[0::4] = True
    facet_normals = data[facet_rows]
    data = data[~facet_rows]

    if data.shape[0] == 0:
        points = []
        cells = []
        cell_data = {}
    else:
        facets = np.split(data, data.shape[0] // 3)
        record_indices = np.arange(len(facets), dtype=np.int64)
        if line_offsets.shape[0] == len(facet_rows):
            facet_offsets = line_offsets[facet_rows]
        else:
            facet_offsets = None
        return _mesh_from_facets(
            facets,
            facet_normals,
            record_indices,
            facet_offsets,
            StlInfo(format="ascii", file_size=_stream_size(f)),
        )

    info = StlInfo(format="ascii", file_size=_stream_size(f))
    return _mesh_from_facets(
        [], facet_normals, np.array([], dtype=np.int64), None, info
    )


def _stream_size(f) -> int:
    try:
        position = f.tell()
        f.seek(0, os.SEEK_END)
        size = f.tell()
        f.seek(position)
        return size
    except (AttributeError, OSError):
        return 0


def data_from_facets(facets):
    # Now, all facets contain the point coordinate. Try to identify individual points
    # and build the data arrays.
    if len(facets) == 0:
        points = np.empty((0, 3), dtype=float)
        cells = []
    else:
        pts = np.concatenate(facets)
        # TODO equip `unique()` with a tolerance
        # Use return_index so we can use sort on `idx` such that the order is
        # preserved; see <https://stackoverflow.com/a/15637512/353337>.
        _, idx, inv = np.unique(pts, axis=0, return_index=True, return_inverse=True)
        k = np.argsort(idx)
        points = pts[idx[k]]
        inv_k = np.argsort(k)
        cells = [CellBlock("triangle", inv_k[inv].reshape(-1, 3))]
    return points, cells


def _mesh_from_facets(
    facets,
    facet_normals,
    record_indices,
    byte_offsets,
    info: StlInfo,
    record_complete=None,
    record_sizes=None,
):
    points, cells = data_from_facets(facets)
    cell_data = {}
    if len(cells):
        if facet_normals is not None:
            cell_data["facet_normals"] = [np.asarray(facet_normals)]
        record_indices = np.asarray(record_indices, dtype=np.int64)
        cell_data["stl_record_index"] = [record_indices]
        cell_data["record_index"] = [record_indices]
        if byte_offsets is not None:
            byte_offsets = np.asarray(byte_offsets, dtype=np.int64)
            cell_data["stl_byte_offset"] = [byte_offsets]
            cell_data["record_byte_offset"] = [byte_offsets]
        else:
            byte_offsets = None
        if record_complete is not None:
            record_complete = np.asarray(record_complete, dtype=bool)
            cell_data["stl_record_complete"] = [record_complete]
            cell_data["record_complete"] = [record_complete]
        else:
            record_complete = None
        if record_sizes is not None:
            record_sizes = np.asarray(record_sizes, dtype=np.int64)
            cell_data["stl_record_size"] = [record_sizes]
        else:
            record_sizes = None

    mesh = Mesh(points, cells, cell_data=cell_data)
    _attach_info(mesh, info)
    mesh.record_index = record_indices
    mesh.stl_record_index = record_indices
    mesh.record_offsets = byte_offsets
    mesh.stl_byte_offset = byte_offsets
    mesh.record_complete = record_complete
    mesh.stl_record_complete = record_complete
    mesh.record_sizes = record_sizes
    if record_complete is not None:
        mesh.corrupt_records = np.flatnonzero(~record_complete)
    elif info.corrupt_record is not None:
        mesh.corrupt_records = np.asarray([info.corrupt_record], dtype=np.int64)
    else:
        mesh.corrupt_records = np.array([], dtype=np.int64)
    return mesh


def _attach_info(mesh: Mesh, info: StlInfo) -> None:
    mesh.stl_info = info
    mesh.stl_format = info.format
    mesh.format = info.format
    mesh.stl_truncated = info.truncated
    mesh.truncated = info.truncated
    mesh.corrupt_record = info.corrupt_record
    mesh.corruption_offset = info.corruption_offset
    mesh.stl_corrupt_record = info.corrupt_record
    mesh.stl_corruption_offset = info.corruption_offset
    mesh.source_format = info.format
    mesh.source_truncated = info.truncated
    mesh.source_corrupt_record = info.corrupt_record
    mesh.source_corruption_offset = info.corruption_offset

    if mesh.info is None:
        mesh.info = {}
    if isinstance(mesh.info, dict):
        mesh.info["stl"] = info.as_dict()
        mesh.info["stl:format"] = info.format
        mesh.info["stl:record_size"] = info.record_size
        mesh.info["stl:expected_size"] = info.expected_size
        mesh.info["stl:truncated"] = info.truncated
        mesh.info["stl:corrupt_record"] = info.corrupt_record
        mesh.info["stl:corruption_offset"] = info.corruption_offset
        mesh.info["format"] = info.format
        mesh.info["truncated"] = info.truncated
        mesh.info["corrupt_record"] = info.corrupt_record
        mesh.info["corruption_offset"] = info.corruption_offset


def _truncation_error(info: StlInfo) -> CorruptionError:
    record = info.corrupt_record
    message = (
        "STL binary file is truncated: "
        f"record {record} (0-based) at byte offset {info.corruption_offset} "
        f"is incomplete ({info.remainder} of {_RECORD_SIZE} bytes present); "
        f"{info.complete_records} of {info.triangle_count} complete record(s) "
        "are readable. Pass allow_truncated=True to recover the faces whose "
        "normal and vertices are present (complete_only=True keeps whole records)."
    )
    return CorruptionError(
        message,
        format=info.format,
        offset=info.corruption_offset,
        record_index=record,
        record=record,
        record_number=None if record is None else record + 1,
        complete_records=info.complete_records,
        triangle_count=info.triangle_count,
        expected_size=info.expected_size,
        file_size=info.file_size,
        truncated_bytes=info.truncated_bytes,
        remainder=info.remainder,
        status=info.status,
        info=info,
        record_offset=info.corruption_offset,
        file_offset=info.corruption_offset,
        truncated_offset=info.file_size,
        missing_offset=info.file_size,
        end_offset=info.file_size,
    )


def _read_binary(
    f,
    num_triangles: int | None = None,
    *,
    info: StlInfo | None = None,
    strict: bool = True,
    allow_truncated: bool = False,
    include_partial: bool | None = None,
):
    if info is None:
        f.seek(0)
        info = probe(f)

    declared = num_triangles if num_triangles is not None else info.triangle_count
    if declared is None:
        declared = info.complete_records or 0

    if info.truncated and strict and not allow_truncated:
        raise _truncation_error(info)

    complete_records = int(info.complete_records or 0)
    if not info.truncated:
        complete_records = int(declared)
    else:
        # Never try to read beyond what is physically present.
        payload_size = max(0, info.file_size - _DATA_OFFSET)
        complete_records = min(complete_records, payload_size // _RECORD_SIZE)

    f.seek(_DATA_OFFSET)
    out = _read_records(f, complete_records)
    complete_records = len(out)

    normals = out["normal"]
    facets = out["facet"]
    record_indices = np.arange(complete_records, dtype=np.int64)
    record_complete = np.ones(complete_records, dtype=bool)
    record_sizes = np.full(complete_records, _RECORD_SIZE, dtype=np.int64)

    partial_record = False
    if include_partial is None:
        include_partial = (
            info.truncated and info.remainder >= _PARTIAL_GEOMETRY_SIZE
        )
    if (
        info.truncated
        and include_partial
        and info.remainder >= _PARTIAL_GEOMETRY_SIZE
        and complete_records < declared
    ):
        # np.fromfile() may buffer ahead, so do not rely on its stream position.
        f.seek(info.corruption_offset)
        raw = f.read(_PARTIAL_GEOMETRY_SIZE)
        if len(raw) == _PARTIAL_GEOMETRY_SIZE:
            partial = np.frombuffer(raw, dtype=_PARTIAL_RECORD_DTYPE, count=1)
            normals = np.concatenate([normals, partial["normal"]])
            facets = np.concatenate([facets, partial["facet"]])
            record_indices = np.append(record_indices, complete_records)
            record_complete = np.append(record_complete, False)
            record_sizes = np.append(record_sizes, _PARTIAL_GEOMETRY_SIZE)
            partial_record = True

    byte_offsets = _DATA_OFFSET + record_indices * _RECORD_SIZE
    mesh = _mesh_from_facets(
        facets,
        normals,
        record_indices,
        byte_offsets,
        info,
        record_complete,
        record_sizes,
    )
    mesh.stl_partial_record = partial_record
    return mesh


def _read_records(f, count: int):
    if count <= 0:
        return np.empty(0, dtype=_BINARY_RECORD_DTYPE)
    try:
        return np.fromfile(f, count=count, dtype=_BINARY_RECORD_DTYPE)
    except (AttributeError, OSError, TypeError, ValueError):
        raw = f.read(count * _RECORD_SIZE)
        return np.frombuffer(raw, dtype=_BINARY_RECORD_DTYPE, count=count).copy()


def write(filename, mesh, binary=False):
    if "triangle" not in {block.type for block in mesh.cells}:
        warn("STL can only write triangle cells. No triangle cells found.")
    if len(mesh.cells) > 1:
        invalid = {block.type for block in mesh.cells if block.type != "triangle"}
        invalid = ", ".join(invalid)
        warn(f"STL can only write triangle cells. Discarding {invalid}.")

    if mesh.points.shape[1] == 2:
        warn(
            "STL requires 3D points, but 2D points given. Appending 0 third component."
        )
        points = np.column_stack([mesh.points, np.zeros_like(mesh.points[:, 0])])
    else:
        points = mesh.points

    pts = points[mesh.get_cells_type("triangle")]
    if "facet_normals" in mesh.cell_data:
        normals = mesh.get_cell_data("facet_normals", "triangle")
    else:
        normals = np.cross(pts[:, 1] - pts[:, 0], pts[:, 2] - pts[:, 0])
        nrm = np.sqrt(np.einsum("ij,ij->i", normals, normals))
        normals = (normals.T / nrm).T

    fun = _write_binary if binary else _write_ascii
    fun(filename, pts, normals)


def _write_ascii(filename, pts, normals):
    with open_file(filename, "w") as fh:
        fh.write("solid\n")
        for local_pts, normal in zip(pts, normals):
            out = (
                "\n".join(
                    [
                        "facet normal {} {} {}".format(*normal),
                        " outer loop",
                        "  vertex {} {} {}".format(*local_pts[0]),
                        "  vertex {} {} {}".format(*local_pts[1]),
                        "  vertex {} {} {}".format(*local_pts[2]),
                        " endloop",
                        "endfacet",
                    ]
                )
                + "\n"
            )
            fh.write(out)
        fh.write("endsolid\n")


def _write_binary(filename, pts, normals):
    with open_file(filename, "wb") as fh:
        # 80 character header data
        msg = f"This file was generated by meshio v{__version__}."
        msg += (79 - len(msg)) * "X"
        msg += "\n"
        fh.write(msg.encode())

        fh.write(np.array(len(pts)).astype("<u4"))

        dtype = np.dtype(
            [
                ("normal", ("<f4", 3)),
                ("points", ("<f4", (3, 3))),
                ("attr", "<u2"),
            ]
        )
        a = np.empty(len(pts), dtype=dtype)
        a["normal"] = normals
        a["points"] = pts
        a["attr"] = 0
        a.tofile(fh)


register_format("stl", [".stl"], read, {"stl": write})


# Descriptive aliases used by callers that only need the bounded probe.
inspect = probe
inspect_stl = probe
probe_format = detect_format
get_format = detect_format
format_of = detect_format
read_format = detect_format
detect = detect_format
stl_format = detect_format
