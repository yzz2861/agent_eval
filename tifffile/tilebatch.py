"""Independent batch reads for individual TIFF tiles.

The functions in this module resolve tile indices and image rectangles to
specific TileOffsets/TileByteCounts entries, read only those compressed
segments, and return one result per tile.  A damaged tile is reported as a
failed or truncated result instead of stopping later tiles in the same
request.

The result objects also expose tile coordinates, decoded pixels, and several
checksums so that healthy tiles can be compared with a complete source.
"""

from __future__ import annotations

import hashlib
import math
import zlib
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

import numpy

from .tifffile import TiffFile, TiffPage

if TYPE_CHECKING:
    from numpy.typing import NDArray

__all__ = [
    "TILE_EMPTY",
    "TILE_ERROR",
    "TILE_OK",
    "TILE_TRUNCATED",
    "TileBatchReader",
    "TileBatchResult",
    "TileDefectReport",
    "TileQuery",
    "TileQueryGroup",
    "TileReadResult",
    "read_rectangle_tiles",
    "read_tile_batch",
    "read_tile_rectangles",
    "read_tiles",
]

TILE_OK = "ok"
TILE_EMPTY = "empty"
TILE_TRUNCATED = "truncated"
TILE_ERROR = "error"


@dataclass(frozen=True, slots=True)
class TileQuery:
    """One tile-index, tile-grid, pixel-position, or rectangle request."""

    index: int | None = None
    column: int | None = None
    row: int | None = None
    x: int | None = None
    y: int | None = None
    rectangle: tuple[int, int, int, int] | None = None
    bounds: tuple[int, int, int, int] | None = None
    request_id: Any = None


@dataclass(slots=True, eq=False)
class TileDefectReport:
    """Actual missing or unconfirmable extent for one tile."""

    kind: str
    encoded_start: int | None = None
    encoded_end: int | None = None
    declared_bytes: int = 0
    bytes_read: int = 0
    missing_encoded_bytes: int = 0
    recovered_bytes: int | None = None
    recovered_samples: int | None = None
    recovered_rows: tuple[int, int] | None = None
    missing_pixel_bounds: tuple[int, int, int, int] | None = None
    message: str = ""

    @property
    def encoded_range(self) -> tuple[int, int] | None:
        """Absolute file byte range that could not be read."""
        if self.encoded_start is None or self.encoded_end is None:
            return None
        return self.encoded_start, self.encoded_end

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "encoded_range": self.encoded_range,
            "declared_bytes": self.declared_bytes,
            "bytes_read": self.bytes_read,
            "missing_encoded_bytes": self.missing_encoded_bytes,
            "recovered_bytes": self.recovered_bytes,
            "recovered_samples": self.recovered_samples,
            "recovered_rows": self.recovered_rows,
            "missing_pixel_bounds": self.missing_pixel_bounds,
            "message": self.message,
        }


@dataclass(slots=True, eq=False)
class TileReadResult:
    """Outcome of reading and decoding one tile."""

    index: int
    status: str
    data: NDArray[Any] | None = None
    indices: tuple[int, int, int, int, int] = ()
    shape: tuple[int, int, int, int] = ()
    pixels: NDArray[Any] | None = None
    dtype: str | None = None
    tile_column: int | None = None
    tile_row: int | None = None
    x: int | None = None
    y: int | None = None
    tile_bounds: tuple[int, int, int, int] | None = None
    offset: int = 0
    bytecount: int = 0
    bytes_read: int = 0
    error: BaseException | None = None
    error_type: str | None = None
    error_message: str | None = None
    defect: TileDefectReport | None = None
    checksum: Any = None
    checksums: dict[str, Any] = field(default_factory=dict)
    request_id: Any = None
    query: TileQuery | None = None

    @property
    def ok(self) -> bool:
        """True when the tile was fully read and decoded."""
        return self.status == TILE_OK

    @property
    def successful(self) -> bool:
        return self.ok

    @property
    def failed(self) -> bool:
        return not self.ok

    @property
    def truncated(self) -> bool:
        return self.status == TILE_TRUNCATED

    @property
    def position(self) -> tuple[int, int]:
        """Tile origin as (x, y) in image pixels."""
        return int(self.x or 0), int(self.y or 0)

    @property
    def tile_coordinates(self) -> tuple[int | None, int | None]:
        return self.tile_column, self.tile_row

    @property
    def crc32(self) -> int | None:
        return self.checksums.get("crc32")

    @property
    def adler32(self) -> int | None:
        return self.checksums.get("adler32")

    @property
    def sha256(self) -> str | None:
        return self.checksums.get("sha256")

    @property
    def md5(self) -> str | None:
        return self.checksums.get("md5")

    def __iter__(self):
        yield self.data
        yield self.indices
        yield self.shape

    def __getitem__(self, key: int | str):
        if isinstance(key, str):
            return getattr(self, key)
        if key in {0, -3}:
            return self.data
        if key in {1, -2}:
            return self.indices
        if key in {2, -1}:
            return self.shape
        raise IndexError("TileReadResult index out of range")

    def to_dict(self) -> dict[str, Any]:
        return {
            "index": self.index,
            "status": self.status,
            "ok": self.ok,
            "indices": list(self.indices),
            "shape": list(self.shape),
            "dtype": self.dtype,
            "tile_column": self.tile_column,
            "tile_row": self.tile_row,
            "position": self.position,
            "tile_bounds": self.tile_bounds,
            "offset": self.offset,
            "bytecount": self.bytecount,
            "bytes_read": self.bytes_read,
            "error_type": self.error_type,
            "error_message": self.error_message,
            "defect": self.defect.to_dict() if self.defect else None,
            "checksum": self.checksum,
            "checksums": self.checksums,
            "request_id": self.request_id,
        }


@dataclass(slots=True)
class TileQueryGroup:
    """A request and all tile results selected by that request."""

    query: TileQuery
    indices: tuple[int, ...]
    results: list[TileReadResult]


class TileBatchResult(list[TileReadResult]):
    """Ordered tile results with request grouping and aggregate helpers."""

    def __init__(
        self,
        results: Sequence[TileReadResult] = (),
        *,
        requests: Sequence[TileQuery] = (),
        groups: Sequence[TileQueryGroup] = (),
    ) -> None:
        super().__init__(results)
        self.requests: tuple[TileQuery, ...] = tuple(requests)
        self.groups: tuple[TileQueryGroup, ...] = tuple(groups)

    @property
    def ok(self) -> bool:
        return all(result.ok for result in self)

    @property
    def successful(self) -> bool:
        return self.ok

    def failures(self) -> list[TileReadResult]:
        return [result for result in self if not result.ok]

    def by_index(self) -> dict[int, TileReadResult]:
        return {result.index: result for result in self}

    def get(self, key: int | Any) -> TileReadResult | None:
        if isinstance(key, int):
            return self.by_index().get(key)
        for result in self:
            if result.request_id == key:
                return result
        return None

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "results": [result.to_dict() for result in self],
            "groups": [
                {
                    "request_id": group.query.request_id,
                    "indices": list(group.indices),
                    "result_indexes": [
                        result.index for result in group.results
                    ],
                }
                for group in self.groups
            ],
        }


def _is_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _normalize_checksum(
    checksum: bool | str | Sequence[str],
    primary: str,
) -> tuple[tuple[str, ...], str]:
    if checksum is False or checksum is None:
        return (), "crc32"
    if isinstance(checksum, str):
        return (checksum,), checksum
    if isinstance(checksum, Sequence):
        algorithms = tuple(checksum)
        selected = primary if primary in algorithms else algorithms[0]
        return algorithms, selected
    return ("crc32", "sha256"), primary


def _checksums(
    array: NDArray[Any], algorithms: Sequence[str]
) -> dict[str, Any]:
    raw = numpy.ascontiguousarray(array).tobytes()
    values: dict[str, Any] = {}
    for algorithm in algorithms:
        if algorithm == "crc32":
            values["crc32"] = zlib.crc32(raw) & 0xFFFFFFFF
        elif algorithm == "adler32":
            values["adler32"] = zlib.adler32(raw) & 0xFFFFFFFF
        elif algorithm == "sha256":
            values["sha256"] = hashlib.sha256(raw).hexdigest()
        elif algorithm == "md5":
            values["md5"] = hashlib.md5(raw).hexdigest()  # noqa: S324
        else:
            msg = f"unsupported checksum algorithm {algorithm!r}"
            raise ValueError(msg)
    return values


def _is_truncation_error(exc: BaseException) -> bool:
    message = str(exc).casefold()
    markers = (
        "incomplete or truncated",
        "truncated stream",
        "incomplete stream",
        "not enough data",
        "buffer size must be a multiple",
        "unexpected end",
        "eof",
    )
    return any(marker in message for marker in markers)


def _partial_deflate(data: bytes, compression: int) -> bytes | None:
    """Return decoded prefix from a truncated zlib/deflate stream."""
    if int(compression) not in {8, 32946, 50013}:
        return None
    for wbits in (15, -15, 31):
        try:
            decompressor = zlib.decompressobj(wbits)
            return decompressor.decompress(data)
        except zlib.error:
            continue
    return None


def _pixel_gap(
    page: TiffPage,
    indices: Sequence[int],
    shape: Sequence[int],
    recovered_bytes: int,
) -> (
    tuple[tuple[int, int] | None, tuple[int, int, int, int] | None, int] | None
):
    """Map a decoded byte prefix to confirmed rows and missing pixels."""
    try:
        itemsize = (
            numpy.dtype(page.dtype).itemsize if page.dtype is not None else 1
        )
        if itemsize <= 0:
            return None
        total_samples = math.prod(shape)
        full_samples = recovered_bytes // itemsize
        row_stride = max(1, int(shape[2]) * int(shape[3]))
        complete_rows = full_samples // row_stride
        remainder = full_samples % row_stride

        tile_x = int(indices[3])
        tile_y = int(indices[2])
        tile_width = int(shape[2])
        tile_height = int(shape[1])
        contig_samples = max(1, int(shape[3]))
        image_width = int(page.imagewidth)
        image_length = int(page.imagelength)

        recovered_rows = (
            (
                tile_y,
                min(image_length, tile_y + complete_rows),
            )
            if complete_rows
            else None
        )

        if full_samples >= total_samples:
            return recovered_rows, None, full_samples

        start_column = min(tile_width, remainder // contig_samples)
        missing_x0 = min(image_width, tile_x + start_column)
        missing_y0 = min(image_length, tile_y + complete_rows)
        missing_x1 = min(image_width, tile_x + tile_width)
        missing_y1 = min(image_length, tile_y + tile_height)
        missing_bounds = (missing_x0, missing_y0, missing_x1, missing_y1)
        return recovered_rows, missing_bounds, full_samples
    except (TypeError, ValueError, IndexError):
        return None


def _fallback_geometry(
    page: TiffPage, index: int
) -> tuple[tuple[int, int, int, int, int], tuple[int, int, int, int]]:
    if page.is_tiled:
        columns = max(1, math.ceil(page.imagewidth / max(1, page.tilewidth)))
        rows = max(1, math.ceil(page.imagelength / max(1, page.tilelength)))
        column = index % columns
        row = (index // columns) % rows
        indices = (
            0,
            0,
            row * page.tilelength,
            column * page.tilewidth,
            0,
        )
        shape = (
            page.tiledepth or 1,
            page.tilelength,
            page.tilewidth,
            page.samplesperpixel if page.planarconfig == 1 else 1,
        )
        return indices, shape
    length = max(1, page.rowsperstrip)
    rows = max(1, math.ceil(page.imagelength / length))
    row = index % rows
    indices = (0, 0, row * length, 0, 0)
    shape = (
        1,
        min(length, page.imagelength - row * length),
        page.imagewidth,
        page.samplesperpixel if page.planarconfig == 1 else 1,
    )
    return indices, shape


def _coerce_query(value: Any) -> TileQuery:
    if isinstance(value, TileQuery):
        return value
    if isinstance(value, Mapping):
        data = dict(value)
        request_id = data.pop("request_id", data.pop("id", None))
        if "position" in data and "x" not in data:
            position = data.pop("position")
            if "size" in data:
                size = data.pop("size")
                data["rectangle"] = (
                    position[0],
                    position[1],
                    size[0],
                    size[1],
                )
            else:
                data["x"], data["y"] = position[0], position[1]
        if "tile" in data and "column" not in data:
            tile = data.pop("tile")
            if isinstance(tile, int):
                data["index"] = tile
            else:
                data["column"], data["row"] = tile[0], tile[1]
        if "xy" in data:
            xy = data.pop("xy")
            data["x"], data["y"] = xy[0], xy[1]
        if "rect" in data:
            data["rectangle"] = data.pop("rect")
        if "bbox" in data:
            data["bounds"] = data.pop("bbox")
        if "rectangle" not in data and "bounds" not in data:
            if all(key in data for key in ("x", "y", "width", "height")):
                data["rectangle"] = (
                    data["x"],
                    data["y"],
                    data["width"],
                    data["height"],
                )
            elif all(key in data for key in ("x0", "y0", "x1", "y1")):
                data["bounds"] = (
                    data["x0"],
                    data["y0"],
                    data["x1"],
                    data["y1"],
                )
            elif all(
                key in data for key in ("left", "top", "right", "bottom")
            ):
                data["bounds"] = (
                    data["left"],
                    data["top"],
                    data["right"],
                    data["bottom"],
                )
        allowed = {
            field.name for field in TileQuery.__dataclass_fields__.values()
        }
        kwargs = {key: item for key, item in data.items() if key in allowed}
        kwargs.setdefault("request_id", request_id)
        return TileQuery(**kwargs)
    if _is_number(value) or hasattr(value, "__index__"):
        return TileQuery(index=int(value))
    if isinstance(value, Sequence) and not isinstance(
        value, (str, bytes, bytearray, memoryview)
    ):
        if len(value) == 2 and all(_is_number(item) for item in value):
            return TileQuery(column=int(value[0]), row=int(value[1]))
        if len(value) == 4 and all(_is_number(item) for item in value):
            return TileQuery(rectangle=tuple(int(item) for item in value))
    msg = f"unsupported tile request {value!r}"
    raise TypeError(msg)


def _normalize_requests(requests: Any) -> list[TileQuery]:
    if isinstance(requests, (TileQuery, Mapping)) or _is_number(requests):
        return [_coerce_query(requests)]
    if isinstance(requests, Sequence) and not isinstance(
        requests, (str, bytes, bytearray, memoryview)
    ):
        return [_coerce_query(item) for item in requests]
    msg = "requests must be an iterable of tile requests"
    raise TypeError(msg)


def _query_indices(query: TileQuery, page: TiffPage) -> list[int]:
    columns = max(1, math.ceil(page.imagewidth / max(1, page.tilewidth or 1)))
    rows = max(1, math.ceil(page.imagelength / max(1, page.tilelength or 1)))
    number_segments = math.prod(page.chunked)

    if query.index is not None:
        index = int(query.index)
        if index < 0:
            index += number_segments
        if not 0 <= index < number_segments:
            msg = (
                f"tile index {query.index} out of range [0, {number_segments})"
            )
            raise IndexError(msg)
        return [index]

    if query.column is not None and query.row is not None:
        column = int(query.column)
        row = int(query.row)
        if not (0 <= column < columns and 0 <= row < rows):
            msg = f"tile grid {(column, row)} out of range ({columns}, {rows})"
            raise IndexError(msg)
        return [row * columns + column]

    if query.x is not None and query.y is not None:
        tile_width = max(1, page.tilewidth or page.imagewidth)
        tile_length = max(1, page.tilelength or page.imagelength)
        column = int(query.x) // tile_width
        row = int(query.y) // tile_length
        if not (0 <= column < columns and 0 <= row < rows):
            msg = f"pixel position {(query.x, query.y)} outside image"
            raise IndexError(msg)
        return [row * columns + column]

    rectangle = query.bounds if query.bounds is not None else query.rectangle
    if rectangle is not None:
        if query.bounds is not None:
            x0, y0, x1, y1 = (int(item) for item in rectangle)
        else:
            x, y, width, height = (int(item) for item in rectangle)
            x0, y0 = x, y
            x1, y1 = x + width, y + height
        image_width = int(page.imagewidth)
        image_length = int(page.imagelength)
        x0 = max(0, x0)
        y0 = max(0, y0)
        x1 = min(image_width, x1)
        y1 = min(image_length, y1)
        if x1 <= x0 or y1 <= y0:
            msg = f"empty rectangle {rectangle!r}"
            raise ValueError(msg)
        tile_width = max(1, page.tilewidth or image_width)
        tile_length = max(1, page.tilelength or image_length)
        first_column = x0 // tile_width
        last_column = (x1 - 1) // tile_width
        first_row = y0 // tile_length
        last_row = (y1 - 1) // tile_length
        return [
            row * columns + column
            for row in range(first_row, last_row + 1)
            for column in range(first_column, last_column + 1)
        ]

    msg = "tile request must contain index, grid, position, or rectangle"
    raise ValueError(msg)


class TileBatchReader:
    """Reusable reader for independent tile results.

    The file handle lock serializes seeks and reads.  Decoding happens after
    the encoded segment is copied, and the decoder is initialized once.
    """

    def __init__(
        self,
        source: TiffFile | TiffPage | str | Any,
        *,
        page: int | TiffPage = 0,
        checksum: bool | str | Sequence[str] = ("crc32", "sha256"),
        checksum_algorithm: str = "crc32",
        recover_partial: bool = True,
        fillvalue: float | None = None,
        lock: Any = None,
    ) -> None:
        self._owns_tiff = False
        if isinstance(source, TiffPage):
            self.page = source
            self.tif = source.parent
        elif isinstance(source, TiffFile):
            self.tif = source
            self.page = self._select_page(source, page)
        else:
            self.tif = TiffFile(source)
            self._owns_tiff = True
            self.page = self._select_page(self.tif, page)

        self._fillvalue = fillvalue
        self._recover_partial = recover_partial
        self._algorithms, self._primary_checksum = _normalize_checksum(
            checksum, checksum_algorithm
        )
        if lock is not None:
            self._lock = lock
        else:
            self._lock = self.tif.filehandle.lock
            if not self.tif.filehandle.has_lock:
                self.tif.filehandle.set_lock(True)
                self._lock = self.tif.filehandle.lock
        self.page.init_decode()

    @staticmethod
    def _select_page(tif: TiffFile, page: int | TiffPage) -> TiffPage:
        if isinstance(page, TiffPage):
            return page
        return tif.pages[page]

    def close(self) -> None:
        if self._owns_tiff:
            self.tif.close()

    def __enter__(self) -> TileBatchReader:
        return self

    def __exit__(self, exc_type: Any, exc_value: Any, traceback: Any) -> None:
        self.close()

    def _decode_kwargs(self) -> dict[str, Any]:
        kwargs: dict[str, Any] = {"_fullsize": True}
        if self._fillvalue is not None:
            kwargs["_fillvalue"] = self.page._fillvalue(self._fillvalue)
        if self.page.compression in {6, 7, 34892, 33007}:
            kwargs["jpegtables"] = self.page.jpegtables
            kwargs["jpegheader"] = self.page.jpegheader
        return kwargs

    def _geometry(
        self, index: int
    ) -> tuple[tuple[int, int, int, int, int], tuple[int, int, int, int]]:
        try:
            _data, indices, shape = self.page.decode(
                None, index, **self._decode_kwargs()
            )
            return tuple(indices), tuple(shape)
        except Exception:  # noqa: BLE001
            return _fallback_geometry(self.page, index)

    def read(self, requests: Any) -> TileBatchResult:
        queries = _normalize_requests(requests)
        result_batch = TileBatchResult(requests=queries)
        groups: list[TileQueryGroup] = []
        for query in queries:
            indices = _query_indices(query, self.page)
            group_results = [
                self._read_index(query, index) for index in indices
            ]
            result_batch.extend(group_results)
            groups.append(
                TileQueryGroup(
                    query=query,
                    indices=tuple(indices),
                    results=group_results,
                )
            )
        result_batch.groups = tuple(groups)
        return result_batch

    def read_tiles(self, indices: Sequence[int]) -> TileBatchResult:
        return self.read(list(indices))

    def read_rectangles(
        self,
        rectangles: Sequence[tuple[int, int, int, int] | Mapping[str, Any]],
        *,
        mode: str = "size",
    ) -> TileBatchResult:
        queries = []
        for request_id, rectangle in enumerate(rectangles):
            if isinstance(rectangle, TileQuery):
                queries.append(rectangle)
            elif isinstance(rectangle, Mapping):
                queries.append(
                    _coerce_query(dict(rectangle, request_id=request_id))
                )
            elif mode == "bounds":
                queries.append(
                    TileQuery(bounds=tuple(rectangle), request_id=request_id)
                )
            else:
                queries.append(
                    TileQuery(
                        rectangle=tuple(rectangle), request_id=request_id
                    )
                )
        return self.read(queries)

    def _build_defect(
        self,
        *,
        offset: int,
        bytecount: int,
        data: bytes | None,
        bytes_read: int,
        error: BaseException | None,
        indices: Sequence[int],
        shape: Sequence[int],
    ) -> TileDefectReport:
        missing_bytes = max(0, bytecount - bytes_read)
        encoded_start = offset + bytes_read if missing_bytes else None
        encoded_end = offset + bytecount if missing_bytes else None
        if missing_bytes:
            kind = "short-read"
        elif error is not None and _is_truncation_error(error):
            kind = "incomplete-compressed-stream"
        elif error is not None:
            kind = "decode-error"
        else:
            kind = "unconfirmed-tail"

        recovered_bytes = None
        recovered_samples = None
        recovered_rows = None
        missing_bounds = None
        if (
            self._recover_partial
            and data is not None
            and kind != "decode-error"
        ):
            recovered = _partial_deflate(data, self.page.compression)
            if recovered is not None:
                recovered_bytes = len(recovered)
                gap = _pixel_gap(self.page, indices, shape, recovered_bytes)
                if gap is not None:
                    recovered_rows, missing_bounds, recovered_samples = gap

        message = (
            str(error)
            if error is not None
            else (f"short read {bytes_read} of {bytecount} bytes")
        )
        return TileDefectReport(
            kind=kind,
            encoded_start=encoded_start,
            encoded_end=encoded_end,
            declared_bytes=bytecount,
            bytes_read=bytes_read,
            missing_encoded_bytes=missing_bytes,
            recovered_bytes=recovered_bytes,
            recovered_samples=recovered_samples,
            recovered_rows=recovered_rows,
            missing_pixel_bounds=missing_bounds,
            message=message[:500],
        )

    def _read_index(self, query: TileQuery, index: int) -> TileReadResult:
        page = self.page
        indices, shape = self._geometry(index)
        tile_width = max(1, page.tilewidth or page.imagewidth)
        tile_length = max(1, page.tilelength or page.imagelength)
        tile_column = int(indices[3]) // tile_width
        tile_row = int(indices[2]) // tile_length
        x = int(indices[3])
        y = int(indices[2])
        tile_bounds = (
            x,
            y,
            min(int(page.imagewidth), x + int(shape[2])),
            min(int(page.imagelength), y + int(shape[1])),
        )

        offset = (
            int(page.dataoffsets[index])
            if index < len(page.dataoffsets)
            else 0
        )
        bytecount = (
            int(page.databytecounts[index])
            if index < len(page.databytecounts)
            else 0
        )

        data: bytes | None = None
        bytes_read = 0
        read_error: BaseException | None = None
        if offset > 0 and bytecount > 0:
            with self._lock:
                try:
                    page.parent.filehandle.seek(offset)
                    raw_data = page.parent.filehandle.read(bytecount)
                    data = b"" if raw_data is None else bytes(raw_data)
                    bytes_read = len(data)
                except Exception as exc:  # noqa: BLE001
                    read_error = exc
                    data = None

        decode_error: BaseException | None = None
        decoded: tuple[Any, tuple[int, ...], tuple[int, ...]] | None = None
        if read_error is None and data is not None:
            try:
                decoded = page.decode(data, index, **self._decode_kwargs())
            except Exception as exc:  # noqa: BLE001
                decode_error = exc

        common: dict[str, Any] = {
            "index": index,
            "dtype": str(page.dtype) if page.dtype is not None else None,
            "tile_column": tile_column,
            "tile_row": tile_row,
            "x": x,
            "y": y,
            "tile_bounds": tile_bounds,
            "offset": offset,
            "bytecount": bytecount,
            "bytes_read": bytes_read,
            "request_id": query.request_id,
            "query": query,
        }

        if read_error is not None:
            defect = self._build_defect(
                offset=offset,
                bytecount=bytecount,
                data=None,
                bytes_read=bytes_read,
                error=read_error,
                indices=indices,
                shape=shape,
            )
            return TileReadResult(
                status=TILE_ERROR,
                error=read_error,
                error_type=type(read_error).__name__,
                error_message=str(read_error).splitlines()[0][:500],
                defect=defect,
                indices=indices,
                shape=shape,
                **common,
            )

        if decode_error is not None:
            truncated = bytes_read < bytecount or _is_truncation_error(
                decode_error
            )
            defect = self._build_defect(
                offset=offset,
                bytecount=bytecount,
                data=data,
                bytes_read=bytes_read,
                error=decode_error,
                indices=indices,
                shape=shape,
            )
            return TileReadResult(
                status=TILE_TRUNCATED if truncated else TILE_ERROR,
                error=decode_error,
                error_type=type(decode_error).__name__,
                error_message=str(decode_error).splitlines()[0][:500],
                defect=defect,
                indices=indices,
                shape=shape,
                **common,
            )

        assert decoded is not None
        tile_array, out_indices, out_shape = decoded
        if tile_array is None:
            return TileReadResult(
                status=TILE_EMPTY,
                indices=indices,
                shape=shape,
                **common,
            )

        out_indices = tuple(out_indices)
        out_shape = tuple(out_shape)
        pixels = numpy.squeeze(tile_array)
        checksums = (
            _checksums(pixels, self._algorithms) if self._algorithms else {}
        )
        checksum = checksums.get(self._primary_checksum)
        short_read = bytes_read < bytecount
        defect = None
        status = TILE_OK
        if short_read:
            status = TILE_TRUNCATED
            defect = self._build_defect(
                offset=offset,
                bytecount=bytecount,
                data=data,
                bytes_read=bytes_read,
                error=None,
                indices=out_indices,
                shape=out_shape,
            )

        return TileReadResult(
            status=status,
            data=tile_array,
            indices=out_indices,
            shape=out_shape,
            pixels=pixels,
            checksums=checksums,
            checksum=checksum,
            defect=defect,
            **common,
        )


def read_tile_batch(
    source: TiffFile | TiffPage | str | Any,
    requests: Any,
    *,
    reader: TileBatchReader | None = None,
    **kwargs: Any,
) -> TileBatchResult:
    """Read selected tiles and return independent per-tile results.

    Source may be a path, binary file object, TiffFile, or TiffPage.
    Requests is an iterable of tile indices, (column, row) tuples,
    TileQuery objects, or mappings.
    """
    if reader is not None:
        return reader.read(requests)
    batch_reader = TileBatchReader(source, **kwargs)
    try:
        return batch_reader.read(requests)
    finally:
        batch_reader.close()


def read_tile_rectangles(
    source: TiffFile | TiffPage | str | Any,
    rectangles: Sequence[tuple[int, int, int, int] | Mapping[str, Any]],
    *,
    mode: str = "size",
    **kwargs: Any,
) -> TileBatchResult:
    """Read all tiles intersecting rectangle queries.

    With mode size (default), each rectangle is (x, y, width, height).
    With mode bounds, it is (x0, y0, x1, y1).
    """
    if (
        isinstance(rectangles, Sequence)
        and not isinstance(rectangles, (str, bytes, bytearray))
        and len(rectangles) == 4
        and all(_is_number(item) for item in rectangles)
    ):
        rectangles = [tuple(rectangles)]  # type: ignore[list-item]
    batch_reader = TileBatchReader(source, **kwargs)
    try:
        return batch_reader.read_rectangles(rectangles, mode=mode)
    finally:
        batch_reader.close()


read_tiles = read_tile_batch
read_tiles_batch = read_tile_batch
read_batch_tiles = read_tile_batch
read_selective_compressed_tile = read_tile_batch
read_rectangle_tiles = read_tile_rectangles

TiffPage.read_tile_batch = read_tile_batch  # type: ignore[attr-defined]
TiffPage.read_tiles = read_tile_batch  # type: ignore[attr-defined]
setattr(TiffPage, "read_tile_rectangles", read_tile_rectangles)
TiffFile.read_tile_batch = read_tile_batch  # type: ignore[attr-defined]
setattr(TiffFile, "read_tile_rectangles", read_tile_rectangles)
