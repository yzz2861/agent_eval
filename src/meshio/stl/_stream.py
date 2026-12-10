"""Bounded, face-at-a-time access for binary STL records.

The regular meshio.stl.read entry point remains a compact NumPy geometry
reader.  The helpers in this module are intended for selective filtering and
re-export: they scan physical records in fixed-size chunks and only retain
the records selected by the caller.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Any, Callable, Iterator, Sequence

import numpy as np

from .._common import warn
from .._exceptions import ReadError, WriteError
from .._files import open_file

HEADER_SIZE = 80
TRIANGLE_COUNT_SIZE = 4
DATA_OFFSET = HEADER_SIZE + TRIANGLE_COUNT_SIZE
GEOMETRY_SIZE = 48
ATTRIBUTE_WORD_SIZE = 2
RECORD_SIZE = GEOMETRY_SIZE + ATTRIBUTE_WORD_SIZE

BINARY_RECORD_DTYPE = np.dtype(
    [
        ("normal", "<f4", (3,)),
        ("vertices", "<f4", (3, 3)),
        ("attribute", "<u2"),
    ]
)

ATTRIBUTE_CELL_DATA_KEYS = (
    "stl:attribute",
    "stl_attributes",
    "stl_attribute",
    "stl:material_code",
    "material_code",
)


@dataclass(frozen=True)
class StlFace:
    """One physical STL face and its original tail bytes."""

    index: int
    offset: int
    normal: np.ndarray
    vertices: np.ndarray
    attribute_word: int | None
    attribute_bytes: bytes
    complete: bool = True
    raw: bytes | None = None

    @property
    def attribute(self) -> int | None:
        return self.attribute_word

    @property
    def has_attribute_word(self) -> bool:
        return len(self.attribute_bytes) == ATTRIBUTE_WORD_SIZE

    def attribute_state(self) -> str:
        if self.complete and self.has_attribute_word:
            return "word"
        if not self.attribute_bytes:
            return "missing"
        return "short"


@dataclass(frozen=True)
class StlSelectionReport:
    """Summary of a bounded face selection/export."""

    source_count: int
    output_indices: tuple[int, ...]
    forward_indices: tuple[int, ...] | None = None
    bytes_written: int = 0
    chunk_size: int = 1024


def _encode_header(header: bytes | str | None) -> bytes:
    if header is None:
        return b"meshio binary STL face stream".ljust(HEADER_SIZE, b" ")
    if isinstance(header, str):
        header = header.encode("ascii", errors="replace")
    if not isinstance(header, (bytes, bytearray)):
        raise TypeError("STL header must be bytes, str, or None")
    if len(header) > HEADER_SIZE:
        raise ValueError("STL header must be at most 80 bytes")
    return bytes(header).ljust(HEADER_SIZE, b" ")


def _read_exact(stream: Any, size: int) -> bytes:
    parts: list[bytes] = []
    remaining = int(size)
    while remaining > 0:
        chunk = stream.read(remaining)
        if not chunk:
            break
        if not isinstance(chunk, (bytes, bytearray)):
            raise ReadError("STL stream reader must return bytes")
        chunk = bytes(chunk)
        parts.append(chunk)
        remaining -= len(chunk)
    return b"".join(parts)


def _read_header_stream(stream: Any) -> tuple[bytes, int]:
    header = _read_exact(stream, HEADER_SIZE)
    count_bytes = _read_exact(stream, TRIANGLE_COUNT_SIZE)
    if len(header) != HEADER_SIZE or len(count_bytes) != TRIANGLE_COUNT_SIZE:
        raise ReadError("Binary STL header or triangle count is incomplete")
    return header, struct.unpack("<I", count_bytes)[0]


def read_binary_header(source: Any) -> tuple[bytes, int]:
    """Read the 80-byte header and declared triangle count."""
    with open_file(source, "rb") as stream:
        return _read_header_stream(stream)


def _face_from_record(record: bytes, index: int, *, include_raw: bool) -> StlFace:
    parsed = np.frombuffer(record, dtype=BINARY_RECORD_DTYPE, count=1)[0]
    return StlFace(
        index=index,
        offset=DATA_OFFSET + index * RECORD_SIZE,
        normal=np.array(parsed["normal"], dtype="<f4", copy=True),
        vertices=np.array(parsed["vertices"], dtype="<f4", copy=True).reshape(3, 3),
        attribute_word=int(parsed["attribute"]),
        attribute_bytes=bytes(record[GEOMETRY_SIZE:RECORD_SIZE]),
        complete=True,
        raw=bytes(record) if include_raw else None,
    )


def _face_from_tail(tail: bytes, index: int, *, include_raw: bool) -> StlFace:
    geometry = tail[:GEOMETRY_SIZE]
    if len(geometry) >= 12:
        normal = np.frombuffer(geometry[:12], dtype="<f4", count=3).copy()
    else:
        normal = np.zeros(3, dtype="<f4")
    if len(geometry) >= GEOMETRY_SIZE:
        vertices = (
            np.frombuffer(geometry[12:GEOMETRY_SIZE], dtype="<f4", count=9)
            .reshape(3, 3)
            .copy()
        )
    else:
        vertices = np.zeros((3, 3), dtype="<f4")

    attribute_bytes = tail[GEOMETRY_SIZE:]
    attribute_word = (
        struct.unpack("<H", attribute_bytes)[0]
        if len(attribute_bytes) == ATTRIBUTE_WORD_SIZE
        else None
    )
    return StlFace(
        index=index,
        offset=DATA_OFFSET + index * RECORD_SIZE,
        normal=normal,
        vertices=vertices,
        attribute_word=attribute_word,
        attribute_bytes=attribute_bytes,
        complete=len(tail) == RECORD_SIZE,
        raw=bytes(tail) if include_raw else None,
    )


def iter_binary_faces(
    source: Any,
    *,
    chunk_size: int = 1024,
    include_raw: bool = False,
    strict: bool = False,
) -> Iterator[StlFace]:
    """Yield faces in physical order without loading the whole mesh.

    Unselected records are parsed only into transient chunk/face objects.
    attribute_word is None when fewer than two attribute bytes are physically
    present; a legal zero word is always two zero bytes and attribute_word 0.
    """
    if chunk_size <= 0:
        raise ValueError("chunk_size must be positive")

    with open_file(source, "rb") as stream:
        _, triangle_count = _read_header_stream(stream)
        for start in range(0, triangle_count, chunk_size):
            chunk_count = min(chunk_size, triangle_count - start)
            raw = _read_exact(stream, chunk_count * RECORD_SIZE)
            complete_count = len(raw) // RECORD_SIZE

            for local in range(complete_count):
                begin = local * RECORD_SIZE
                record = raw[begin : begin + RECORD_SIZE]
                yield _face_from_record(record, start + local, include_raw=include_raw)

            tail = raw[complete_count * RECORD_SIZE :]
            if tail:
                face = _face_from_tail(
                    tail, start + complete_count, include_raw=include_raw
                )
                if strict:
                    raise ReadError(
                        f"STL record {face.index} at offset {face.offset} is short: "
                        f"{len(tail)} bytes present"
                    )
                yield face
                return

            if len(raw) < chunk_count * RECORD_SIZE:
                return


def write_binary_faces(
    destination: Any,
    faces: Sequence[StlFace] | Iterator[StlFace],
    *,
    header: bytes | str | None = None,
) -> int:
    """Write face records produced by iter_binary_faces."""
    face_list = list(faces)
    with open_file(destination, "wb") as stream:
        stream.write(_encode_header(header))
        stream.write(struct.pack("<I", len(face_list)))
        for face in face_list:
            if face.raw is not None:
                record = face.raw
                if len(record) != RECORD_SIZE:
                    raise WriteError(
                        "write_binary_faces can only write complete 50-byte records"
                    )
            elif face.attribute_bytes is not None and len(face.attribute_bytes) == 2:
                record = np.empty(1, dtype=BINARY_RECORD_DTYPE)
                record["normal"] = np.asarray(face.normal, dtype="<f4")
                record["vertices"] = np.asarray(face.vertices, dtype="<f4").reshape(
                    3, 3
                )
                record["attribute"] = struct.unpack("<H", face.attribute_bytes)[0]
                record = record.tobytes()
            elif face.attribute_word is not None:
                record = np.empty(1, dtype=BINARY_RECORD_DTYPE)
                record["normal"] = np.asarray(face.normal, dtype="<f4")
                record["vertices"] = np.asarray(face.vertices, dtype="<f4").reshape(
                    3, 3
                )
                record["attribute"] = int(face.attribute_word)
                record = record.tobytes()
            else:
                raise WriteError(
                    "A short or missing attribute cannot be encoded as a legal "
                    "two-byte STL attribute word"
                )
            stream.write(record)
    return len(face_list)


def _write_selected_records(
    destination: Any,
    requested_order: Sequence[int],
    records: dict[int, bytes],
    source_header: bytes,
    source_count: int,
    chunk_size: int,
    *,
    header: bytes | str | None,
    forward_indices: tuple[int, ...] | None = None,
) -> StlSelectionReport:
    missing = [index for index in requested_order if index not in records]
    if missing:
        preview = ", ".join(str(index) for index in missing[:10])
        raise ReadError(
            f"Selected STL face indices are absent or incomplete: {preview}"
        )

    output_header = source_header if header is None else _encode_header(header)
    with open_file(destination, "wb") as stream:
        stream.write(output_header)
        stream.write(struct.pack("<I", len(requested_order)))
        for index in requested_order:
            stream.write(records[index])

    return StlSelectionReport(
        source_count=source_count,
        output_indices=tuple(int(index) for index in requested_order),
        forward_indices=forward_indices,
        bytes_written=DATA_OFFSET + len(requested_order) * RECORD_SIZE,
        chunk_size=chunk_size,
    )


def export_binary_faces(
    source: Any,
    destination: Any,
    indices: Sequence[int],
    *,
    chunk_size: int = 1024,
    header: bytes | str | None = None,
) -> StlSelectionReport:
    """Copy selected original records in the requested output order.

    Indices are zero-based physical face numbers.  Their order is the output
    order, so this function performs both range selection and reordering.
    Only selected 50-byte records are retained in memory.
    """
    if chunk_size <= 0:
        raise ValueError("chunk_size must be positive")

    requested_order = [int(index) for index in indices]
    if any(index < 0 for index in requested_order):
        raise ReadError("STL face indices must be non-negative")

    wanted = {index for index in requested_order}
    records: dict[int, bytes] = {}

    with open_file(source, "rb") as stream:
        source_header, source_count = _read_header_stream(stream)
        for start in range(0, source_count, chunk_size):
            chunk_count = min(chunk_size, source_count - start)
            raw = _read_exact(stream, chunk_count * RECORD_SIZE)
            complete_count = len(raw) // RECORD_SIZE
            for local in range(complete_count):
                index = start + local
                if index in wanted:
                    begin = local * RECORD_SIZE
                    records[index] = bytes(raw[begin : begin + RECORD_SIZE])
            if len(raw) < chunk_count * RECORD_SIZE:
                break

    return _write_selected_records(
        destination,
        requested_order,
        records,
        source_header,
        source_count,
        chunk_size,
        header=header,
        forward_indices=tuple(sorted(wanted)),
    )


def filter_binary_faces(
    source: Any,
    destination: Any,
    predicate: Callable[[StlFace], bool] | None = None,
    *,
    attribute_codes: Sequence[int] | set[int] | None = None,
    reorder: Sequence[int]
    | str
    | Callable[[tuple[int, ...]], Sequence[int]]
    | None = None,
    chunk_size: int = 1024,
    header: bytes | str | None = None,
) -> StlSelectionReport:
    """Forward-filter faces and optionally reorder the selected records.

    The source is scanned from beginning to end.  Matching physical indices
    are collected in forward order.  reorder may be None/forward, reverse,
    an explicit sequence of original indices, or a callable receiving the
    forward indices and returning the output order.
    """
    if chunk_size <= 0:
        raise ValueError("chunk_size must be positive")
    if predicate is None and attribute_codes is None:
        raise ValueError("Either predicate or attribute_codes must be provided")

    code_set = (
        None if attribute_codes is None else {int(code) for code in attribute_codes}
    )
    forward_indices: list[int] = []
    records: dict[int, bytes] = {}

    with open_file(source, "rb") as stream:
        source_header, source_count = _read_header_stream(stream)
        for start in range(0, source_count, chunk_size):
            chunk_count = min(chunk_size, source_count - start)
            raw = _read_exact(stream, chunk_count * RECORD_SIZE)
            complete_count = len(raw) // RECORD_SIZE
            chunk_records = np.frombuffer(
                raw[: complete_count * RECORD_SIZE],
                dtype=BINARY_RECORD_DTYPE,
                count=complete_count,
            )

            for local in range(complete_count):
                index = start + local
                begin = local * RECORD_SIZE
                if code_set is not None:
                    matches = int(chunk_records[local]["attribute"]) in code_set
                else:
                    face = _face_from_record(
                        raw[begin : begin + RECORD_SIZE],
                        index,
                        include_raw=False,
                    )
                    matches = bool(predicate(face))

                if matches:
                    forward_indices.append(index)
                    records[index] = bytes(raw[begin : begin + RECORD_SIZE])

            if len(raw) < chunk_count * RECORD_SIZE:
                break

    forward = tuple(forward_indices)
    if reorder is None or reorder in ("forward", "source", "ascending"):
        output_order = list(forward)
    elif reorder == "reverse" or reorder == "reversed":
        output_order = list(reversed(forward))
    elif callable(reorder):
        output_order = [int(index) for index in reorder(forward)]
    else:
        output_order = [int(index) for index in reorder]

    return _write_selected_records(
        destination,
        output_order,
        records,
        source_header,
        source_count,
        chunk_size,
        header=header,
        forward_indices=forward,
    )


def attribute_words_from_mesh(
    mesh: Any,
    triangle_count: int,
    *,
    preserve: bool | str = "auto",
    key: str | None = None,
) -> np.ndarray | None:
    """Return aligned unsigned 16-bit STL attribute words for a Mesh."""
    if preserve is False:
        return None
    if preserve in ("auto", "default", "data"):
        mode = "auto"
    elif preserve is True:
        mode = "required"
    else:
        raise ValueError("preserve must be True, False, or 'auto'")

    keys = (key,) if key is not None else ATTRIBUTE_CELL_DATA_KEYS
    selected_key = next(
        (candidate for candidate in keys if candidate in mesh.cell_data), None
    )
    if selected_key is None:
        if mode == "required":
            warn("No STL face attribute data found; writing zero attribute words")
            return np.zeros(triangle_count, dtype="<u2")
        return None

    values = np.asarray(mesh.get_cell_data(selected_key, "triangle"))
    if values.dtype == object or values.dtype.kind in ("S", "U"):
        words: list[int] = []
        for value in values:
            if isinstance(value, np.bytes_):
                value = bytes(value)
            if isinstance(value, (bytes, bytearray)):
                if len(value) != ATTRIBUTE_WORD_SIZE:
                    raise WriteError(
                        "STL Mesh attribute bytes must contain exactly two bytes "
                        "for binary attribute words; use the face stream for short records"
                    )
                words.append(struct.unpack("<H", bytes(value))[0])
            else:
                words.append(int(value))
        values = np.asarray(words, dtype=np.int64)

    numeric = np.asarray(values)
    if numeric.dtype.kind not in "iuf":
        raise WriteError(f"Unsupported STL attribute data dtype {numeric.dtype}")
    if numeric.shape != (triangle_count,):
        raise WriteError(
            f"STL attribute data has {numeric.shape[0]} values but "
            f"{triangle_count} triangle faces were written"
        )
    if np.any(~np.isfinite(numeric)) or np.any(numeric < 0) or np.any(numeric > 0xFFFF):
        raise WriteError("STL attribute words must be finite integers in [0, 65535]")
    return numeric.astype("<u2", copy=False)
