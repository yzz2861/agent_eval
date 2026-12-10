import struct
import tracemalloc
from io import BytesIO

import pytest
import numpy as np

import meshio
from meshio._exceptions import ReadError
from meshio.stl import (
    export_binary_faces,
    filter_binary_faces,
    iter_binary_faces,
    read as read_stl,
    select_triangle_faces,
    write as write_stl,
)
from meshio.stl._stream import BINARY_RECORD_DTYPE, DATA_OFFSET, RECORD_SIZE

from . import helpers


@pytest.mark.parametrize(
    "mesh",
    [helpers.empty_mesh, helpers.tri_mesh],
)
@pytest.mark.parametrize(
    "binary, tol",
    [
        (False, 1.0e-15),
        # binary STL only operates in single precision
        (True, 1.0e-8),
    ],
)
def test_stl(mesh, binary, tol, tmp_path):
    def writer(*args, **kwargs):
        return meshio.stl.write(*args, binary=binary, **kwargs)

    helpers.write_read(tmp_path, writer, meshio.stl.read, mesh, tol)


def _triangle_vertices():
    return np.array(
        [[0.0, 0.0, 0.0], [1.0, 0.0, 0.0], [0.0, 1.0, 0.0]],
        dtype=np.float32,
    )


def _triangle_normal():
    return np.array([0.0, 0.0, 1.0], dtype=np.float32)


def _binary_record(attribute_word, vertices=None, normal=None):
    record = np.empty(1, dtype=BINARY_RECORD_DTYPE)
    record["normal"] = _triangle_normal() if normal is None else normal
    record["vertices"] = _triangle_vertices() if vertices is None else vertices
    record["attribute"] = int(attribute_word)
    return record.tobytes()


def _write_binary_fixture(path, records, header=b"synthetic STL attributes"):
    with open(path, "wb") as handle:
        handle.write(header[:80].ljust(80, b" "))
        handle.write(struct.pack("<I", len(records)))
        for record in records:
            handle.write(record)


def _attribute_words(path, count):
    data = path.read_bytes()
    return [
        struct.unpack_from("<H", data, DATA_OFFSET + index * RECORD_SIZE + 48)[0]
        for index in range(count)
    ]


def test_binary_attributes_follow_duplicate_faces_through_roundtrip(tmp_path):
    source = tmp_path / "duplicate-codes.stl"
    _write_binary_fixture(
        source,
        [_binary_record(28), _binary_record(73)],
    )

    assert source.stat().st_size == DATA_OFFSET + 2 * RECORD_SIZE
    assert _attribute_words(source, 2) == [28, 73]

    # The default lightweight geometry entry keeps its old behavior.
    legacy = read_stl(source)
    assert legacy.cell_data == {}
    assert len(legacy.cells[0]) == 2
    assert np.array_equal(legacy.cells[0].data, np.array([[0, 1, 2], [0, 1, 2]]))

    mesh = meshio.read(source, preserve_attributes=True)
    assert mesh.points.shape == (3, 3)
    assert np.array_equal(mesh.cells[0].data, np.array([[0, 1, 2], [0, 1, 2]]))
    assert mesh.cell_data["stl:attribute"][0].dtype == np.uint16
    assert mesh.cell_data["stl:attribute"][0].tolist() == [28, 73]
    assert mesh.cell_data["stl_attributes"][0].tolist() == [28, 73]
    assert mesh.cell_data["stl:face_index"][0].tolist() == [0, 1]
    assert mesh.cell_data["stl:byte_offset"][0].tolist() == [84, 134]
    assert [
        bytes(value).hex() for value in mesh.cell_data["stl:attribute_bytes"][0]
    ] == ["1c00", "4900"]

    automatic_output = tmp_path / "automatic-roundtrip.stl"
    write_stl(automatic_output, mesh, binary=True)
    assert _attribute_words(automatic_output, 2) == [28, 73]

    reopened = read_stl(automatic_output, preserve_attributes=True)
    assert reopened.cell_data["stl:attribute"][0].tolist() == [28, 73]

    explicit_output = tmp_path / "explicit-roundtrip.stl"
    write_stl(
        explicit_output,
        mesh,
        binary=True,
        preserve_attributes=True,
        keep_attributes=True,
    )
    assert _attribute_words(explicit_output, 2) == [28, 73]

    legacy_output = tmp_path / "legacy-zero.stl"
    write_stl(
        legacy_output,
        mesh,
        binary=True,
        preserve_attributes=False,
    )
    assert _attribute_words(legacy_output, 2) == [0, 0]

    top_level_output = tmp_path / "top-level-roundtrip.stl"
    mesh.write(top_level_output, file_format="stl", binary=True)
    assert _attribute_words(top_level_output, 2) == [28, 73]


def test_selected_mesh_range_reorders_attributes_with_faces(tmp_path):
    source = tmp_path / "codes.stl"
    _write_binary_fixture(source, [_binary_record(28), _binary_record(73)])
    mesh = read_stl(source, preserve_attributes=True)

    reordered = select_triangle_faces(mesh, [1, 0])
    assert reordered.cell_data["stl:attribute"][0].tolist() == [73, 28]

    output = tmp_path / "selected-reordered.stl"
    write_stl(output, reordered, binary=True)
    assert _attribute_words(output, 2) == [73, 28]

    reopened = read_stl(output, preserve_attributes=True)
    assert reopened.cell_data["stl:attribute"][0].tolist() == [73, 28]

    merged = select_triangle_faces(mesh, [0], merge_points=True)
    merged_output = tmp_path / "selected-merged.stl"
    write_stl(merged_output, merged, binary=True)
    assert _attribute_words(merged_output, 1) == [28]


def test_short_attribute_records_are_not_legal_zero_words(tmp_path):
    source = tmp_path / "complete-codes.stl"
    _write_binary_fixture(source, [_binary_record(28), _binary_record(73)])
    data = source.read_bytes()

    one_byte_tail = tmp_path / "one-attribute-byte.stl"
    one_byte_tail.write_bytes(data[:-1])
    one_faces = list(iter_binary_faces(one_byte_tail, chunk_size=1))
    assert len(one_faces) == 2
    assert one_faces[0].attribute_word == 28
    assert one_faces[0].attribute_bytes == b"\x1c\x00"
    assert one_faces[0].attribute_state() == "word"
    short_face = one_faces[1]
    assert short_face.index == 1
    assert short_face.attribute_word is None
    assert short_face.attribute_bytes == b"I"
    assert short_face.complete is False
    assert short_face.attribute_state() == "short"

    missing_tail = tmp_path / "missing-attribute-bytes.stl"
    missing_tail.write_bytes(data[:-2])
    missing_faces = list(iter_binary_faces(missing_tail, chunk_size=1))
    missing_face = missing_faces[-1]
    assert missing_face.attribute_word is None
    assert missing_face.attribute_bytes == b""
    assert missing_face.attribute_state() == "missing"

    legal_zero = tmp_path / "legal-zero.stl"
    _write_binary_fixture(legal_zero, [_binary_record(0)])
    zero_face = next(iter_binary_faces(legal_zero))
    assert zero_face.attribute_word == 0
    assert zero_face.attribute_bytes == b"\x00\x00"
    assert zero_face.has_attribute_word is True
    assert zero_face.attribute_state() == "word"


class _CountingReader(BytesIO):
    def __init__(self, data):
        super().__init__(data)
        self.max_read_size = 0

    def read(self, size=-1):
        if size is None or size < 0:
            raise AssertionError("the bounded STL reader must not read the whole file")
        self.max_read_size = max(self.max_read_size, int(size))
        return super().read(size)


def _large_attribute_file(path, count=20_000):
    records = np.empty(count, dtype=BINARY_RECORD_DTYPE)
    records["normal"] = _triangle_normal()
    records["vertices"] = _triangle_vertices()[None, :, :]
    records["vertices"][:, 0, 0] += np.arange(count, dtype=np.float32) % 7
    records["attribute"] = (np.arange(count, dtype=np.int64) % 97).astype("<u2")
    with open(path, "wb") as handle:
        handle.write(b"synthetic large STL".ljust(80, b" "))
        handle.write(struct.pack("<I", count))
        handle.write(records.tobytes())
    return records


def test_streaming_filter_reorder_and_reopen_verifies_raw_words(tmp_path):
    source = tmp_path / "large-face-stream.stl"
    records = _large_attribute_file(source)
    source_data = source.read_bytes()

    forward_indices = list(range(0, len(records), 80))[:250]
    assert len(forward_indices) == 250
    output_order = list(reversed(forward_indices))
    output = tmp_path / "filtered-reordered.stl"

    reader = _CountingReader(source_data)
    report = filter_binary_faces(
        reader,
        output,
        predicate=lambda face: face.index % 80 == 0,
        reorder="reverse",
        chunk_size=37,
    )

    assert report.source_count == len(records)
    assert report.forward_indices == tuple(forward_indices)
    assert report.output_indices == tuple(output_order)
    assert report.bytes_written == DATA_OFFSET + 250 * RECORD_SIZE
    assert output.stat().st_size == report.bytes_written
    assert reader.max_read_size <= 37 * RECORD_SIZE

    output_faces = list(iter_binary_faces(output, include_raw=True, chunk_size=64))
    assert len(output_faces) == 250
    for output_index, original_index in enumerate(output_order):
        face = output_faces[output_index]
        source_record = source_data[
            DATA_OFFSET + original_index * RECORD_SIZE : DATA_OFFSET
            + (original_index + 1) * RECORD_SIZE
        ]
        assert face.raw == source_record
        assert face.attribute_word == int(records[original_index]["attribute"])
        assert face.offset == DATA_OFFSET + output_index * RECORD_SIZE

    reopened = read_stl(output, preserve_attributes=True)
    expected_words = np.array(
        [int(records[index]["attribute"]) for index in output_order],
        dtype="<u2",
    )
    assert len(reopened.cells[0].data) == 250
    assert np.array_equal(reopened.cell_data["stl:attribute"][0], expected_words)


def test_explicit_face_export_reorders_and_rejects_missing_index(tmp_path):
    source = tmp_path / "codes.stl"
    _write_binary_fixture(source, [_binary_record(28), _binary_record(73)])
    output = tmp_path / "explicit-order.stl"

    report = export_binary_faces(source, output, [1, 0], chunk_size=1)
    assert report.output_indices == (1, 0)
    assert _attribute_words(output, 2) == [73, 28]

    duplicate_output = tmp_path / "duplicate-selection.stl"
    export_binary_faces(source, duplicate_output, [0, 0])
    assert _attribute_words(duplicate_output, 2) == [28, 28]

    with pytest.raises(ReadError):
        export_binary_faces(source, tmp_path / "missing.stl", [4])


def test_bounded_filter_peak_is_not_proportional_to_source_faces(tmp_path):
    source = tmp_path / "memory-source.stl"
    records = _large_attribute_file(source)
    selected = list(range(0, len(records), 80))[:250]
    output = tmp_path / "memory-selected.stl"

    tracemalloc.start(1)
    try:
        report = filter_binary_faces(
            source,
            output,
            predicate=lambda face: face.index % 80 == 0,
            reorder="reverse",
            chunk_size=16,
        )
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()

    assert report.forward_indices == tuple(selected)
    assert report.output_indices == tuple(reversed(selected))
    assert report.bytes_written == DATA_OFFSET + 250 * RECORD_SIZE
    assert output.stat().st_size == report.bytes_written
    assert peak < 5 * 1024 * 1024
