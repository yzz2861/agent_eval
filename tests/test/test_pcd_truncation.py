# ruff: noqa: ANN001, ANN201

from io import BytesIO
from pathlib import Path
from tempfile import TemporaryDirectory

import numpy as np
import pytest

from pypcd4 import Encoding, LoadStatus, PointCloud


def ascii_header(*, points: int = 3, width: int = 3, height: int = 1) -> bytes:
    lines = [
        "VERSION .7",
        "FIELDS x y z",
        "SIZE 4 4 4",
        "TYPE F F F",
        "COUNT 1 1 1",
        f"WIDTH {width}",
        f"HEIGHT {height}",
        "VIEWPOINT 0 0 0 1 0 0 0",
        f"POINTS {points}",
        "DATA ascii",
        "",
    ]
    return "\n".join(lines).encode()


def binary_header(*, points: int = 3, width: int = 3, height: int = 1) -> bytes:
    return ascii_header(points=points, width=width, height=height).replace(
        b"DATA ascii", b"DATA binary"
    )


def point_records() -> bytes:
    dtype = np.dtype([("x", "<f4"), ("y", "<f4"), ("z", "<f4")])
    return np.array([(1, 2, 3), (4, 5, 6), (7, 8, 9)], dtype=dtype).tobytes()


@pytest.mark.parametrize(
    ("payload", "expected_status"),
    [
        (b"1 2 3\n4 5 6\n", LoadStatus.MISSING_LAST_POINT),
        (b"1 2 3\n4 5 6\n7 8\n", LoadStatus.MISSING_LAST_FIELD),
        (b"1 2 3\n4 5 6\n7\n", LoadStatus.INCOMPLETE_ROW),
    ],
)
def test_ascii_truncation_states(payload, expected_status):
    pc = PointCloud.from_fileobj(BytesIO(ascii_header() + payload))

    assert pc.declared_points == 3
    assert pc.available_points == 2
    assert len(pc) == 2
    assert pc.status == expected_status
    assert pc.numpy().shape == (2, 3)


def test_ascii_incomplete_row_organization_is_distinct():
    pc = PointCloud.from_fileobj(
        BytesIO(ascii_header(width=2, height=1) + b"1 2 3\n4 5 6\n7 8 9\n")
    )

    assert pc.available_points == 3
    assert pc.status == LoadStatus.INCOMPLETE_ROW_ORGANIZATION
    assert pc.row_layout_valid is False


@pytest.mark.parametrize(
    ("payload", "expected_status"),
    [
        (point_records()[:24], LoadStatus.MISSING_LAST_POINT),
        (point_records()[:32], LoadStatus.MISSING_LAST_FIELD),
        (point_records()[:28], LoadStatus.INCOMPLETE_ROW),
    ],
)
def test_binary_truncation_states_do_not_zero_fill_partial_points(payload, expected_status):
    pc = PointCloud.from_fileobj(BytesIO(binary_header() + payload))

    assert pc.declared_points == 3
    assert pc.available_points == 2
    assert pc.status == expected_status
    assert pc.pc_data.shape == (2,)
    assert np.array_equal(pc.pc_data["z"], np.array([3, 6], dtype=np.float32))


def test_save_normalizes_header_to_available_points_and_native_ascii_reads_it():
    pc = PointCloud.from_fileobj(BytesIO(ascii_header() + b"1 2 3\n4 5 6\n"))
    assert pc.status == LoadStatus.MISSING_LAST_POINT

    output = BytesIO()
    pc.save(output, Encoding.ASCII)
    saved = output.getvalue()
    header = saved.split(b"DATA ascii\n", maxsplit=1)[0]
    payload = saved.split(b"DATA ascii\n", maxsplit=1)[1]

    assert b"POINTS 2" in header
    assert b"WIDTH 2" in header
    assert b"FIELDS x y z" in header
    assert b"SIZE 4 4 4" in header
    assert b"TYPE F F F" in header
    assert b"COUNT 1 1 1" in header
    assert np.loadtxt(BytesIO(payload), ndmin=1).shape == (2, 3)

    output.seek(0)
    reloaded = PointCloud.from_fileobj(output)
    assert reloaded.declared_points == 2
    assert reloaded.available_points == 2
    assert reloaded.is_complete
    assert np.array_equal(reloaded.numpy(), pc.numpy())


def test_save_projected_fields_has_matching_header():
    pc = PointCloud.from_fileobj(BytesIO(ascii_header() + b"1 2 3\n4 5 6\n7 8 9\n"))
    projected = pc[("x", "y")]

    output = BytesIO()
    projected.save(output, Encoding.ASCII)
    saved = output.getvalue()
    header = saved.split(b"DATA ascii\n", maxsplit=1)[0]

    assert b"FIELDS x y\n" in header
    assert b"SIZE 4 4\n" in header
    assert b"TYPE F F\n" in header
    assert b"COUNT 1 1\n" in header
    assert b"POINTS 3\n" in header

    output.seek(0)
    reloaded = PointCloud.from_fileobj(output)
    assert reloaded.fields == ("x", "y")
    assert np.array_equal(reloaded.numpy(), pc.numpy(("x", "y")))


def test_chunked_coordinate_only_and_full_reads_agree_and_ignore_large_tail():
    payload = point_records()
    stream = binary_header() + payload + b"\0" * 1024 * 1024

    full = PointCloud.from_fileobj(BytesIO(stream))
    chunked = PointCloud.from_fileobj(BytesIO(stream), chunk_size=7)
    xyz = PointCloud.from_fileobj(BytesIO(stream), fields=("x", "y", "z"))

    assert full.available_points == chunked.available_points == xyz.available_points == 3
    assert full.is_complete and chunked.is_complete and xyz.is_complete
    assert np.array_equal(full.pc_data, chunked.pc_data)
    assert np.array_equal(full.numpy(), xyz.numpy())


def test_large_binary_tail_is_not_read_as_point_data():
    with TemporaryDirectory() as dirname:
        path = Path(dirname) / "large.pcd"
        with path.open("wb") as fp:
            fp.write(binary_header() + point_records())
            fp.seek(64 * 1024 * 1024)
            fp.write(b"\0")

        pc = PointCloud.from_path(path)

    assert pc.declared_points == 3
    assert pc.available_points == 3
    assert pc.is_complete
    assert np.array_equal(pc.pc_data["x"], np.array([1, 4, 7], dtype=np.float32))
