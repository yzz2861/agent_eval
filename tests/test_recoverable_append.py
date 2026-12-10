import io
import os
from pathlib import Path

import numpy as np
import pytest

import laspy
from laspy.vlrs.vlrlist import VLRList

NOTE_USER_ID = "recover-test"
NOTE_RECORD_IDS = (42, 43)


def journal_path(path: Path) -> Path:
    return Path(str(path) + ".laspy-append-journal")


def coordinate_triple(n_points: int, x_start: float):
    return (
        np.arange(x_start, x_start + n_points, dtype=np.float64),
        np.arange(x_start + 1000, x_start + 1000 + n_points, dtype=np.float64),
        np.arange(x_start + 2000, x_start + 2000 + n_points, dtype=np.float64),
    )


def write_fixture(
    path: Path,
    *,
    n_points: int = 24,
    note_sizes: tuple[int, int] = (2048, 4096),
    file_version: str = "1.4",
    point_format: int = 6,
) -> tuple[tuple[np.ndarray, np.ndarray, np.ndarray], list[laspy.VLR]]:
    las = laspy.create(point_format=point_format, file_version=file_version)
    x, y, z = coordinate_triple(n_points, 1000.0)
    las.x = x
    las.y = y
    las.z = z

    notes = [
        laspy.VLR(
            NOTE_USER_ID,
            NOTE_RECORD_IDS[0],
            "first note",
            b"A" * note_sizes[0],
        ),
        laspy.VLR(
            NOTE_USER_ID,
            NOTE_RECORD_IDS[1],
            "second note",
            b"B" * note_sizes[1],
        ),
    ]
    if file_version == "1.4":
        las.evlrs = VLRList(notes)
    else:
        las.vlrs = VLRList(notes)

    las.write(path)
    return (x, y, z), notes


def make_batch(n_points: int = 5, *, point_format: int = 6, file_version: str = "1.4"):
    batch = laspy.create(point_format=point_format, file_version=file_version)
    x, y, z = coordinate_triple(n_points, 9000.0)
    batch.x = x
    batch.y = y
    batch.z = z
    return batch.points, (x, y, z)


def assert_cloud_matches(
    path: Path,
    old_coordinates: tuple[np.ndarray, np.ndarray, np.ndarray],
    batch_coordinates: tuple[np.ndarray, np.ndarray, np.ndarray],
    notes: list[laspy.VLR],
    *,
    extended_notes: bool = True,
) -> None:
    las = laspy.read(path)
    old_x, old_y, old_z = old_coordinates
    batch_x, batch_y, batch_z = batch_coordinates
    old_count = len(old_x)
    batch_count = len(batch_x)

    assert las.header.point_count == old_count + batch_count
    np.testing.assert_allclose(np.asarray(las.x)[:old_count], old_x)
    np.testing.assert_allclose(np.asarray(las.y)[:old_count], old_y)
    np.testing.assert_allclose(np.asarray(las.z)[:old_count], old_z)
    np.testing.assert_allclose(np.asarray(las.x)[old_count:], batch_x)
    np.testing.assert_allclose(np.asarray(las.y)[old_count:], batch_y)
    np.testing.assert_allclose(np.asarray(las.z)[old_count:], batch_z)

    assert las.header.x_max == pytest.approx(max(old_x.max(), batch_x.max()))
    assert las.header.y_max == pytest.approx(max(old_y.max(), batch_y.max()))
    assert las.header.z_max == pytest.approx(max(old_z.max(), batch_z.max()))
    assert las.header.x_min == pytest.approx(min(old_x.min(), batch_x.min()))
    assert las.header.y_min == pytest.approx(min(old_y.min(), batch_y.min()))
    assert las.header.z_min == pytest.approx(min(old_z.min(), batch_z.min()))

    records = las.evlrs if extended_notes else las.vlrs
    assert records is not None and len(records) == 2
    for actual, expected in zip(records, notes, strict=True):
        assert actual.user_id == expected.user_id
        assert actual.record_id == expected.record_id
        assert actual.description == expected.description
        assert actual.record_data == expected.record_data


class CountingFaultFile:
    def __init__(
        self,
        path: Path,
        *,
        phase: str | None = None,
        fault_offset: int | None = None,
    ) -> None:
        self._file = path.open("r+b")
        self.name = str(path)
        self.phase = phase
        self.fault_offset = fault_offset
        self.triggered = False
        self.read_bytes = 0
        self.written_bytes = 0
        self.read_calls = 0
        self.write_calls = 0

    def read(self, size: int = -1) -> bytes:
        data = self._file.read(size)
        self.read_calls += 1
        self.read_bytes += len(data)
        return data

    def write(self, data) -> int:
        self.write_calls += 1
        offset = self._file.tell()
        payload = bytes(data)

        if self.phase is not None and not self.triggered:
            matches_region = (
                offset == self.fault_offset
                if self.fault_offset is not None
                else offset == 0 and payload.startswith(b"LASF")
            )
            if matches_region:
                self.triggered = True
                self.phase = None
                written = self._file.write(payload[:2])
                self.written_bytes += written
                raise OSError("injected temporary disk fault")

        written = self._file.write(payload)
        self.written_bytes += written
        return written

    def seek(self, offset: int, whence: int = 0) -> int:
        return self._file.seek(offset, whence)

    def tell(self) -> int:
        return self._file.tell()

    def truncate(self, size: int | None = None) -> int:
        return self._file.truncate(size)

    def flush(self) -> None:
        self._file.flush()

    def fileno(self) -> int:
        return self._file.fileno()

    def seekable(self) -> bool:
        return self._file.seekable()

    def close(self) -> None:
        self._file.close()


@pytest.mark.parametrize("phase", ["point", "vlr", "header"])
def test_fault_in_each_region_restores_old_file_and_appends_once(
    tmp_path: Path, phase: str
) -> None:
    path = tmp_path / "recoverable.las"
    old_coordinates, notes = write_fixture(path)
    batch_points, batch_coordinates = make_batch()

    with laspy.open(path) as reader:
        point_end = reader.header.offset_to_point_data + (
            reader.header.point_count * reader.header.point_format.size
        )
        point_size = reader.header.point_format.size

    batch_bytes = len(batch_points) * point_size
    fault_offsets = {
        "point": point_end,
        "vlr": point_end + batch_bytes,
        "header": None,
    }
    fault_offset = fault_offsets[phase]
    original_bytes = path.read_bytes()
    fault_file = CountingFaultFile(path, phase=phase, fault_offset=fault_offset)

    try:
        appender = laspy.open(fault_file, mode="a", closefd=False)
        if phase == "point":
            with pytest.raises(OSError, match="injected temporary disk fault"):
                appender.append_points(batch_points)
            appender.close()
        else:
            appender.append_points(batch_points)
            with pytest.raises(OSError, match="injected temporary disk fault"):
                appender.close()

        assert fault_file.triggered
        assert path.read_bytes() == original_bytes
        assert not journal_path(path).exists()
    finally:
        fault_file.close()

    with laspy.open(path, mode="a") as retry_appender:
        retry_appender.append_points(batch_points)

    assert_cloud_matches(path, old_coordinates, batch_coordinates, notes)
    assert not journal_path(path).exists()


def test_interrupted_session_journal_is_recovered_by_next_append(
    tmp_path: Path,
) -> None:
    path = tmp_path / "leftover-journal.las"
    old_coordinates, notes = write_fixture(path)
    batch_points, batch_coordinates = make_batch(n_points=3)

    raw_file = path.open("r+b")
    appender = laspy.open(raw_file, mode="a", closefd=False)
    appender.append_points(batch_points)
    raw_file.flush()
    assert journal_path(path).exists()

    del appender
    raw_file.close()

    with laspy.open(path, mode="a") as recovered_appender:
        recovered_appender.append_points(batch_points)

    assert_cloud_matches(path, old_coordinates, batch_coordinates, notes)
    assert not journal_path(path).exists()


class FailingBytesIO(io.BytesIO):
    def __init__(self, raw: bytes) -> None:
        super().__init__(raw)
        self.fail_next_write = False

    def write(self, data) -> int:
        if self.fail_next_write:
            self.fail_next_write = False
            super().write(memoryview(data).cast("B")[:32])
            raise OSError("injected temporary disk fault")
        return super().write(data)


def test_in_memory_evlr_fault_rolls_back_without_sidecar(tmp_path: Path) -> None:
    path = tmp_path / "memory-evlr.las"
    old_coordinates, notes = write_fixture(path, n_points=8, note_sizes=(6, 8))
    batch_points, batch_coordinates = make_batch(n_points=2)
    raw = path.read_bytes()
    stream = FailingBytesIO(raw)

    appender = laspy.open(stream, mode="a", closefd=False)
    appender.append_points(batch_points)
    stream.fail_next_write = True
    with pytest.raises(OSError, match="injected temporary disk fault"):
        appender.close()

    assert stream.getvalue() == raw
    restored = laspy.read(io.BytesIO(stream.getvalue()))
    assert restored.header.point_count == len(old_coordinates[0])
    assert [(vlr.record_id, vlr.record_data) for vlr in restored.evlrs] == [
        (note.record_id, note.record_data) for note in notes
    ]

    retry_stream = io.BytesIO(raw)
    with laspy.open(retry_stream, mode="a", closefd=False) as retry_appender:
        retry_appender.append_points(batch_points)
    retry_stream.seek(0)
    final = laspy.read(retry_stream)

    assert final.header.point_count == len(old_coordinates[0]) + len(
        batch_coordinates[0]
    )
    np.testing.assert_allclose(
        np.asarray(final.x)[len(old_coordinates[0]) :], batch_coordinates[0]
    )
    assert [(vlr.record_id, vlr.record_data) for vlr in final.evlrs] == [
        (note.record_id, note.record_data) for note in notes
    ]
    assert not journal_path(path).exists()


def test_classic_las_two_regular_vlrs_are_preserved(tmp_path: Path) -> None:
    path = tmp_path / "classic.las"
    old_coordinates, notes = write_fixture(
        path,
        n_points=12,
        note_sizes=(128, 256),
        file_version="1.2",
        point_format=0,
    )
    batch_points, batch_coordinates = make_batch(
        n_points=3, point_format=0, file_version="1.2"
    )

    with laspy.open(path, mode="a") as appender:
        appender.append_points(batch_points)

    assert_cloud_matches(
        path,
        old_coordinates,
        batch_coordinates,
        notes,
        extended_notes=False,
    )


@pytest.mark.skipif(
    os.environ.get("LASPY_RUN_LARGE_RECOVERY") != "1",
    reason="Set LASPY_RUN_LARGE_RECOVERY=1 for the 64 MiB fixture check.",
)
def test_large_point_region_and_note_region_io_budget(tmp_path: Path) -> None:
    path = tmp_path / "large-recovery.las"
    point_size = 30
    target_point_bytes = 64 * 1024 * 1024
    n_points = target_point_bytes // point_size
    note_payload_size = 32 * 1024

    old_coordinates, notes = write_fixture(
        path,
        n_points=n_points,
        note_sizes=(note_payload_size, note_payload_size),
    )
    batch_points, batch_coordinates = make_batch(n_points=4)

    crasher = CountingFaultFile(path)
    crashed_appender = laspy.open(crasher, mode="a", closefd=False)
    crashed_appender.append_points(batch_points)
    crasher.flush()
    assert journal_path(path).exists()
    del crashed_appender
    crasher.close()

    meter = CountingFaultFile(path)
    recovered_appender = laspy.open(meter, mode="a", closefd=False)
    recovered_appender.append_points(batch_points)
    recovered_appender.close()
    meter.close()

    assert meter.read_bytes < 512 * 1024, (
        meter.read_bytes,
        meter.written_bytes,
    )
    assert meter.written_bytes < 512 * 1024, (
        meter.read_bytes,
        meter.written_bytes,
    )

    las = laspy.read(path)
    assert las.header.point_count == n_points + len(batch_coordinates[0])
    np.testing.assert_allclose(np.asarray(las.x)[n_points:], batch_coordinates[0])
    assert [(v.record_id, len(v.record_data)) for v in las.evlrs] == [
        (42, note_payload_size),
        (43, note_payload_size),
    ]
    assert not journal_path(path).exists()
