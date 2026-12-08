from __future__ import annotations

import json
import tracemalloc
from typing import TYPE_CHECKING, Any, cast

import numpy as np
import pytest

import zarr
from zarr.core.partial_chunks import (
    STATUS_MISSING,
    STATUS_SHORT,
    inspect_partial_chunks,
    read_partial_chunks,
)
from zarr.storage import LocalStore

if TYPE_CHECKING:
    from pathlib import Path


class CountingLocalStore(LocalStore):
    def __init__(self, root: Any, **kwargs: Any) -> None:
        super().__init__(root, **kwargs)
        self.get_sync_keys: list[str] = []

    def get_sync(self, key: str, *, prototype: Any = None, byte_range: Any = None) -> Any:
        self.get_sync_keys.append(key)
        return super().get_sync(key, prototype=prototype, byte_range=byte_range)


class FlakyLocalStore(LocalStore):
    def __init__(self, root: Any, **kwargs: Any) -> None:
        super().__init__(root, **kwargs)
        self.attempts: dict[str, int] = {}
        self.flaky_keys: set[str] = set()

    def with_read_only(self, read_only: bool = False) -> FlakyLocalStore:
        return self

    def get_sync(self, key: str, *, prototype: Any = None, byte_range: Any = None) -> Any:
        self.attempts[key] = self.attempts.get(key, 0) + 1
        if key in self.flaky_keys and self.attempts[key] == 1:
            raise OSError("temporary read failure")
        return super().get_sync(key, prototype=prototype, byte_range=byte_range)


def _make_int32_coordinates(path: Any, coordinate_count: int, chunk_items: int) -> np.ndarray:
    array = zarr.create_array(
        path,
        shape=(coordinate_count,),
        chunks=(chunk_items,),
        dtype="int32",
        compressors=None,
    )
    values = np.arange(coordinate_count, dtype=np.int32)
    array[:] = values
    return values


def test_short_middle_chunk_localizes_and_preserves_edge_chunks(tmp_path: Path) -> None:
    root = tmp_path / "coordinates.zarr"
    expected = _make_int32_coordinates(root, 24, 8)

    middle_path = root / "c" / "1"
    original_middle = middle_path.read_bytes()
    middle_path.write_bytes(original_middle[:-3])

    array = zarr.open_array(root, mode="r")
    report = array.inspect_partial_chunks()

    assert report.read_keys == ("c/0", "c/1", "c/2")
    assert report.complete is False
    first, middle, last = report.chunks

    assert first.status == "complete"
    assert last.status == "complete"
    assert first.value is not None
    assert last.value is not None
    assert np.array_equal(first.value, expected[:8])
    assert np.array_equal(last.value, expected[16:24])

    assert middle.status == STATUS_SHORT
    assert middle.expected_bytes == 32
    assert middle.actual_bytes == 29
    assert middle.missing_bytes == 3
    assert middle.complete_item_count == 7
    assert middle.trailing_byte_count == 1
    assert middle.coordinate_span == (slice(8, 16, 1),)
    assert middle.unavailable_coordinates == (15,)
    assert middle.prefix_value is not None
    assert np.array_equal(middle.prefix_value, expected[8:15])

    assert len(report.issues) == 1
    issue = report.issues[0]
    assert issue.key == "c/1"
    assert issue.chunk_coords == (1,)
    assert issue.coordinates == (15,)
    assert issue.reason == "SHORT_CHUNK_TAIL"
    assert "29 of 32 bytes" in issue.detail
    json.dumps(report.to_dict(), ensure_ascii=False)

    with pytest.raises(ValueError, match="divisor"):
        array[:]
    assert np.array_equal(array[0:8], expected[:8])
    assert np.array_equal(array[16:24], expected[16:24])

    partial = array.read_partial_chunks()
    assert partial.array is None
    assert [value.key for value in partial.values] == ["c/0", "c/2"]
    assert np.array_equal(partial.values[0].array, expected[:8])
    assert np.array_equal(partial.values[1].array, expected[16:24])

    middle_path.write_bytes(original_middle)
    repaired = zarr.open_array(root, mode="r")
    healthy = repaired.read_partial_chunks()
    assert healthy.report.complete is True
    assert np.array_equal(healthy.assemble(), expected)
    assert np.array_equal(repaired[:], expected)


def test_missing_chunk_reports_all_coordinates_instead_of_zero_fill(tmp_path: Path) -> None:
    root = tmp_path / "missing-middle.zarr"
    expected = _make_int32_coordinates(root, 24, 8)
    (root / "c" / "1").unlink()

    report = inspect_partial_chunks(zarr.open_array(root, mode="r"))
    middle = report.chunks[1]

    assert middle.status == STATUS_MISSING
    assert middle.actual_bytes == 0
    assert middle.unavailable_coordinates == tuple(range(8, 16))
    assert report.issues[0].reason == "CHUNK_KEY_MISSING"

    partial = read_partial_chunks(zarr.open_array(root, mode="r"))
    assert [value.key for value in partial.values] == ["c/0", "c/2"]

    readable = zarr.open_array(root, mode="r")
    assert np.array_equal(readable[:8], expected[:8])
    assert np.array_equal(readable[16:], expected[16:])
    assert np.all(readable[8:16] == 0)


def test_adjacent_chunks_retry_independently(tmp_path: Path) -> None:
    root = tmp_path / "retry-coordinates.zarr"
    _make_int32_coordinates(root, 24, 8)

    store = FlakyLocalStore(root)
    store.flaky_keys.update({"c/0", "c/2"})
    array = zarr.open_array(store, mode="r")

    report = inspect_partial_chunks(array, retry_attempts=2, include_values=False)

    assert report.complete is True
    assert report.read_keys == ("c/0", "c/1", "c/2")
    assert store.attempts == {"c/0": 2, "c/1": 1, "c/2": 2}


def test_large_coordinate_query_checks_only_three_64_kib_chunks_with_budget(
    tmp_path: Path,
) -> None:
    coordinate_count = 2_560_000
    chunk_items = 65_536 // np.dtype("int32").itemsize
    first_chunk = 100
    damaged_chunk = 101
    last_chunk = 102

    root = tmp_path / "large-coordinates.zarr"
    store = CountingLocalStore(root)
    values = _make_int32_coordinates(store, coordinate_count, chunk_items)

    damaged_path = root / "c" / str(damaged_chunk)
    original_damaged = damaged_path.read_bytes()
    assert len(original_damaged) == 65_536
    damaged_path.write_bytes(original_damaged[:-3])
    store.get_sync_keys.clear()

    opened = zarr.open_array(store, mode="r")
    selection = slice(first_chunk * chunk_items, (last_chunk + 1) * chunk_items)

    tracemalloc.start()
    try:
        report = inspect_partial_chunks(opened, selection)
        _, peak_allocated = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()

    counting_store = cast(CountingLocalStore, opened.store)
    assert counting_store.get_sync_keys == ["c/100", "c/101", "c/102"]
    assert report.read_keys == ("c/100", "c/101", "c/102")
    assert len(report.chunks) == 3
    assert report.complete is False

    damaged = report.chunks[1]
    assert damaged.status == STATUS_SHORT
    assert damaged.expected_bytes == 65_536
    assert damaged.actual_bytes == 65_533
    assert damaged.missing_bytes == 3
    assert damaged.unavailable_coordinates == (1_671_167,)
    assert peak_allocated <= 512 * 1024, peak_allocated

    partial = read_partial_chunks(opened, selection)
    assert [value.key for value in partial.values] == ["c/100", "c/102"]
    assert np.array_equal(
        partial.values[0].array,
        values[first_chunk * chunk_items : (first_chunk + 1) * chunk_items],
    )
    assert np.array_equal(
        partial.values[1].array,
        values[last_chunk * chunk_items : (last_chunk + 1) * chunk_items],
    )

    damaged_path.write_bytes(original_damaged)
    repaired = read_partial_chunks(zarr.open_array(store, mode="r"), selection)
    assert repaired.report.complete is True
    assert np.array_equal(repaired.assemble(), values[selection])
