import os

import fsspec
import pandas as pd
import pytest

from fastparquet import ParquetFile, write
from fastparquet.util import join_path
from .util import tempdir


def test_catalogue_detects_same_name_same_size_replacement(tempdir):
    path = os.path.join(tempdir, "measurements")
    data = pd.DataFrame({
        "batch": ["a"] * 4,
        "value": range(4),
    })
    write(path, data, file_scheme="hive", row_group_offsets=1,
          write_index=False)

    old = ParquetFile(path)
    old_catalogue = old.catalogue()
    replacement = pd.DataFrame({
        "batch": ["b", "b", "b", "a"],
        "value": [10, 11, 12, 3],
    })
    assert old.to_pandas(columns=["value"]).value.tolist() == [0, 1, 2, 3]

    write(path, replacement, file_scheme="hive", row_group_offsets=1,
          write_index=False)

    current = ParquetFile(path)
    new_catalogue = current.catalogue()
    old_sizes = {entry["path"]: entry["size"] for entry in old_catalogue}
    new_sizes = {entry["path"]: entry["size"] for entry in new_catalogue}
    assert old_sizes == new_sizes
    assert old_catalogue.paths == new_catalogue.paths

    mismatch = current.check_catalogue(old_catalogue, row_groups=[0])
    assert len(mismatch) == 1
    assert mismatch[0]["path"] == new_catalogue.entries[0]["path"]
    assert mismatch[0]["reason"] == "generation"
    assert mismatch[0]["old"]["row_groups"][0]["digest"] != (
        mismatch[0]["new"]["row_groups"][0]["digest"])
    assert mismatch[0]["old"]["size"] == mismatch[0]["new"]["size"]
    assert mismatch[0]["old"]["row_groups"][0]["index"] == 0

    comparison = current.compare_catalogues(old_catalogue, new_catalogue)
    assert len(comparison) == 3
    assert [item["path"] for item in comparison] == old_catalogue.paths[:3]
    old_indices = [item["old"]["row_groups"][0]["index"]
                   for item in comparison]
    assert old_indices == [0, 1, 2]
    assert old_catalogue.verify(old_catalogue)
    assert not old_catalogue.verify(new_catalogue)

    reopened_old = ParquetFile(path)
    assert reopened_old.check_catalogue(old_catalogue, row_groups=[0]) == mismatch
    reopened_new = ParquetFile(path)
    assert reopened_new.verify_catalogue(new_catalogue)
    assert reopened_new[3].to_pandas().value.tolist() == [3]
    assert current[3].to_pandas().value.tolist() == [3]
    assert current.check_catalogue(old_catalogue, row_groups=[3]) == []


def test_catalogue_reads_only_selected_ranges(tempdir):
    class CountingFileSystem(fsspec.implementations.local.LocalFileSystem):
        def __init__(self):
            super().__init__()
            self.reads = []

        def cat_file(self, path, start=None, end=None, **kwargs):
            self.reads.append((self._strip_protocol(path), start, end))
            return super().cat_file(path, start=start, end=end, **kwargs)

    path = os.path.join(tempdir, "thousand-partitions")
    data = pd.DataFrame({
        "value": range(1000),
        "partition": [f"p={index}" for index in range(1000)],
    })
    write(path, data, file_scheme="hive", row_group_offsets=1,
          partition_on=["partition"], write_index=False)

    fs = CountingFileSystem()
    pf = ParquetFile(path, fs=fs)
    selected = [3, 17, 256, 401, 512, 680, 777, 812, 900, 999]
    catalogue = pf.catalogue(row_groups=selected)

    read_files = {read[0] for read in fs.reads}
    expected_files = {
        pf.row_group_filename(pf.row_groups[index]) for index in selected
    }
    assert len(catalogue) == 10
    assert read_files == expected_files
    assert len(read_files) == 10

    expected_ranges = {
        pf.row_group_filename(pf.row_groups[index]):
        ParquetFile._row_group_ranges(pf.row_groups[index])
        for index in selected
    }
    observed_ranges = {}
    for read_path, start, end in fs.reads:
        observed_ranges.setdefault(read_path, []).append((start, end))

    for read_path, ranges in observed_ranges.items():
        assert tuple(sorted(ranges)) == tuple(sorted(expected_ranges[read_path]))

    assert catalogue.paths == sorted(expected_files)
    assert catalogue.row_groups == selected
    assert set(catalogue.generations) == expected_files
    assert all(item["num_rows"] == 1
               for generation in catalogue.generations.values()
               for item in generation["row_groups"])


def test_catalogue_reports_path_rows_and_columns(tempdir):
    path = os.path.join(tempdir, "row-groups")
    data = pd.DataFrame({"value": range(4), "label": list("abcd")})
    write(path, data, file_scheme="hive", row_group_offsets=1,
          write_index=False)

    catalogue = ParquetFile(path).catalogue(row_groups=[1, 2])

    assert [entry["row_group"] for entry in catalogue] == [1, 2]
    assert all(entry["num_rows"] == 1 for entry in catalogue)
    assert [entry["columns"] for entry in catalogue] == [
        ["value", "label"],
        ["value", "label"],
    ]
    assert all(entry["ranges"] for entry in catalogue)
    with pytest.raises(IndexError):
        ParquetFile(path).catalogue(row_groups=[4])


def test_catalogue_works_with_custom_open_with(tempdir):
    path = os.path.join(tempdir, "custom-open")
    data = pd.DataFrame({"value": range(4), "label": list("abcd")})
    write(path, data, file_scheme="hive", row_group_offsets=1,
          write_index=False)

    reads = []
    data_reads = []

    def tracked_open(path, mode="rb"):
        infile = open(path, mode)
        original_seek = infile.seek
        original_read = infile.read

        def tracked_seek(offset, whence=0):
            result = original_seek(offset, whence)
            reads.append((path, infile.tell()))
            return result

        def tracked_read(size=-1):
            result = original_read(size)
            data_reads.append((path, len(result)))
            return result

        infile.seek = tracked_seek
        infile.read = tracked_read
        return infile

    pf = ParquetFile(join_path(path, "_metadata"), open_with=tracked_open)
    assert not hasattr(pf, "fs")
    reads.clear()
    data_reads.clear()

    catalogue = pf.catalogue(row_groups=[0, 2])
    assert catalogue.row_groups == [0, 2]
    expected = ParquetFile._row_group_ranges(pf.row_groups[0])
    expected += ParquetFile._row_group_ranges(pf.row_groups[2])
    assert sum(length for _, length in data_reads) == sum(
        end - start for start, end in expected)
    assert len(data_reads) <= len(expected)

    reads.clear()
    data_reads.clear()
    assert pf.verify_catalogue(catalogue)
    assert pf.check_catalogue(catalogue, row_groups=[0]) == []
    assert reads


def test_catalogue_handles_compressed_column_chunks(tempdir):
    path = os.path.join(tempdir, "compressed")
    data = pd.DataFrame({
        "value": range(100),
        "label": [str(index) for index in range(100)],
    })
    write(path, data, file_scheme="hive", row_group_offsets=10,
          compression="GZIP", write_index=False)

    pf = ParquetFile(path)
    catalogue = pf.catalogue(row_groups=[0, 3, 9])

    assert catalogue.row_groups == [0, 3, 9]
    assert all(entry["ranges"] for entry in catalogue)
    assert pf.verify_catalogue(catalogue)
    assert pf.check_catalogue(catalogue, row_groups=[3]) == []
