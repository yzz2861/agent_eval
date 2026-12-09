import json
import subprocess
import sys

import numpy as np
import pytest

import h5netcdf
from h5netcdf.dimension_assurance import (
    STATUS_PROVISIONAL,
    STATUS_VERIFIED,
    DimensionAssociationWarning,
    UnprovenDimensionError,
    audit_file,
    inspect_variable,
    read_coordinate_catalog,
    repair_dimension_association,
)


class _Attrs:
    def __init__(self, data=None):
        self.data = dict(data or {})

    def get(self, key, default=None):
        return self.data.get(key, default)


class _Dim:
    def __init__(self, scales=()):
        self.scales = list(scales)

    def __len__(self):
        return len(self.scales)

    def __getitem__(self, index):
        return self.scales[index]


class _Dataset:
    def __init__(self, name, shape, attrs=None, dims=None):
        self.name = name
        self.shape = tuple(shape)
        self.dtype = np.int32
        self.attrs = _Attrs(attrs)
        self.dims = dims or [_Dim() for _ in self.shape]
        self.maxshape = self.shape


class _H5File:
    attrs = _Attrs()

    def __init__(self, datasets):
        self.datasets = datasets

    def visititems(self, callback):
        for name, dataset in self.datasets.items():
            callback(name.lstrip("/"), dataset)

    def __contains__(self, key):
        return key in self.datasets or "/" + key.lstrip("/") in self.datasets

    def __getitem__(self, key):
        if key in self.datasets:
            return self.datasets[key]
        return self.datasets["/" + key.lstrip("/")]


def test_fake_protocol_distinguishes_structural_id_and_length_candidates():
    time = _Dataset(
        "/time",
        (8,),
        {"CLASS": b"DIMENSION_SCALE", "_Netcdf4Dimid": np.array(0, dtype=np.int32)},
    )
    lead = _Dataset(
        "/lead",
        (8,),
        {"CLASS": b"DIMENSION_SCALE", "_Netcdf4Dimid": np.array(1, dtype=np.int32)},
    )
    structural = _Dataset(
        "/rain_id",
        (8,),
        {"_Netcdf4Coordinates": np.array([0], dtype=np.int32)},
        [_Dim()],
    )
    ambiguous = _Dataset("/rain_many", (8,), {}, [_Dim()])
    h5file = _H5File(
        {"time": time, "lead": lead, "rain_id": structural, "rain_many": ambiguous}
    )

    structural_axis = inspect_variable(h5file, "rain_id").axes[0]
    assert structural_axis.status == STATUS_VERIFIED
    assert structural_axis.repair_required is True
    assert structural_axis.coordinate_path == "/time"

    ambiguous_axis = inspect_variable(h5file, "rain_many").axes[0]
    assert ambiguous_axis.status == STATUS_PROVISIONAL
    assert ambiguous_axis.dimension is None
    assert set(ambiguous_axis.tentative_dimensions) == {"lead", "time"}
    assert len(ambiguous_axis.candidates) == 2


def _write_unknown_scale_fixture(
    path,
    *,
    size=8,
    extra_variables=0,
    detach=True,
    keep_coordinate_id=True,
    extra_same_length_source=False,
):
    h5py = pytest.importorskip("h5py")

    with h5netcdf.File(path, "w", libver="latest") as root:
        root.dimensions["time"] = None
        root.create_variable("time", ("time",), np.int32, chunks=(size,), fillvalue=-1)
        root.create_variable("rain", ("time",), np.int32, chunks=(size,), fillvalue=-1)
        for index in range(extra_variables):
            root.create_variable(
                f"other_{index:04d}",
                ("time",),
                np.int32,
                chunks=(size,),
                fillvalue=-1,
            )
        root.resize_dimension("time", size)
        root["time"][:] = np.arange(size, dtype=np.int32)
        root["rain"][:] = 100 + np.arange(size, dtype=np.int32)
        for index in range(extra_variables):
            root[f"other_{index:04d}"][:] = np.arange(size, dtype=np.int32)

    if detach or extra_same_length_source or not keep_coordinate_id:
        with h5py.File(path, "r+") as h5file:
            if detach:
                h5file["rain"].dims[0].detach_scale(h5file["time"])
            if not keep_coordinate_id and "_Netcdf4Coordinates" in h5file["rain"].attrs:
                del h5file["rain"].attrs["_Netcdf4Coordinates"]
            if extra_same_length_source:
                lead = h5file.create_dataset("lead", (size,), dtype="int32")
                lead.make_scale("lead")
                lead.attrs["_Netcdf4Dimid"] = np.array(1, dtype=np.int32)
                lead[:] = np.arange(size, dtype=np.int32)
    return path


def test_unknown_dim_scale_evidence_report_repair_and_reopen(tmp_path):
    path = _write_unknown_scale_fixture(tmp_path / "scale.nc")

    with pytest.raises(ValueError, match="no dimension scale associated"):
        with h5netcdf.File(path, "r") as root:
            root["rain"].dimensions

    with pytest.warns(DimensionAssociationWarning, match="provisional"):
        with h5netcdf.File(path, "r", phony_dims="sort") as root:
            assert root["rain"].dimensions == ("time",)

    catalog = read_coordinate_catalog(path)
    assert [(axis.name, axis.dimid, axis.size) for axis in catalog.axes] == [
        ("time", 0, 8)
    ]

    report = inspect_variable(path, "rain")
    axis = report.axes[0]
    assert axis.status == STATUS_VERIFIED
    assert axis.verified is True
    assert axis.repair_required is True
    assert axis.coordinate_path == "/time"
    assert any(evidence.kind == "netcdf_dimension_id" for evidence in axis.evidence)
    assert report.metadata_bytes <= 256 * 1024
    assert report.dataset_data_reads == 0

    with h5netcdf.File(path, "r") as root:
        variable_report = root["rain"].dimension_association_report
        assert variable_report.axes[0].coordinate_path == "/time"

    result = repair_dimension_association(path, "rain")
    assert result.status == "repaired_verified"
    assert result.h5netcdf_dimensions == ("time",)
    assert result.reopened.internally_consistent is True

    with h5netcdf.File(path, "r") as root:
        assert root["rain"].dimensions == ("time",)
        np.testing.assert_array_equal(root["rain"][:], 100 + np.arange(8))

    reopened = inspect_variable(path, "rain")
    assert reopened.internally_consistent is True
    assert reopened.axes[0].evidence[0].kind == "direct_dimension_scale"


def test_same_length_different_sources_are_not_mixed(tmp_path):
    path = _write_unknown_scale_fixture(
        tmp_path / "mixed-sources.nc",
        keep_coordinate_id=False,
        extra_same_length_source=True,
    )

    catalog = read_coordinate_catalog(path)
    assert {axis.name for axis in catalog.axes} == {"time", "lead"}
    assert len(catalog.for_size(8)) == 2

    report = inspect_variable(path, "rain")
    axis = report.axes[0]
    assert axis.status == STATUS_PROVISIONAL
    assert axis.dimension is None
    assert set(axis.tentative_dimensions) == {"time", "lead"}
    assert len(axis.candidates) == 2

    with pytest.raises(UnprovenDimensionError, match="same-length guess"):
        repair_dimension_association(path, "rain")

    result = repair_dimension_association(path, "rain", coordinate="lead")
    assert result.status == "repaired_verified"
    assert result.h5netcdf_dimensions == ("lead",)
    with h5netcdf.File(path, "r") as root:
        assert root["rain"].dimensions == ("lead",)


def test_2048_same_length_variables_only_one_missing_link_budget(tmp_path, monkeypatch):
    h5py = pytest.importorskip("h5py")
    size = 32
    path = _write_unknown_scale_fixture(
        tmp_path / "large-merged.nc",
        size=size,
        extra_variables=2047,
    )

    data_index_calls = 0
    original_getitem = h5py.Dataset.__getitem__

    def counting_getitem(self, *args, **kwargs):
        nonlocal data_index_calls
        data_index_calls += 1
        return original_getitem(self, *args, **kwargs)

    monkeypatch.setattr(h5py.Dataset, "__getitem__", counting_getitem)
    report = inspect_variable(path, "rain", metadata_budget=256 * 1024)

    assert data_index_calls == 0
    axis = report.axes[0]
    assert axis.status == STATUS_VERIFIED
    assert axis.repair_required is True
    assert report.metadata_bytes <= 256 * 1024

    catalog = read_coordinate_catalog(path)
    assert len(catalog.axes) == 1
    assert catalog.axes[0].name == "time"
    assert catalog.axes[0].size == size

    full_report = audit_file(path, metadata_budget=256 * 1024)
    assert len(full_report.variables) == 2048
    assert full_report.metadata_bytes <= 256 * 1024
    rain_report = full_report.variable("rain")
    assert rain_report.axes[0].repair_required is True
    assert (
        sum(report.internally_consistent for report in full_report.variables.values())
        == 2047
    )

    monkeypatch.undo()
    result = repair_dimension_association(path, "rain")
    assert result.status == "repaired_verified"
    assert result.h5netcdf_dimensions == ("time",)

    with h5netcdf.File(path, "r") as root:
        assert root["rain"].dimensions == ("time",)
        assert root["rain"].shape == (size,)
        np.testing.assert_array_equal(
            root["rain"][:], 100 + np.arange(size, dtype=np.int32)
        )
        assert len(root.variables) == 2049


def test_cli_inspect_and_repair_emits_json(tmp_path):
    pytest.importorskip("h5py")
    path = _write_unknown_scale_fixture(tmp_path / "cli-scale.nc")

    inspect_process = subprocess.run(
        [
            sys.executable,
            "-m",
            "h5netcdf.dimension_assurance",
            "inspect",
            str(path),
            "--variable",
            "rain",
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    inspection = json.loads(inspect_process.stdout)
    assert inspection["name"] == "rain"
    assert inspection["axes"][0]["status"] == STATUS_VERIFIED
    assert inspection["axes"][0]["repair_required"] is True

    repair_process = subprocess.run(
        [
            sys.executable,
            "-m",
            "h5netcdf.dimension_assurance",
            "repair",
            str(path),
            "--variable",
            "rain",
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    repair = json.loads(repair_process.stdout)
    assert repair["status"] == "repaired_verified"
    assert repair["h5netcdf_dimensions"] == ["time"]

    reopen_process = subprocess.run(
        [
            sys.executable,
            "-m",
            "h5netcdf.dimension_assurance",
            "inspect",
            str(path),
            "--variable",
            "rain",
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    reopened = json.loads(reopen_process.stdout)
    assert reopened["internally_consistent"] is True
