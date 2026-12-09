"""Evidence-graded dimension association for incomplete NetCDF/HDF5 files.

A missing HDF5 dimension-scale link has two observable states:

* a direct scale reference or a NetCDF dimension ID proves the intended axis;
* equal length alone only makes a coordinate a provisional candidate.

The report keeps those classes separate. Repair is performed only when
structural evidence identifies the source axis; a unique same-length guess is
reported but not silently written back.
"""

from __future__ import annotations

import json
import os
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import numpy as np

DEFAULT_METADATA_BUDGET = 256 * 1024

DIMENSION_SCALE_CLASS = b"DIMENSION_SCALE"
NETCDF4_DIMID = "_Netcdf4Dimid"
NETCDF4_COORDINATES = "_Netcdf4Coordinates"

STATUS_VERIFIED = "verified"
STATUS_PROVISIONAL = "provisional"
STATUS_UNRESOLVED = "unresolved"

EVIDENCE_DIRECT_SCALE = "direct_dimension_scale"
EVIDENCE_SCALE_IDENTITY = "dimension_scale_identity"
EVIDENCE_NETCDF_DIMID = "netcdf_dimension_id"
EVIDENCE_SHAPE_MATCH = "same_length_candidate"
EVIDENCE_OPERATOR = "operator_confirmed_coordinate"


class DimensionAssuranceError(Exception):
    """Base class for dimension association inspection and repair errors."""


class UnprovenDimensionError(DimensionAssuranceError):
    """No structural evidence is sufficient to select a coordinate axis."""


class MetadataBudgetExceeded(DimensionAssuranceError):
    """Decoded metadata exceeded the configured bounded budget."""


class RepairVerificationError(DimensionAssuranceError):
    """The repaired file did not reopen with a consistent association."""


class DimensionAssociationWarning(UserWarning):
    """A dimension name was inferred without direct structural proof."""


def _attribute_byte_size(value: Any) -> int:
    if value is None:
        return 0
    if isinstance(value, (bytes, bytearray, memoryview)):
        return len(value)
    if isinstance(value, str):
        return len(value.encode("utf-8", errors="surrogateescape"))
    if isinstance(value, np.ndarray):
        try:
            return int(value.nbytes)
        except Exception:
            return int(value.shape[0]) * 8
    if isinstance(value, np.generic):
        try:
            return int(value.dtype.itemsize)
        except Exception:
            return 8
    if isinstance(value, (list, tuple)):
        return sum(_attribute_byte_size(item) for item in value)
    if hasattr(value, "nbytes"):
        try:
            return int(value.nbytes)
        except Exception:
            pass
    return 8


class MetadataMeter:
    """Count only metadata decoded while inspecting associations."""

    def __init__(self, budget_bytes: int = DEFAULT_METADATA_BUDGET):
        self.budget_bytes = int(budget_bytes)
        self.metadata_bytes = 0
        self.attribute_reads = 0
        self.scale_link_reads = 0
        self.dataset_data_reads = 0

    def count_attribute(self, value: Any) -> None:
        self.attribute_reads += 1
        self.metadata_bytes += _attribute_byte_size(value)
        if self.metadata_bytes > self.budget_bytes:
            raise MetadataBudgetExceeded(
                f"dimension metadata decoding exceeded {self.budget_bytes} bytes "
                f"(used {self.metadata_bytes} bytes)"
            )

    def count_scale_link(self) -> None:
        self.scale_link_reads += 1


def _jsonable(value: Any) -> Any:
    if hasattr(value, "to_dict"):
        return value.to_dict()
    if isinstance(value, dict):
        return {str(key): _jsonable(item) for key, item in value.items()}
    if isinstance(value, (tuple, list)):
        return [_jsonable(item) for item in value]
    if isinstance(value, np.integer):
        return int(value)
    if isinstance(value, np.floating):
        return float(value)
    if isinstance(value, np.ndarray):
        return value.tolist()
    if isinstance(value, (bytes, bytearray)):
        return value.decode("utf-8", errors="replace")
    return value


@dataclass(frozen=True)
class CoordinateAxis:
    """One independently readable coordinate/dimension scale source."""

    name: str
    path: str
    dimid: int | None
    size: int
    dtype: str | None = None
    ndim: int = 1
    unlimited: bool = False
    source: str = "hdf5_dimension_scale"
    metadata_bytes: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "path": self.path,
            "dimid": self.dimid,
            "size": self.size,
            "dtype": self.dtype,
            "ndim": self.ndim,
            "unlimited": self.unlimited,
            "source": self.source,
            "metadata_bytes": self.metadata_bytes,
        }


class CoordinateCatalog:
    """Stable coordinate axes read from dimension-scale metadata only."""

    def __init__(
        self,
        axes: Iterable[CoordinateAxis] = (),
        *,
        metadata_bytes: int = 0,
        attribute_reads: int = 0,
    ):
        self.axes: tuple[CoordinateAxis, ...] = tuple(axes)
        self.metadata_bytes = int(metadata_bytes)
        self.attribute_reads = int(attribute_reads)
        self._by_path = {axis.path: axis for axis in self.axes}
        self._by_dimid = {
            axis.dimid: axis for axis in self.axes if axis.dimid is not None
        }
        self._by_name: dict[str, tuple[CoordinateAxis, ...]] = {}
        for axis in self.axes:
            self._by_name.setdefault(axis.name, ())
            self._by_name[axis.name] = self._by_name[axis.name] + (axis,)

    def get(
        self,
        *,
        path: str | None = None,
        name: str | None = None,
        dimid: int | None = None,
    ) -> CoordinateAxis | None:
        if path is not None:
            normalized = path if path.startswith("/") else "/" + path.lstrip("/")
            if normalized in self._by_path:
                return self._by_path[normalized]
            return self._by_path.get(path)
        if dimid is not None:
            return self._by_dimid.get(int(dimid))
        if name is not None:
            matches = self._by_name.get(name, ())
            return matches[0] if len(matches) == 1 else None
        return None

    def by_name(self, name: str) -> tuple[CoordinateAxis, ...]:
        return self._by_name.get(name, ())

    def for_size(self, size: int) -> tuple[CoordinateAxis, ...]:
        return tuple(axis for axis in self.axes if axis.size == int(size))

    def __len__(self) -> int:
        return len(self.axes)

    def __iter__(self):
        return iter(self.axes)

    def to_dict(self) -> dict[str, Any]:
        return {
            "axes": [axis.to_dict() for axis in self.axes],
            "metadata_bytes": self.metadata_bytes,
            "attribute_reads": self.attribute_reads,
        }


@dataclass(frozen=True)
class Evidence:
    """One observable fact supporting or weakening an association."""

    kind: str
    detail: str
    source: str | None = None
    strength: float = 0.0
    metadata_bytes: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "detail": self.detail,
            "source": self.source,
            "strength": self.strength,
            "metadata_bytes": self.metadata_bytes,
        }


@dataclass(frozen=True)
class CoordinateCandidate:
    """A length-based or explicitly supplied coordinate candidate."""

    coordinate: CoordinateAxis
    reason: str
    shape_match: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "coordinate": self.coordinate.to_dict(),
            "reason": self.reason,
            "shape_match": self.shape_match,
        }


@dataclass(frozen=True)
class AxisAssociation:
    """Association result for one variable axis."""

    axis: int
    shape_size: int
    dimension: str | None
    status: str
    verified: bool
    provisional: bool
    evidence: tuple[Evidence, ...] = ()
    candidates: tuple[CoordinateCandidate, ...] = ()
    warnings: tuple[str, ...] = ()
    coordinate_path: str | None = None
    tentative_dimensions: tuple[str, ...] = ()
    repair_required: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "axis": self.axis,
            "shape_size": self.shape_size,
            "dimension": self.dimension,
            "status": self.status,
            "verified": self.verified,
            "provisional": self.provisional,
            "coordinate_path": self.coordinate_path,
            "tentative_dimensions": list(self.tentative_dimensions),
            "repair_required": self.repair_required,
            "evidence": [item.to_dict() for item in self.evidence],
            "candidates": [item.to_dict() for item in self.candidates],
            "warnings": list(self.warnings),
        }


@dataclass
class VariableAssociationReport:
    """Evidence report for one variable."""

    path: str
    name: str
    shape: tuple[int, ...]
    axes: tuple[AxisAssociation, ...]
    metadata_bytes: int = 0
    attribute_reads: int = 0
    scale_link_reads: int = 0
    dataset_data_reads: int = 0

    @property
    def dimensions(self) -> tuple[str | None, ...]:
        return tuple(axis.dimension for axis in self.axes)

    @property
    def verified_dimensions(self) -> tuple[str, ...]:
        return tuple(
            axis.dimension
            for axis in self.axes
            if axis.status == STATUS_VERIFIED and axis.dimension is not None
        )

    @property
    def provisional_dimensions(self) -> tuple[str, ...]:
        result: list[str] = []
        for axis in self.axes:
            if axis.tentative_dimensions:
                result.extend(axis.tentative_dimensions)
            elif axis.provisional and axis.dimension:
                result.append(axis.dimension)
        return tuple(result)

    @property
    def unresolved_axes(self) -> tuple[int, ...]:
        return tuple(
            axis.axis for axis in self.axes if axis.status == STATUS_UNRESOLVED
        )

    @property
    def all_verified(self) -> bool:
        return bool(self.axes) and all(
            axis.status == STATUS_VERIFIED for axis in self.axes
        )

    @property
    def internally_consistent(self) -> bool:
        return self.all_verified and not any(axis.repair_required for axis in self.axes)

    def require_verified(self) -> None:
        problems = [
            f"axis {axis.axis}: {axis.status}"
            for axis in self.axes
            if axis.status != STATUS_VERIFIED
        ]
        if problems:
            raise DimensionAssuranceError(
                f"variable {self.name!r} has unproven dimension associations: "
                + "; ".join(problems)
            )

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "name": self.name,
            "shape": list(self.shape),
            "dimensions": list(self.dimensions),
            "verified_dimensions": list(self.verified_dimensions),
            "provisional_dimensions": list(self.provisional_dimensions),
            "unresolved_axes": list(self.unresolved_axes),
            "internally_consistent": self.internally_consistent,
            "metadata_bytes": self.metadata_bytes,
            "attribute_reads": self.attribute_reads,
            "scale_link_reads": self.scale_link_reads,
            "dataset_data_reads": self.dataset_data_reads,
            "axes": [axis.to_dict() for axis in self.axes],
        }


@dataclass
class DimensionAuditReport:
    """Coordinate catalog and per-variable association results."""

    path: str
    coordinate_catalog: CoordinateCatalog
    variables: dict[str, VariableAssociationReport] = field(default_factory=dict)
    metadata_budget_bytes: int = DEFAULT_METADATA_BUDGET
    metadata_bytes: int = 0
    attribute_reads: int = 0
    dataset_data_reads: int = 0

    @property
    def verified_variables(self) -> tuple[str, ...]:
        return tuple(
            name for name, report in self.variables.items() if report.all_verified
        )

    @property
    def provisional_variables(self) -> tuple[str, ...]:
        return tuple(
            name
            for name, report in self.variables.items()
            if report.provisional_dimensions
        )

    @property
    def unresolved_variables(self) -> tuple[str, ...]:
        return tuple(
            name for name, report in self.variables.items() if report.unresolved_axes
        )

    def variable(self, name_or_path: str) -> VariableAssociationReport:
        if name_or_path in self.variables:
            return self.variables[name_or_path]
        normalized = "/" + name_or_path.lstrip("/")
        for report in self.variables.values():
            if report.path == normalized or report.name == name_or_path:
                return report
        raise KeyError(name_or_path)

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "metadata_budget_bytes": self.metadata_budget_bytes,
            "metadata_bytes": self.metadata_bytes,
            "attribute_reads": self.attribute_reads,
            "dataset_data_reads": self.dataset_data_reads,
            "coordinate_catalog": self.coordinate_catalog.to_dict(),
            "variables": {
                name: report.to_dict() for name, report in self.variables.items()
            },
            "verified_variables": list(self.verified_variables),
            "provisional_variables": list(self.provisional_variables),
            "unresolved_variables": list(self.unresolved_variables),
        }

    def to_json(self, indent: int | None = 2) -> str:
        return json.dumps(self.to_dict(), ensure_ascii=False, indent=indent)


@dataclass(frozen=True)
class RepairReport:
    """Result of a proven association repair and reopen verification."""

    path: str
    variable: str
    axis: int
    coordinate_path: str
    status: str
    evidence_used: tuple[Evidence, ...]
    before: VariableAssociationReport
    repaired: VariableAssociationReport
    reopened: VariableAssociationReport
    h5netcdf_dimensions: tuple[str | None, ...]
    changes: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "variable": self.variable,
            "axis": self.axis,
            "coordinate_path": self.coordinate_path,
            "status": self.status,
            "evidence_used": [item.to_dict() for item in self.evidence_used],
            "before": self.before.to_dict(),
            "repaired": self.repaired.to_dict(),
            "reopened": self.reopened.to_dict(),
            "h5netcdf_dimensions": list(self.h5netcdf_dimensions),
            "changes": _jsonable(self.changes),
        }

    def to_json(self, indent: int | None = 2) -> str:
        return json.dumps(self.to_dict(), ensure_ascii=False, indent=indent)


def _is_dataset(obj: Any) -> bool:
    return hasattr(obj, "shape") and hasattr(obj, "attrs") and hasattr(obj, "dims")


def _is_group_like(obj: Any) -> bool:
    return hasattr(obj, "visititems") and hasattr(obj, "attrs")


def _open_h5(path: str | os.PathLike[str], mode: str = "r"):
    import h5py

    return h5py.File(os.fspath(path), mode)


def _resolve_h5_source(source: Any):
    if hasattr(source, "_h5ds"):
        dataset = source._h5ds
        root = getattr(getattr(source, "_root", None), "_h5file", None)
        return root or dataset.file, dataset, False
    if hasattr(source, "_h5file"):
        return source._h5file, None, False
    if _is_group_like(source):
        return source, None, False
    if isinstance(source, (str, os.PathLike)):
        return _open_h5(source, "r"), None, True
    raise TypeError(
        "source must be a path, h5py File/Dataset, h5netcdf File, or "
        "h5netcdf Variable"
    )


def _read_attr(dataset: Any, name: str, meter: MetadataMeter | None = None) -> Any:
    try:
        value = dataset.attrs.get(name)
    except Exception:
        return None
    if value is not None and meter is not None:
        meter.count_attribute(value)
    return value


def _as_int_tuple(value: Any) -> tuple[int, ...]:
    if value is None:
        return ()
    if isinstance(value, np.ndarray):
        if value.ndim == 0:
            return (int(value.item()),)
        return tuple(int(item) for item in value.flatten())
    if isinstance(value, (list, tuple)):
        result = []
        for item in value:
            if isinstance(item, np.ndarray) and item.ndim == 0:
                result.append(int(item.item()))
            else:
                result.append(int(item))
        return tuple(result)
    if isinstance(value, (np.integer, int)):
        return (int(value),)
    return ()


def _coordinate_from_dataset(
    path: str, dataset: Any, meter: MetadataMeter
) -> CoordinateAxis:
    dimid_value = _read_attr(dataset, NETCDF4_DIMID, meter)
    dimids = _as_int_tuple(dimid_value)
    shape = tuple(int(size) for size in getattr(dataset, "shape", ()))
    maxshape = getattr(dataset, "maxshape", None)
    unlimited = bool(maxshape is not None and len(maxshape) > 0 and maxshape[0] is None)
    return CoordinateAxis(
        name=path.rstrip("/").split("/")[-1],
        path=path,
        dimid=dimids[0] if dimids else None,
        size=shape[0] if shape else 0,
        dtype=str(getattr(dataset, "dtype", "")),
        ndim=len(shape),
        unlimited=unlimited,
        metadata_bytes=meter.metadata_bytes,
    )


def read_coordinate_catalog(
    source: Any,
    *,
    meter: MetadataMeter | None = None,
    metadata_budget: int = DEFAULT_METADATA_BUDGET,
) -> CoordinateCatalog:
    """Read the independent coordinate/dimension-scale inventory.

    Only dataset metadata and dimension-scale attributes are decoded. Coordinate
    array values and variable data chunks are never read by this function.
    """
    meter = meter or MetadataMeter(metadata_budget)
    h5file, _, close_h5 = _resolve_h5_source(source)
    axes: list[CoordinateAxis] = []
    try:

        def visit(name: str, obj: Any) -> None:
            if not _is_dataset(obj):
                return
            path = "/" + str(name).lstrip("/")
            class_value = _read_attr(obj, "CLASS", meter)
            is_scale = class_value == DIMENSION_SCALE_CLASS or (
                isinstance(class_value, str)
                and class_value == DIMENSION_SCALE_CLASS.decode("ascii")
            )
            if is_scale:
                axes.append(_coordinate_from_dataset(path, obj, meter))

        h5file.visititems(visit)
    finally:
        if close_h5:
            h5file.close()
    axes.sort(key=lambda axis: axis.path)
    return CoordinateCatalog(
        axes,
        metadata_bytes=meter.metadata_bytes,
        attribute_reads=meter.attribute_reads,
    )


def _direct_scale_links(
    dataset: Any, axis: int, meter: MetadataMeter
) -> tuple[list[Any], list[str]]:
    links: list[Any] = []
    paths: list[str] = []
    dimensions = getattr(dataset, "dims", None)
    if dimensions is None or axis >= len(dimensions):
        return links, paths
    dimension = dimensions[axis]
    try:
        scale_count = len(dimension)
    except Exception:
        return links, paths
    for index in range(scale_count):
        try:
            scale = dimension[index]
        except Exception:
            continue
        meter.count_scale_link()
        links.append(scale)
        path = getattr(scale, "name", None)
        if path:
            paths.append(str(path))
    return links, paths


def _candidate_from_axis(axis: CoordinateAxis, reason: str) -> CoordinateCandidate:
    return CoordinateCandidate(coordinate=axis, reason=reason, shape_match=True)


def _is_dimension_scale_class(class_value: Any) -> bool:
    return class_value == DIMENSION_SCALE_CLASS or (
        isinstance(class_value, str)
        and class_value == DIMENSION_SCALE_CLASS.decode("ascii")
    )


def _inspect_axis(
    dataset: Any,
    axis: int,
    shape_size: int,
    catalog: CoordinateCatalog,
    meter: MetadataMeter,
) -> AxisAssociation:
    evidence: list[Evidence] = []
    warnings: list[str] = []
    candidates: list[CoordinateCandidate] = []
    tentative: list[str] = []

    class_value = _read_attr(dataset, "CLASS", meter)
    if _is_dimension_scale_class(class_value):
        path = str(getattr(dataset, "name", "/"))
        axis_info = catalog.get(path=path)
        name = axis_info.name if axis_info else path.rstrip("/").split("/")[-1]
        evidence.append(
            Evidence(
                EVIDENCE_SCALE_IDENTITY,
                f"dataset {path} is itself a NetCDF/HDF5 dimension scale",
                source=path,
                strength=1.0,
            )
        )
        return AxisAssociation(
            axis=axis,
            shape_size=shape_size,
            dimension=name,
            status=STATUS_VERIFIED,
            verified=True,
            provisional=False,
            evidence=tuple(evidence),
            coordinate_path=path,
        )

    links, direct_paths = _direct_scale_links(dataset, axis, meter)
    if len(direct_paths) == 1:
        path = direct_paths[0]
        coordinate = catalog.get(path=path)
        if coordinate is None and links:
            coordinate = _coordinate_from_dataset(path, links[0], meter)
        name = coordinate.name if coordinate else path.rstrip("/").split("/")[-1]
        evidence.append(
            Evidence(
                EVIDENCE_DIRECT_SCALE,
                f"axis {axis} carries a direct dimension-scale reference to {path}",
                source=path,
                strength=1.0,
                metadata_bytes=meter.metadata_bytes,
            )
        )
        if coordinate is not None and coordinate.size != shape_size:
            warnings.append(
                f"scale {path} has size {coordinate.size}, but variable axis has "
                f"size {shape_size}"
            )
        return AxisAssociation(
            axis=axis,
            shape_size=shape_size,
            dimension=name,
            status=STATUS_VERIFIED,
            verified=True,
            provisional=False,
            evidence=tuple(evidence),
            warnings=tuple(warnings),
            coordinate_path=path,
        )

    if len(direct_paths) > 1:
        for path in direct_paths:
            coordinate = catalog.get(path=path)
            if coordinate is None:
                coordinate = CoordinateAxis(
                    name=path.rstrip("/").split("/")[-1],
                    path=path,
                    dimid=None,
                    size=shape_size,
                )
            candidates.append(
                CoordinateCandidate(
                    coordinate=coordinate,
                    reason="multiple attached dimension scales",
                    shape_match=coordinate.size == shape_size,
                )
            )
            tentative.append(coordinate.name)
        evidence.append(
            Evidence(
                EVIDENCE_DIRECT_SCALE,
                f"axis {axis} has {len(direct_paths)} attached scales; order is not "
                "proof of the NetCDF dimension identity",
                source=str(getattr(dataset, "name", None)),
                strength=0.4,
            )
        )
        warnings.append(
            "multiple dimension-scale sources are attached; no unique result"
        )
        return AxisAssociation(
            axis=axis,
            shape_size=shape_size,
            dimension=None,
            status=STATUS_UNRESOLVED,
            verified=False,
            provisional=True,
            evidence=tuple(evidence),
            candidates=tuple(candidates),
            warnings=tuple(warnings),
            tentative_dimensions=tuple(tentative),
        )

    coordinates_attr = _read_attr(dataset, NETCDF4_COORDINATES, meter)
    coordinate_ids = _as_int_tuple(coordinates_attr)
    if axis < len(coordinate_ids):
        dimid = coordinate_ids[axis]
        coordinate = catalog.get(dimid=dimid)
        evidence.append(
            Evidence(
                EVIDENCE_NETCDF_DIMID,
                f"{NETCDF4_COORDINATES}[{axis}] records dimension id {dimid}",
                source=str(getattr(dataset, "name", None)),
                strength=0.9,
            )
        )
        if coordinate is not None:
            if coordinate.size == shape_size:
                warnings.append(
                    "NetCDF dimension id proves the logical coordinate source, "
                    "but the HDF5 scale link is absent and must be repaired"
                )
                return AxisAssociation(
                    axis=axis,
                    shape_size=shape_size,
                    dimension=coordinate.name,
                    status=STATUS_VERIFIED,
                    verified=True,
                    provisional=False,
                    evidence=tuple(evidence),
                    coordinate_path=coordinate.path,
                    repair_required=True,
                )
            candidates.append(
                CoordinateCandidate(
                    coordinate=coordinate,
                    reason="NetCDF dimension id but length mismatch",
                    shape_match=False,
                )
            )
            warnings.append(
                f"dimension id {dimid} maps to {coordinate.path} of size "
                f"{coordinate.size}, expected axis size {shape_size}"
            )

    same_length = catalog.for_size(shape_size)
    evidence.append(
        Evidence(
            EVIDENCE_SHAPE_MATCH,
            f"{len(same_length)} independent coordinate axis/axes have length "
            f"{shape_size}",
            strength=0.15,
        )
    )
    for coordinate in same_length:
        candidates.append(_candidate_from_axis(coordinate, "same stored length"))
        tentative.append(coordinate.name)

    if len(same_length) == 1:
        coordinate = same_length[0]
        warnings.append(
            "length equality is provisional evidence only; it cannot distinguish "
            "same-length axes from different sources"
        )
        return AxisAssociation(
            axis=axis,
            shape_size=shape_size,
            dimension=coordinate.name,
            status=STATUS_PROVISIONAL,
            verified=False,
            provisional=True,
            evidence=tuple(evidence),
            candidates=tuple(candidates),
            warnings=tuple(warnings),
            coordinate_path=coordinate.path,
            tentative_dimensions=(coordinate.name,),
        )

    if len(same_length) > 1:
        warnings.append(
            "multiple same-length coordinate sources exist; their identities "
            "must not be mixed"
        )
        return AxisAssociation(
            axis=axis,
            shape_size=shape_size,
            dimension=None,
            status=STATUS_PROVISIONAL,
            verified=False,
            provisional=True,
            evidence=tuple(evidence),
            candidates=tuple(candidates),
            warnings=tuple(warnings),
            tentative_dimensions=tuple(tentative),
        )

    warnings.append(
        "no coordinate axis has the required length and no structural ID remains"
    )
    return AxisAssociation(
        axis=axis,
        shape_size=shape_size,
        dimension=None,
        status=STATUS_UNRESOLVED,
        verified=False,
        provisional=False,
        evidence=tuple(evidence),
        candidates=tuple(candidates),
        warnings=tuple(warnings),
    )


def inspect_variable(
    source: Any,
    variable: str | None = None,
    *,
    catalog: CoordinateCatalog | None = None,
    meter: MetadataMeter | None = None,
    metadata_budget: int = DEFAULT_METADATA_BUDGET,
) -> VariableAssociationReport:
    """Inspect one variable without reading its data chunks."""
    meter = meter or MetadataMeter(metadata_budget)
    close_h5 = False
    if hasattr(source, "_h5ds"):
        dataset = source._h5ds
        h5file = getattr(getattr(source, "_root", None), "_h5file", dataset.file)
        report_name = getattr(source, "name", dataset.name)
        report_path = str(dataset.name)
    else:
        h5file, _, close_h5 = _resolve_h5_source(source)
        if variable is None:
            raise ValueError("variable name or HDF5 path is required")
        if variable in h5file:
            key = variable
        elif variable.lstrip("/") in h5file:
            key = "/" + variable.lstrip("/")
        else:
            key = variable
        dataset = h5file[key]
        report_path = str(dataset.name)
        report_name = report_path.rstrip("/").split("/")[-1]
    try:
        if catalog is None:
            catalog = read_coordinate_catalog(h5file, meter=meter)
        shape = tuple(int(size) for size in getattr(dataset, "shape", ()))
        axes = tuple(
            _inspect_axis(dataset, axis, size, catalog, meter)
            for axis, size in enumerate(shape)
        )
        return VariableAssociationReport(
            path=report_path,
            name=report_name,
            shape=shape,
            axes=axes,
            metadata_bytes=meter.metadata_bytes,
            attribute_reads=meter.attribute_reads,
            scale_link_reads=meter.scale_link_reads,
            dataset_data_reads=meter.dataset_data_reads,
        )
    finally:
        if close_h5:
            h5file.close()


inspect_dimension_associations = inspect_variable


def audit_file(
    path: str | os.PathLike[str] | Any,
    *,
    variables: Sequence[str] | None = None,
    catalog: CoordinateCatalog | None = None,
    metadata_budget: int = DEFAULT_METADATA_BUDGET,
    include_coordinate_scales: bool = False,
) -> DimensionAuditReport:
    """Read a coordinate catalog and inspect selected or all variables."""
    meter = MetadataMeter(metadata_budget)
    if _is_group_like(path) or hasattr(path, "_h5file"):
        h5file, _, _ = _resolve_h5_source(path)
        report_path = getattr(path, "filename", None) or getattr(h5file, "filename", "")
        close_h5 = False
    else:
        h5file = _open_h5(path, "r")
        report_path = os.fspath(path)
        close_h5 = True

    try:
        coordinate_catalog = catalog or read_coordinate_catalog(h5file, meter=meter)
        if variables is None:
            variables = []

            def visit(name: str, obj: Any) -> None:
                if not _is_dataset(obj):
                    return
                class_value = _read_attr(obj, "CLASS", meter)
                if include_coordinate_scales or not _is_dimension_scale_class(
                    class_value
                ):
                    variables.append("/" + str(name).lstrip("/"))

            h5file.visititems(visit)

        reports: dict[str, VariableAssociationReport] = {}
        for variable in variables:
            report = inspect_variable(
                h5file,
                variable,
                catalog=coordinate_catalog,
                meter=meter,
            )
            reports[report.path] = report
        return DimensionAuditReport(
            path=str(report_path),
            coordinate_catalog=coordinate_catalog,
            variables=reports,
            metadata_budget_bytes=metadata_budget,
            metadata_bytes=meter.metadata_bytes,
            attribute_reads=meter.attribute_reads,
            dataset_data_reads=meter.dataset_data_reads,
        )
    finally:
        if close_h5:
            h5file.close()


def _source_path(source: Any) -> str:
    if isinstance(source, (str, os.PathLike)):
        return os.fspath(source)
    if hasattr(source, "_filename"):
        return str(source._filename)
    if hasattr(source, "filename"):
        return str(source.filename)
    raise TypeError("repair requires a path or an open HDF5/h5netcdf file")


def _resolve_repair_handle(source: Any):
    if isinstance(source, (str, os.PathLike)):
        return _open_h5(source, "r+"), True
    if hasattr(source, "_h5file"):
        return source._h5file, False
    if _is_group_like(source):
        return source, False
    raise TypeError("repair source must be a path or open HDF5 file")


def _updated_coordinate_ids(dataset: Any, axis: int, dimid: int) -> np.ndarray:
    existing = _as_int_tuple(dataset.attrs.get(NETCDF4_COORDINATES))
    ndim = len(getattr(dataset, "shape", ()))
    ids = list(existing)
    while len(ids) < ndim:
        ids.append(-1)
    ids[axis] = int(dimid)
    return np.asarray(ids[:ndim], dtype=np.int32)


def repair_dimension_association(
    source: Any,
    variable: str,
    axis: int = 0,
    coordinate: str | None = None,
    *,
    metadata_budget: int = DEFAULT_METADATA_BUDGET,
    verify_reopen: bool = True,
) -> RepairReport:
    """Repair one missing scale link using proven structural evidence.

    A unique same-length candidate without a NetCDF dimension ID or explicit
    coordinate argument is rejected. After attaching the scale, the file is
    reopened with h5netcdf and the association is inspected again.
    """
    path = _source_path(source)
    h5file, owns_handle = _resolve_repair_handle(source)
    meter = MetadataMeter(metadata_budget)
    evidence_used: list[Evidence] = []
    changes: dict[str, Any] = {}

    try:
        catalog = read_coordinate_catalog(h5file, meter=meter)
        before = inspect_variable(h5file, variable, catalog=catalog, meter=meter)
        if axis < 0 or axis >= len(before.axes):
            raise IndexError(f"axis {axis} is outside variable {variable!r}")
        axis_report = before.axes[axis]

        target_path = coordinate or axis_report.coordinate_path
        explicit_coordinate = coordinate is not None
        target_axis = None
        if target_path is not None:
            target_axis = catalog.get(path=target_path) or catalog.get(name=target_path)
            if target_axis is None and not str(target_path).startswith("/"):
                matches = catalog.by_name(str(target_path))
                if len(matches) == 1:
                    target_axis = matches[0]
                    target_path = target_axis.path

        if target_path is None or (target_axis is None and target_path not in h5file):
            raise UnprovenDimensionError(
                f"no proven coordinate source for {variable!r} axis {axis}; "
                "a same-length guess is not sufficient for repair"
            )

        if axis_report.status != STATUS_VERIFIED and not explicit_coordinate:
            raise UnprovenDimensionError(
                f"{variable!r} axis {axis} is only {axis_report.status}; pass "
                "coordinate=... explicitly after operator confirmation"
            )

        variable_key = variable if variable in h5file else "/" + variable.lstrip("/")
        variable_dataset = h5file[variable_key]
        target_dataset = h5file[target_path]
        variable_size = int(variable_dataset.shape[axis])
        target_size = int(target_dataset.shape[0])
        if target_size != variable_size:
            raise DimensionAssuranceError(
                f"cannot attach {target_path} size {target_size} to axis {axis} "
                f"of {variable} size {variable_size}"
            )

        dimension_proxy = variable_dataset.dims[axis]
        already_attached = any(
            getattr(dimension_proxy[index], "name", None) == target_path
            for index in range(len(dimension_proxy))
        )
        if not already_attached:
            dimension_proxy.attach_scale(target_dataset)
            changes["attached_scale"] = target_path
        else:
            changes["attached_scale"] = None

        dimid = target_axis.dimid if target_axis is not None else None
        if dimid is None:
            dimids = _as_int_tuple(target_dataset.attrs.get(NETCDF4_DIMID))
            dimid = dimids[0] if dimids else None
        if dimid is not None:
            variable_dataset.attrs[NETCDF4_COORDINATES] = _updated_coordinate_ids(
                variable_dataset, axis, dimid
            )
            changes["netcdf_coordinate_ids"] = [int(dimid)]
            if NETCDF4_DIMID not in target_dataset.attrs:
                target_dataset.attrs[NETCDF4_DIMID] = np.array(
                    int(dimid), dtype=np.int32
                )
                changes["created_dimid"] = int(dimid)

        if explicit_coordinate:
            evidence_used.append(
                Evidence(
                    EVIDENCE_OPERATOR,
                    f"operator explicitly selected {target_path}",
                    source=target_path,
                    strength=1.0,
                )
            )
        evidence_used.extend(axis_report.evidence)

        h5file.flush()
        repaired = inspect_variable(h5file, variable, catalog=catalog, meter=meter)
    finally:
        if owns_handle:
            h5file.close()

    h5netcdf_dimensions: tuple[str | None, ...] = ()
    reopened = repaired
    if verify_reopen:
        from .core import File as H5NetCDFFile

        with H5NetCDFFile(path, "r") as netcdf_file:
            netcdf_variable = netcdf_file[variable]
            h5netcdf_dimensions = tuple(netcdf_variable.dimensions)

        with _open_h5(path, "r") as reopen_h5:
            reopened = inspect_variable(reopen_h5, variable)

        axis_reopened = reopened.axes[axis]
        if axis_reopened.status != STATUS_VERIFIED or axis_reopened.repair_required:
            raise RepairVerificationError(
                f"reopened association for {variable!r} axis {axis} is not "
                "internally consistent"
            )
        expected_name = (
            target_axis.name if target_axis is not None else Path(target_path).name
        )
        if h5netcdf_dimensions[axis] != expected_name:
            raise RepairVerificationError(
                f"h5netcdf reopened dimensions {h5netcdf_dimensions!r} do not "
                f"match repaired coordinate {expected_name!r}"
            )

    return RepairReport(
        path=path,
        variable=variable,
        axis=axis,
        coordinate_path=target_path,
        status="repaired_verified" if verify_reopen else "repaired",
        evidence_used=tuple(evidence_used),
        before=before,
        repaired=repaired,
        reopened=reopened,
        h5netcdf_dimensions=h5netcdf_dimensions,
        changes=changes,
    )


def restore_unknown_dim_scale(
    path: str | os.PathLike[str],
    variable: str = "rain",
    axis: int = 0,
    coordinate: str | None = "time",
    *,
    verify_reopen: bool = True,
) -> RepairReport:
    """Convenience entry point for the merged-file unknown_dim_scale case."""
    return repair_dimension_association(
        path,
        variable=variable,
        axis=axis,
        coordinate=coordinate,
        verify_reopen=verify_reopen,
    )


def _build_parser():
    import argparse

    parser = argparse.ArgumentParser(
        description="Inspect or repair NetCDF dimension-scale associations"
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    inspect_parser = subparsers.add_parser(
        "inspect", help="print evidence report as JSON"
    )
    inspect_parser.add_argument("path")
    inspect_parser.add_argument("--variable", "-v", default=None)
    inspect_parser.add_argument(
        "--budget-bytes", type=int, default=DEFAULT_METADATA_BUDGET
    )
    inspect_parser.add_argument("--all-variables", action="store_true")

    repair_parser = subparsers.add_parser("repair", help="repair a proven association")
    repair_parser.add_argument("path")
    repair_parser.add_argument("--variable", "-v", required=True)
    repair_parser.add_argument("--axis", type=int, default=0)
    repair_parser.add_argument("--coordinate", "-c", default=None)
    repair_parser.add_argument(
        "--budget-bytes", type=int, default=DEFAULT_METADATA_BUDGET
    )
    repair_parser.add_argument("--no-verify", action="store_true")

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    if args.command == "inspect":
        if args.variable is not None and not args.all_variables:
            report = inspect_variable(
                args.path, args.variable, metadata_budget=args.budget_bytes
            )
            print(report.to_json())
        else:
            report = audit_file(args.path, metadata_budget=args.budget_bytes)
            print(report.to_json())
        return 0

    result = repair_dimension_association(
        args.path,
        variable=args.variable,
        axis=args.axis,
        coordinate=args.coordinate,
        metadata_budget=args.budget_bytes,
        verify_reopen=not args.no_verify,
    )
    print(result.to_json())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
