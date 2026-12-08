import weakref
from collections import OrderedDict
from collections.abc import Mapping, MutableMapping

import numpy as np

from .utils import CompatibilityError

_NOT_A_VARIABLE = b"This is a netCDF dimension but not a netCDF variable."


def _is_not_a_variable(h5ds):
    """Return True if the dataset is a dimension scale but not a variable."""
    name = h5ds.attrs.get("NAME", b"")
    # h5pyd returns str instead of bytes
    if isinstance(name, str):
        name = name.encode("ascii")
    return _NOT_A_VARIABLE in name


def _read_coordinate_tail(h5ds, max_chunks=2):
    """Read at most the last max_chunks storage chunks of a 1-D dataset.

    For contiguous datasets (no chunks) only the last max_chunks
    elements are read. Nothing else of the dataset is touched.
    """
    n = h5ds.shape[0]
    if n == 0:
        return np.asarray([], dtype=h5ds.dtype)
    chunks = getattr(h5ds, "chunks", None)
    block = chunks[0] if chunks else 1
    block = max(1, block)
    # align to chunk boundaries so at most max_chunks chunks are read
    last_chunk = (n - 1) // block
    start = max(0, (last_chunk - (max_chunks - 1)) * block)
    return np.asarray(h5ds[start:n])


def _extrapolate_coordinates(tail, count, dtype):
    """Return count coordinate values continuing the given tail."""
    dtype = np.dtype(dtype)
    tail = np.asarray(tail)
    if tail.size >= 2 and dtype.kind in "iufcMm":
        step = tail[-1] - tail[-2]
        values = tail[-1] + step * np.arange(1, count + 1)
        return values.astype(dtype, copy=False)
    if dtype.kind in "fc":
        return np.full(count, np.nan, dtype=dtype)
    raise ValueError(
        f"cannot infer {count} missing coordinate value(s) for dtype "
        f"{dtype} from {tail.size} existing value(s); "
        "pass explicit values=... to repair_dimension"
    )


def _check_classic_unlimited(value, unlimited=None):
    if isinstance(value, Mapping):
        multiple_unlimited_dimensions = sum(v in (None, 0) for v in value.values()) > 1
    else:
        multiple_unlimited_dimensions = unlimited and value in (None, 0)

    if multiple_unlimited_dimensions:
        raise CompatibilityError(
            "Only one unlimited dimension allowed in the NETCDF4_CLASSIC format."
        )


class Dimensions(MutableMapping):
    def __init__(self, group):
        self._group_ref = weakref.ref(group)
        self._objects = OrderedDict()

    @property
    def _group(self):
        return self._group_ref()

    def __getitem__(self, name):
        return self._objects[name]

    def __setitem__(self, name, size):
        # creating new dimensions
        if not self._group._root._writable:
            raise RuntimeError("H5NetCDF: Write to read only")
        if name in self._objects:
            raise ValueError(f"dimension {name!r} already exists")
        if self._group._root._format == "NETCDF4_CLASSIC":
            _check_classic_unlimited(size, self._unlimited())

        self._objects[name] = Dimension(self._group, name, size, create_h5ds=True)

    def _unlimited(self):
        """Return a tuple of unlimited dimensions."""
        return tuple(dim for dim in self._objects.values() if dim.isunlimited())

    def add_phony(self, name, size):
        self._objects[name] = Dimension(
            self._group, name, size, create_h5ds=False, phony=True
        )

    def add(self, name):
        # adding dimensions which are already created in the file
        self._objects[name] = Dimension(self._group, name)

    def __delitem__(self, key):
        raise NotImplementedError("cannot yet delete dimensions")

    def __iter__(self):
        yield from self._objects

    def __len__(self):
        return len(self._objects)

    def __repr__(self):
        if self._group._root._closed:
            return "<Closed h5netcdf.Dimensions>"
        dims = ", ".join(f"{k}={v!r}" for k, v in self._objects.items())
        return f"<h5netcdf.Dimensions: {dims}>"


def _join_h5paths(parent_path, child_path):
    return "/".join([parent_path.rstrip("/"), child_path.lstrip("/")])


class DimensionAudit:
    """Coordinate coverage audit for a single shared dimension.

    Instances are created by :meth:`Dimension.audit` and
    :meth:`h5netcdf.Group.audit_dimensions` and are not meant to be
    constructed directly.

    Attributes
    ----------
    name : str
        Name of the dimension.
    size : int
        Published dimension size, as reported by `Dimension.size`.
    unlimited : bool
        Whether the dimension is unlimited.
    coordinate : str or None
        Full HDF5 path of the coordinate variable holding the physical
        coordinates, or None if the dimension has no coordinate variable.
    coordinate_length : int or None
        Number of stored coordinate positions.
    variables : OrderedDict
        Maps the full HDF5 path of every attached variable to its length
        along this dimension's axis (the coordinate dataset itself is
        excluded). Read from dataset shapes only.
    complete_prefix : int
        Number of leading records with reliable coordinates, i.e. the
        range `[0, complete_prefix)` reads as usual.
    gap : tuple of int or None
        `(start, stop)` of the incomplete record range that has no
        reliable coordinates, or None if coordinates cover all records.
    coordinate_tail : numpy.ndarray
        Last stored coordinate values (at most the last two storage
        chunks), read only when a gap was detected.
    """

    def __init__(
        self,
        name,
        size,
        unlimited,
        coordinate,
        coordinate_length,
        variables,
        complete_prefix,
        gap,
        coordinate_tail,
    ):
        self.name = name
        self.size = size
        self.unlimited = unlimited
        self.coordinate = coordinate
        self.coordinate_length = coordinate_length
        self.variables = variables
        self.complete_prefix = complete_prefix
        self.gap = gap
        self.coordinate_tail = coordinate_tail

    @property
    def consistent(self):
        """Return True if coordinates cover every attached variable."""
        return self.gap is None

    @property
    def conclusion(self):
        """Return the coordinate correspondence conclusion."""
        if self.coordinate is None:
            return (
                f"dimension {self.name!r}: no coordinate variable, "
                f"nothing to audit (size {self.size})"
            )
        if self.consistent:
            return (
                f"dimension {self.name!r}: coordinate {self.coordinate!r} "
                f"covers all {self.complete_prefix} record(s) of "
                f"{len(self.variables)} variable(s)"
            )
        start, stop = self.gap
        return (
            f"dimension {self.name!r}: coordinate {self.coordinate!r} stops "
            f"at index {start}; {stop - start} record(s) in range "
            f"[{start}, {stop}) of {len(self.variables)} variable(s) have "
            f"no reliable coordinates"
        )

    def __repr__(self):
        return f"<h5netcdf.DimensionAudit: {self.conclusion}>"


class Dimension:
    def __init__(self, parent, name, size=None, create_h5ds=False, phony=False):
        """NetCDF4 Dimension constructor.

        Parameters
        ----------
        parent: h5netcdf.Group
            Parent group.
        name: str
            Name of the dimension.
        size : int
            Size of the Netcdf4 Dimension. Defaults to None (unlimited).
        create_h5ds : bool
            For internal use only.
        phony : bool
            For internal use only.
        """
        self._parent_ref = weakref.ref(parent)
        self._phony = phony
        self._root_ref = weakref.ref(parent._root)
        self._h5path = _join_h5paths(parent.name, name)
        self._name = name
        self._size = 0 if size is None else size

        if self._phony:
            self._root._phony_dim_count += 1
        else:
            self._root._max_dim_id += 1
        self._dimensionid = self._root._max_dim_id
        if parent._root._writable and create_h5ds and not self._phony:
            self._create_scale()
        self._initialized = True

    @property
    def _root(self):
        return self._root_ref()

    @property
    def _parent(self):
        return self._parent_ref()

    @property
    def name(self):
        """Return dimension name."""
        if self._phony:
            return self._name
        return self._h5ds.name.split("/")[-1]

    @property
    def size(self):
        """Return dimension size."""
        size = len(self)
        if self.isunlimited():
            # return actual dimensions sizes, this is in line with netcdf4-python
            # get sizes from all connected variables and calculate max
            # because netcdf unlimited dimensions can be any length
            # but connected variables dimensions can have a certain larger length.
            reflist = self._h5ds.attrs.get("REFERENCE_LIST", None)
            if reflist is not None:
                for ref, axis in reflist:
                    var = self._parent._h5group["/"][ref]
                    size = max(var.shape[axis], size)
        return size

    def group(self):
        """Return parent group."""
        return self._parent

    def isunlimited(self):
        """Return ``True`` if dimension is unlimited, otherwise ``False``."""
        if self._phony:
            return False
        return self._h5ds.maxshape == (None,)

    @property
    def _h5ds(self):
        if self._phony:
            return None
        return self._root._h5file[self._h5path]

    @property
    def _isscale(self):
        return self._root._h5py.h5ds.is_scale(self._h5ds.id)

    @property
    def _dimid(self):
        if self._phony:
            return False
        return self._h5ds.attrs.get("_Netcdf4Dimid", self._dimensionid)

    def _resize(self, size):
        from .legacyapi import Dataset

        if not self.isunlimited():
            raise ValueError(
                f"Dimension '{self.name}' is not unlimited and thus cannot be resized."
            )
        self._h5ds.resize((size,))

        # resize all referenced datasets for new API
        if not isinstance(self._root, Dataset):
            refs = self._scale_refs
            if refs:
                for var, dim in refs:
                    self._parent._all_h5groups[var].resize(size, dim)

    @property
    def _scale_refs(self):
        """Return dimension scale references"""
        return list(self._h5ds.attrs.get("REFERENCE_LIST", []))

    def variable_lengths(self):
        """Return the length of every dataset attached to this dimension.

        Returns
        -------
        OrderedDict
            Maps the full HDF5 path of the coordinate dataset and of every
            variable attached to this dimension's scale to that dataset's
            length along this dimension's axis. The lengths are read from
            dataset shapes (metadata) only; no variable data is read.
        """
        lengths = OrderedDict()
        if self._phony:
            return lengths
        h5ds = self._h5ds
        lengths[h5ds.name] = h5ds.shape[0]
        for ref, axis in self._scale_refs:
            var = self._parent._h5group["/"][ref]
            if var.name not in lengths:
                lengths[var.name] = var.shape[axis]
        return lengths

    def audit(self):
        """Audit coordinate coverage of this dimension's attached variables.

        Compares the coordinate variable's length against the length of
        every variable sharing this dimension and reports a verifiable
        coordinate correspondence conclusion. The audit is read-only and
        metadata-bound: it reads dataset shapes, chunk layouts and
        attributes (well below 128 KiB of metadata) plus at most the last
        two chunks of the coordinate dataset. Data bodies of attached
        variables are never read, and the audit never changes the file,
        so reopening it reports the same published dimension size.

        Returns
        -------
        DimensionAudit
            Use `audit.complete_prefix` for the leading record range with
            reliable coordinates and `audit.gap` to locate the incomplete
            range `[start, stop)`.
        """
        if self._phony:
            return DimensionAudit(
                name=self.name,
                size=self._size,
                unlimited=False,
                coordinate=None,
                coordinate_length=None,
                variables=OrderedDict(),
                complete_prefix=self._size,
                gap=None,
                coordinate_tail=np.asarray([]),
            )
        h5ds = self._h5ds
        coordinate_length = h5ds.shape[0]
        is_variable = not _is_not_a_variable(h5ds)
        coordinate = h5ds.name if is_variable else None
        lengths = self.variable_lengths()
        variables = OrderedDict(
            (path, length) for path, length in lengths.items() if path != h5ds.name
        )
        size = self.size
        expected = max([size, *lengths.values()])
        if coordinate is None:
            return DimensionAudit(
                name=self.name,
                size=size,
                unlimited=self.isunlimited(),
                coordinate=None,
                coordinate_length=None,
                variables=variables,
                complete_prefix=expected,
                gap=None,
                coordinate_tail=np.asarray([]),
            )
        if coordinate_length >= expected:
            gap = None
            tail = np.asarray([], dtype=h5ds.dtype)
        else:
            gap = (coordinate_length, expected)
            tail = _read_coordinate_tail(h5ds)
        return DimensionAudit(
            name=self.name,
            size=size,
            unlimited=self.isunlimited(),
            coordinate=coordinate,
            coordinate_length=coordinate_length,
            variables=variables,
            complete_prefix=min(coordinate_length, expected),
            gap=gap,
            coordinate_tail=tail,
        )

    def repair(self, values=None):
        """Extend a short coordinate variable to cover all attached records.

        Only the coordinate dataset is resized and appended to; attached
        (observation) variables are never moved, resized or rewritten, so
        records keep their original coordinates. The repair is validated
        before anything is written: a failed or skipped repair leaves the
        file untouched, and reopening it reports the same published
        dimension size as before.

        Parameters
        ----------
        values : array-like, optional
            Coordinate values for the missing tail. Must provide exactly
            `stop - start` values for the reported `audit.gap`. If not
            given, values are extrapolated linearly from the last two
            stored coordinates for numeric dtypes, or filled with NaN for
            float dtypes with fewer than two stored coordinates.

        Returns
        -------
        DimensionAudit
            The audit after repair; `consistent` is True on success.
        """
        if not self._root._writable:
            raise RuntimeError("H5NetCDF: Write to read only")
        audit = self.audit()
        if audit.consistent:
            return audit
        if audit.coordinate is None:
            raise ValueError(
                f"dimension {self.name!r} has no coordinate variable; "
                "nothing to repair"
            )
        if not self.isunlimited():
            raise ValueError(
                f"coordinate variable {audit.coordinate!r} has fixed size "
                f"{audit.coordinate_length} and cannot be extended in place; "
                "rewrite the archive with a complete coordinate variable "
                "instead"
            )
        start, stop = audit.gap
        count = stop - start
        if values is None:
            values = _extrapolate_coordinates(
                audit.coordinate_tail, count, self._h5ds.dtype
            )
        else:
            values = np.asarray(values)
            if values.size != count:
                raise ValueError(
                    f"need {count} coordinate value(s) to close gap "
                    f"[{start}, {stop}), got {values.size}"
                )
            values = values.reshape(count)
        h5ds = self._h5ds
        h5ds.resize((stop,))
        h5ds[start:stop] = values
        self._root.flush()
        return self.audit()

    def _create_scale(self, dimid=None):
        """Create dimension scale for this dimension"""
        if self._name not in self._parent._h5group:
            kwargs = {}
            if self._size is None or self._size == 0:
                kwargs["maxshape"] = (None,)
            if self._root._h5py.__name__ == "h5py":
                kwargs.update(dict(track_order=self._parent._track_order))
            self._parent._h5group.create_dataset(
                name=self._name,
                shape=(self._size,),
                dtype=">f4",
                **kwargs,
            )
        # fallback to init-time dimid
        if dimid is None:
            dimid = self._dimid
        self._h5ds.attrs["_Netcdf4Dimid"] = np.array(dimid, dtype=np.int32)

        if len(self._h5ds.shape) > 1:
            dims = self._parent._variables[self._name].dimensions
            coord_ids = np.array(
                [self._parent._dimensions[d]._dimid for d in dims], "int32"
            )
            self._h5ds.attrs["_Netcdf4Coordinates"] = coord_ids

        # need special handling for size in case of tuple
        size = self._size
        if isinstance(size, tuple):
            size = size[0]
        dimlen = bytes(f"{size:10}", "ascii")

        scale_name = (
            self.name
            if self.name in self._parent._variables
            else _NOT_A_VARIABLE + dimlen
        )
        # don't re-create scales if they already exist.
        if not self._root._h5py.h5ds.is_scale(self._h5ds.id):
            # h5pyd expects scale names as strings
            if self._root._backend == "h5pyd" and isinstance(scale_name, bytes):
                scale_name = scale_name.decode("ascii")
            self._h5ds.make_scale(scale_name)

    def _attach_scale(self, refs):
        """Attach dimension scale to references"""
        for var, dim in refs:
            self._parent._all_h5groups[var].dims[dim].attach_scale(self._h5ds)

    def _detach_scale(self):
        """Detach dimension scale from all references"""
        refs = self._scale_refs
        if refs:
            for var, dim in refs:
                self._parent._all_h5groups[var].dims[dim].detach_scale(self._h5ds)

    @property
    def _maxsize(self):
        return None if self.isunlimited() else self.size

    def __len__(self):
        if self._phony:
            return self._size
        return self._h5ds.shape[0]

    _cls_name = "h5netcdf.Dimension"

    def __repr__(self):
        if not self._phony and self._parent._root._closed:
            return f"<Closed {self._cls_name}>"
        special = ""
        if self._phony:
            special += " (phony_dim)"
        if self.isunlimited():
            special += " (unlimited)"
        header = f"<{self._cls_name} {self.name!r}: size {self.size}{special}>"
        return "\n".join([header])
