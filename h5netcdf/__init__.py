"""
h5netcdf
========

A Python library for the netCDF4 file-format that directly reads and writes
HDF5 files via h5py, without using the Unidata netCDF library.
"""

try:
    from ._version import version as __version__
except Exception:
    # Local copy or not installed with setuptools.
    # Disable minimum version checks on downstream libraries.
    __version__ = "999"

try:
    from .core import CompatibilityError, Dimension, File, Group, Variable  # noqa
except ModuleNotFoundError:
    # The HDF5 backend requires numpy; the stdlib recordio projection stays
    # importable in minimal environments.
    CompatibilityError = Dimension = File = Group = Variable = None  # type: ignore[assignment]

from .recordio import (  # noqa: E402
    IncompleteProjection,
    NetCDFFormatError,
    ProjectionResult,
    RecordVariable,
    project_record_column,
    project_records,
    read_records,
)
