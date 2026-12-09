"""Streaming, memory-bounded projection of netCDF classic record variables.

The public entry points are :func:`project_records` (streaming),
:func:`project_record_column` (collect a single column) and
:func:`read_records` (full read with the historical, all-or-nothing
semantics).  Only the Python standard library is required.
"""

from .format import (
    IncompleteProjection,
    NetCDFFormatError,
    ProjectionResult,
    RecordVariable,
    project_record_column,
    project_records,
    read_records,
)

__all__ = [
    "IncompleteProjection",
    "NetCDFFormatError",
    "ProjectionResult",
    "RecordVariable",
    "project_record_column",
    "project_records",
    "read_records",
]
