.. currentmodule:: h5netcdf.recordio

###############################
Streaming record I/O projection
###############################

``h5netcdf.recordio`` reads netCDF classic, 64-bit offset and CDF-5 files
with the Python standard library only. It projects individual fields out of
interleaved compound record variables without materializing the surrounding
measurement vectors.

Memory and I/O bounds
=====================

* Every low-level read spans at most two fixed-size blocks, regardless of record
  length.
* Resident data is bounded by the block window; projecting an integer column
  out of 100,000 records of 2 KiB each stays below 1 MiB of extra memory.
* Values are yielded as soon as the first record is available, so the first
  batch does not wait for the whole file.

Verifiable truncation
=====================

Old archives may contain only a prefix of the declared record stream.
``project`` supports three policies:

* ``"raise"`` (default): raise :class:`IncompleteProjection`; the exception
  carries a :class:`ProjectionResult` with every fully verified record.
* ``"partial"``: emit a terminal :class:`ProjectionResult` describing verified
  fields, the partially readable record and the affected record range.
* ``"drop"``: stop silently at the first record whose requested field cannot
  be verified. Independent fixed variables remain readable afterwards.

Full reads through :func:`read_records` keep the historical all-or-nothing
semantics and raise on any truncation.

Example
=======

.. code-block:: python

    from h5netcdf.recordio import RecordVariable

    with RecordVariable("archive.nc") as view:
        for index in view.project("index"):
            process(index)

        result = view.project_column(
            ["index", ("measurements", [0])],
            on_incomplete="partial",
        )
        if not result.complete:
            print(result.affected, result.partial_record)

API
===

.. autoclass:: RecordVariable
   :members:

.. autoclass:: ProjectionResult
   :members:

.. autoclass:: FieldRange
   :members:

.. autoexception:: IncompleteProjection
   :members:

.. autofunction:: project_records
.. autofunction:: project_record_column
.. autofunction:: read_records
