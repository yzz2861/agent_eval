wheel record-check
==================

Usage
-----

::

    wheel record-check [OPTIONS] <wheel_file>

The ``inspect-record`` and ``record-inspect`` subcommands are aliases.

Description
-----------

Inspect a wheel's ``.dist-info/RECORD`` manifest without extracting or modifying
the wheel.

The report identifies:

* The ``RECORD`` CSV structure and the ``.dist-info`` directory that contains it.
* Each row's zero-based index, physical CSV line, byte offset, and parsed fields.
* Incomplete rows, invalid hashes or sizes, duplicate paths, and CSV errors.
* Whether the path named by a row has a matching ZIP member and its central
  directory identity (size, compressed size, CRC, and header offset).
* ZIP members that are not listed in ``RECORD``.

Building the structural report reads ``RECORD`` and the ZIP central directory,
but does not read member payloads. Use ``--verify`` to stream and verify one or
more selected rows. Verification of an invalid row is blocked and never reports
that row's member as passing.

The default ``WheelFile`` reader used by ``wheel unpack`` and other wheel-reading
code still treats an incomplete ``RECORD`` as an error. The error includes the
row and line number, the expected three fields, and the affected path instead
of exposing a low-level tuple-unpacking exception.

Names containing commas or quotation marks are parsed with the standard CSV
quoting rules, so quoted ``RECORD`` names remain exact.

Options
-------

.. option:: --format {text,json}

    Output a human-readable report (the default) or machine-readable JSON.

.. option:: --verify MEMBER_OR_ROW_INDEX

    Verify one ``RECORD`` member by its exact path or zero-based row index.
    This option may be repeated to verify several selected members.

Examples
--------

Inspect a damaged wheel and print diagnostics::

    $ wheel record-check damaged-1.0-py3-none-any.whl
    Wheel RECORD read-only inspection
      structure: PEP 427 RECORD CSV in damaged-1.0.dist-info/
      record member: damaged-1.0.dist-info/RECORD
      result: INVALID (1 error(s), 1 warning(s), 0 info)

    Diagnostics:
      ERROR record-field-count [row 4, line 4]: Invalid RECORD row at line 4 ...

Verify only a known healthy 1 KiB member::

    $ wheel record-check damaged-1.0-py3-none-any.whl --verify pkg/healthy.py
    ...
    Selected member verification:
      PASS pkg/healthy.py: Verified 'pkg/healthy.py' against RECORD
        bytes read: 1024

The Python API is available as ``wheel.record_inspect.inspect_record``
and ``wheel.record_inspect.verify_record_row``.
