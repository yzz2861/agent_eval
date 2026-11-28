:mod:`macholib.ranges` --- Mach-O range accounting
===================================================

.. module:: macholib.ranges
   :synopsis: Account for file-backed, zero-filled and contradictory ranges

``macholib.ranges`` turns the segment and section declarations of a Mach-O
file into an offset-queryable ledger.  It is intended for static analysers
that need more than a parser verdict: each interval records the slice, load
command, segment, section and raw declaration values that produced it.

There are three interval kinds:

``readable``
   The declarations agree that the file contains these bytes.

``zero-fill``
   The loader maps these bytes but the file does not store them.  A file-space
   interval that is only a projection of a virtual-memory tail is marked
   ``synthetic``.

``contradictory``
   The declarations disagree.  Typical examples are a file-backed section
   whose bytes map into a zero-filled segment tail, a section that extends
   outside its parent segment, a section that points at the file header, or a
   loader short read.

.. function:: account_file(path, allow_unknown_load_commands=False)

   Parse *path* and return a :class:`RangeLedger` covering every slice.

.. function:: account_macho(macho)

   Return a :class:`RangeLedger` for an already parsed
   :class:`macholib.MachO.MachO` object.

.. function:: account_header(header)

   Return a single-slice :class:`RangeLedger` for a
   :class:`macholib.MachO.MachOHeader` object.

.. class:: RangeLedger

   The aggregated ledger.  It keeps ranges from different slices separate and
   exposes the slice identity as part of every evidence record.

   .. method:: lookup(offset, space="file", include_synthetic=True, slice_index=None)

      Return all ranges containing *offset*.  ``space`` is ``"file"`` for an
      absolute file offset or ``"vm"`` for a virtual-memory address.  Pass
      *slice_index* when fat slices share virtual addresses.

   .. method:: report(offset, space="file", limit=5, slice_index=None)

      Return a JSON-serialisable explanation for *offset*.  ``matches``
      contains intervals that cover the offset; ``nearby`` contains the closest
      declarations when the offset is unclaimed; ``evidence`` preserves the
      declarations and conflict reasons that led to the conclusion.

   .. method:: to_dict()

      Return the full ledger, including all slices and ranges, as dictionaries
      suitable for ``json.dumps``.

   .. method:: by_kind()

      Return a dictionary with the three keys ``readable``, ``zero-fill`` and
      ``contradictory``, each containing the corresponding ranges.

   .. classmethod:: combine(ledgers, filename=None)

      Aggregate per-slice or per-file ledgers without rewriting their ranges.
      Each range keeps the evidence and slice identity from the ledger it came
      from, which is what makes a cross-slice report auditable.

.. class:: Range

   A half-open interval in ``space``.  ``start`` and ``end`` are absolute; for
   a fat file the file-space offsets include the slice offset.  ``kind`` is one
   of ``readable``, ``zero-fill`` or ``contradictory``.  ``evidence`` is a list
   of :class:`Evidence` objects and ``reasons`` contains conflict summaries.

.. class:: Evidence

   One declaration behind a conclusion.  It records ``role`` (for example
   ``segment.file``, ``section.zero_fill`` or ``conflict``), the slice
   coordinates, the load command index, segment/section names and the raw
   declared fields.  A conflict evidence record also contains the compact
   declarations it is contradicting.

Command line
------------

The report is also available from the command line::

   python -m macholib.ranges FILE --offset 0x1200 --json
   python -m macholib.ranges FILE --offset 0x100001800 --space vm
   python -m macholib.ranges FILE --offset 0x100001800 --space vm --slice 1
   python -m macholib ranges FILE --json

Without ``--offset`` the command prints the complete ledger.  With
``--offset`` it prints the matching ranges and the evidence around that
offset.
