:mod:`macholib.macho_ledger` --- Mach-O interval ledger
========================================================

.. module:: macholib.macho_ledger
   :synopsis: Structural interval accounting for Mach-O and FAT files

``macholib.macho_ledger`` produces a read-only interval ledger for a complete
Mach-O file, including FAT containers.  It is intended for preservation and
forensic tooling that needs to know which bytes are the code-signature
container, which bytes are candidates for CodeDirectory page hashes, and which
bytes are not covered by those hashes.

The module does not authenticate a signature, evaluate a trust policy, execute
code, or hash code pages.  A cryptographically invalid signature is still
reported using the ranges declared by its structures.  All output includes
``"is_system_trust_authentication": false`` to make this boundary explicit.


Basic Use
---------

.. code-block:: python

   from macholib.macho_ledger import analyze

   ledger = analyze("/path/to/binary")
   print(ledger.to_json())
   print(ledger.ranges_not_covered_by_code_pages())

The command line form emits the same ledger as JSON:

.. code-block:: sh

   python -m macholib.macho_ledger /path/to/binary

``analyze`` accepts a path, a ``bytes`` object, or a readable binary file
object.  The aliases ``build_ledger`` and ``build_interval_ledger`` are also
provided.


Ledger Layers
-------------

``intervals``
   A mutually exclusive partition of the complete input file.  The intervals
   are contiguous, do not overlap, and their sizes sum to ``file_size``.
   ``accounting`` states this explicitly with ``each_byte_counted_once``.

   The owner of an interval is selected by this specificity order:
   ``fat-metadata``, ``signature-container``, ``mach-header``,
   ``load-command``, ``linkedit-data``, then ``segment``.  Bytes claimed by no
   structure are ``unclassified``.

``claims``
   Every declared structural range, including ranges that do not own an
   exclusive interval.  Claims have both ``slice_start``/``slice_end`` and
   ``file_start``/``file_end`` coordinates.  ``reported_*`` coordinates retain
   the values declared by the file even when the available bytes are shorter.

``coverage``
   The union of CodeDirectory code-page candidates, the subset with complete
   hash slots, and the complete-file complements of both.  A code page is a
   coverage overlay, not a second physical owner, so page ranges never inflate
   ``accounting.by_category``.  Page candidates come from valid CodeDirectory
   fields through ``min(nCodeSlots, ceil(codeLimit / pageSize))``.  Missing or
   truncated hash slots leave page claims incomplete and are excluded from
   ``code_page_hash_covered_*`` and from deterministic "not covered" ranges.

``overlaps``
   Evidence for overlapping physical claims, for example an ``LC_CODE_SIGNATURE``
   range inside ``__LINKEDIT``.  Each record names the claims and the exclusive
   owner.  These records are explicitly marked evidence-only and are never
   added to byte totals.

``issues``
   Truncated or malformed structures.  Issues are also attached to affected
   commands, claims, slices, and signature objects as ``complete: false``
   markers.  Parsing continues where enough bytes remain so the conservation
   ledger is still available.


Coordinate Rules
----------------

Mach-O fields such as ``segment.fileoff``, ``LC_CODE_SIGNATURE.dataoff``, and
CodeDirectory ``codeLimit`` are interpreted relative to the start of their
slice.  The ledger translates them to complete-file offsets by adding the FAT
architecture ``offset``.  For a thin file the slice starts at file offset zero,
so the two coordinate systems have identical values but remain separately
reported.


Priority and Uncertainty
------------------------

An exclusive owner is an accounting decision, not a claim that the structure
is trustworthy.  For example, bytes shared by ``__LINKEDIT`` and the code
signature container are owned by ``signature-container`` while the segment
claim remains in ``contributor_claim_ids`` and in ``overlaps``.  Consumers that
need a different policy can use the raw claims without changing the
conservation totals.

When a command or blob is truncated, ``reported_*`` preserves the declaration
and ``file_start``/``file_end`` describe only bytes that actually exist.  The
ledger never fills the missing range by inference.
