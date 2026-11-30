:mod:`macholib.macho_diff` --- Local Mach-O change audits
==========================================================

.. module:: macholib.macho_diff
   :synopsis: Compare Mach-O load commands using local slice evidence

This module compares two Mach-O files without replacing the review with a
single whole-file digest.  Each architecture and each load command is read as
a local slice, and every reported change carries the original command index,
file offset, size and SHA-256, plus per-field byte digests for semantic
changes.

Change kinds
------------

``offset``
   The command payload is byte-identical but the command moved, or its string
   payload was relocated inside the load command.

``semantic``
   A field value changed.  Deployment commands expose ``platform``,
   ``minos`` (or ``version`` for the legacy ``LC_VERSION_MIN_*`` commands)
   and ``sdk`` as separate field changes.

``removed_basis``
   A command or an entire architecture exists only in the original file.  The
   report still locates the original load command or header slice, so the
   removed comparison basis is auditable.

``added``
   A command or architecture exists only in the updated file.

API
---

.. function:: compare_macho(before, after)

   Compare two paths, :class:`macholib.MachO.MachO` instances, byte strings or
   file-like objects.  Returns a :class:`ComparisonReport`.

.. function:: compare_data(before, after)

   Convenience wrapper for in-memory byte strings.

.. class:: MachODiff(before, after)

   Reusable wrapper; call :meth:`MachODiff.compare`.

.. class:: ComparisonReport

   The complete audit.  ``changes`` contains :class:`Change` instances;
   ``offset_changes``, ``semantic_changes``, ``removed_basis`` and
   ``added_changes`` filter them by kind.  ``fingerprints`` contains one
   independent evidence fingerprint per change.

.. class:: Change

   A single change.  ``kind`` is one of ``offset``, ``semantic``,
   ``removed_basis`` or ``added``.  ``before`` and ``after`` are
   :class:`SliceRef` objects with ``index``, ``file_offset``, ``size`` and
   ``sha256``.  ``fields`` contains :class:`FieldChange` instances with their
   own before/after byte digests.

Command line
------------

Usage::

        $ python -mmacholib diff old-file new-file [--json]
        $ macho_diff old-file new-file [--json]

By default the command exits with status 1 for semantic changes, removed
comparison bases or added commands.  Offset-only changes are reported but do
not fail the check.  Use ``--fail-on any`` to treat offset-only changes as a
failure, or ``--fail-on never`` to only print the report.
