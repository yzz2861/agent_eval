Auditing a DBF File
===================

When a customer hands over a single copy of a DBF file during a
migration, the record count in the file header may disagree with the
number of records actually in the file.  ``len()`` and iteration only
report the records that can be read, which gives no evidence of how
many records were received or where the missing ones went.

``DBF.audit()`` scans the file in a single pass.  Iterating the
returned session yields the live records (normal consumption) while
the same pass collects the audit evidence (review), so consumption
and review together read no more than ``max_read_ratio`` times the
file size (default 1.2).

.. code-block:: python

    from dbfread import DBF

    table = DBF('copy.dbf')
    with table.audit(checkpoint='copy.audit.json') as audit:
        for record in audit:
            handle(record)

    report = audit.report
    print(report.declared_records)    # count claimed by the header
    print(report.complete_records)    # fully read live records
    print(report.deleted_records)     # records flagged as deleted
    print(report.unconfirmed_records) # declared but not confirmable
    print(report.unconfirmed_ranges)  # byte ranges not confirmable
    print(report.tail_range)          # bytes after the last record
    print(report.bytes_read)          # total bytes read by the audit

Rows that are physically present but cannot be confirmed as valid
records (unknown separator byte, truncated record at the end of the
file) are reported separately in ``unconfirmed_ranges`` as ``(start,
end)`` byte offsets.  ``tail_range`` covers everything after the last
confirmable record, including the ``0x1a`` terminator byte and any
trailing data.

Checkpoints and resuming
------------------------

If ``checkpoint`` is given the audit state is written to that file
(atomically) when the scan finishes and when the ``with`` block exits,
so an interrupted run leaves a usable breakpoint.  A later run, also
in another process, resumes where the previous one stopped without
re-reading the already audited bytes:

.. code-block:: python

    # Second process, possibly much later:
    table = DBF('copy.dbf')
    with table.audit(checkpoint='copy.audit.json') as audit:
        for record in audit:
            handle(record)

A checkpoint is tied to one version of the DBF file.  It is never
overwritten by a different audit state: saving a conflicting state or
resuming from a checkpoint that belongs to another version of the
file raises ``dbfread.AuditStateConflict``.  Saving the exact same
state again is a harmless no-op.

Verifying a checkpoint
----------------------

A checkpoint can be verified against the DBF file in any process:

.. code-block:: python

    from dbfread import AuditReport

    report = AuditReport.load('copy.audit.json')
    report.verify('copy.dbf')          # cheap: size + header identity
    report.verify('copy.dbf', deep=True)  # also re-reads and checksums

``verify()`` returns ``True`` if the file matches the checkpoint and
raises ``dbfread.AuditVerificationError`` otherwise.  The deep check
costs one extra read pass over the audited byte range.
