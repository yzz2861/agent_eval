The tdmsinfo Command
====================

npTDMS comes with a command line program, ``tdmsinfo``, which
lists the contents of a TDMS file.
Usage looks like::

    tdmsinfo [--properties] [--audit] [--json] tdms_file

Passing the ``--properties`` or ``-p`` argument will include TDMS object
properties in the printed information as well as the data type and length of channels.

The output of tdmsinfo including properties will look something like::

    /
      properties:
        name: test_file
      /'group_1'
        properties:
          group_property: property value
        /'group_1'/'channel_1'
          data type: Uint32
          length: 2000
          properties:
            wf_start_time: 2016-12-3014:56:00+00:00
            wf_increment: 0.0005
            wf_samples: 200

There is also a ``--debug`` or ``-d`` argument that will output debug information
to stderr, which can be useful when debugging a problem with a TDMS file.

Read-only metadata audit
------------------------

Pass --audit (or --metadata-audit, --metadata, or --reading-list) to print a
read-only segment reading list after the normal object listing. The audit uses
metadata and segment byte boundaries only; it does not read or decode sample
payloads.

For each channel in the final segment, the report separates the count declared
by the channel metadata from the number of complete samples verifiable from the
bytes already landed. It also reports missing sample and byte ranges. Counts
from complete segments preceding the tail are summed separately so they can be
checked independently.

If the final segment is incomplete, tdmsinfo includes this audit automatically.
Pass --json to print the structured MetadataAudit report instead of the text
listing. The same report is available from TdmsFile.metadata_audit() and
audit_tdms_metadata().
