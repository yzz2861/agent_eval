Library usage
#############

Use the :py:class:`~pcapng.scanner.FileScanner` class to iterate over blocks
in a pcap-ng archive file, like this:

.. code-block:: python

    from pcapng import FileScanner

    with open('/tmp/mycapture.pcap') as fp:
        scanner = FileScanner(fp)
        for block in scanner:
            pass  # do something with the block...

Block types can be checked against blocks in :py:mod:`pcapng.blocks`.

Recovering a headless capture
=============================

A capture missing its beginning does not start with a Section Header Block
and cannot be read by :py:class:`~pcapng.scanner.FileScanner`. Use
:py:func:`~pcapng.recovery.resync` to locate the next valid section header,
or :py:func:`~pcapng.recovery.load_capture` with a recovered ``SHB + IDB``
prefix to decode the whole stream. Each section keeps its own byte order,
so mixed endianness sections are decoded independently.

.. code-block:: python

    from pcapng import load_capture

    result = load_capture("truncated.pcapng", prefix=recovered_prefix)
    for section in result.sections:
        print(section.index, section.endianness, len(section.blocks))

Comparing two captures of one interface
=======================================

:py:func:`~pcapng.reconcile.reconcile_captures` produces three parallel
preservation opinions: ``true_overlap`` (same interface and generation),
``only_in_a`` / ``only_in_b`` (uncovered) and ``cross_generation`` (matching
wire bytes across a device restart, not directly comparable).

.. code-block:: python

    from pcapng import reconcile_captures

    result = reconcile_captures("capture-a.pcapng", "capture-b.pcapng")
    print(result.summary)

Handover credentials
====================

:py:class:`~pcapng.handover.FragmentRegistry` stores the prefix fragment of
a handover batch and returns an opaque :py:class:`~pcapng.handover.Credential`.
The same credential retrieves the fragment after the handover batch number
changes.

.. code-block:: python

    from pcapng import FragmentRegistry

    registry = FragmentRegistry()
    credential = registry.register_fragment("batch-001", prefix_bytes)
    # later, in batch-002:
    prefix_bytes = registry.retrieve_fragment(credential)
