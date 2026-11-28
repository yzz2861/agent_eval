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

Offline sampled captures
========================

:py:class:`~pcapng.sampling.OfflineSamplingReader` groups packet blocks and
interface statistics by section and interface. It reports the packets and
bytes present in the capture plus observation boundaries from Interface
Statistics Blocks.

Sampling ratios must be supplied as authoritative configuration. Free-text
comments are retained as notes, but never parsed to infer a ratio. If a ratio
is unknown, changes inside an observation, or capture statistics disagree with
packet blocks, the matching interval is listed as unavailable for total
traffic inference. The captured packet count remains directly verifiable from
the file.

.. code-block:: python

    from pcapng import OfflineSamplingReader

    with open('/tmp/sampled.pcapng', 'rb') as fp:
        reader = OfflineSamplingReader(
            fp,
            sampling_ratios={0: 0.1, 1: ((0.0, 60.0, 0.1), (60.0, 120.0, 0.01))}
        )
        report = reader.read_report()
