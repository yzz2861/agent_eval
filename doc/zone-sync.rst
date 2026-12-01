.. _zone-sync:

In-memory zone synchronization
==============================

The :mod:`dns.zone_sync` module provides a small planning and application
layer for serial-driven IXFR-style differences.  It validates a chain of
local transfer messages segment by segment, uses
:class:`dns.xfr.Inbound` and ``dns.zone.Zone`` transactions to apply valid
plans, selects an AXFR plan when incremental history is missing, and uses
TTL-sensitive RRset snapshots to compare incremental and full-transfer
results.

.. automodule:: dns.zone_sync
   :members:
   :show-inheritance:
