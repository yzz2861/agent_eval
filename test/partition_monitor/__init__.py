"""Offline business-partition subscription view for fakeredis keyspace notifications.

The desktop-monitor backend splits its two instrument-interface groups across
logical Redis databases:

* ``strings`` (弦乐乐器接口组) owns logical DB 0;
* ``winds`` (管乐乐器接口组) owns logical DB 1.

Both groups may expose the same key name inside their own DB, so the test view
must attribute every key-change notification to the DB channel that actually
published it and route the record to the business partition that subscribes to
that DB.

This package is test-only infrastructure built on the public
``fakeredis.FakeServer`` / ``fakeredis.FakeRedis`` API. It runs fully offline:
no real Redis server and no network access are required.
"""

from __future__ import annotations

from test.partition_monitor.view import (
    DEFAULT_SHARED_KEY,
    PARTITION_STRINGS,
    PARTITION_WINDS,
    CommandSpan,
    DbMutation,
    DbLedger,
    EventRecord,
    OfflinePartitionView,
    PartitionInbox,
    PartitionRoute,
    ReconfigureResult,
    normalize_routes,
    parse_keyspace_channel,
)

__all__ = [
    "DEFAULT_SHARED_KEY",
    "PARTITION_STRINGS",
    "PARTITION_WINDS",
    "CommandSpan",
    "DbMutation",
    "DbLedger",
    "EventRecord",
    "OfflinePartitionView",
    "PartitionInbox",
    "PartitionRoute",
    "ReconfigureResult",
    "normalize_routes",
    "parse_keyspace_channel",
]
