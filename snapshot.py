"""Top-level snapshot routing alias for playhouse.snapshot_router."""

from playhouse.snapshot_router import *  # noqa: F401,F403
from playhouse.snapshot_router import (  # noqa: F401
    SnapshotRouter as Snapshot,
    Replicator as SnapshotReplicator,
    RouteLog as SnapshotRouteLog,
)
