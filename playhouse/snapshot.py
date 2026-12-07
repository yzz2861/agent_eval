"""Snapshot naming alias for playhouse.snapshot_router."""

from .snapshot_router import *  # noqa: F401,F403
from .snapshot_router import (  # noqa: F401
    SnapshotRouter as Snapshot,
    Replicator as SnapshotReplicator,
    RouteLog as SnapshotRouteLog,
)
