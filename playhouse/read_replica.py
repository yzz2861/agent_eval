"""Read-replica naming alias for playhouse.snapshot_router."""

from .snapshot_router import *  # noqa: F401,F403
from .snapshot_router import (  # noqa: F401
    SnapshotRouter as ReadReplicaRouter,
    SnapshotRouter as ReadReplicaDatabase,
    SnapshotRouter as ReplicaRouter,
    SnapshotRouter as SnapshotDatabase,
    RouteLog as RouteRecorder,
)
