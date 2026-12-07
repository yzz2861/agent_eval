"""Top-level read-replica routing alias; implementation in snapshot_router."""

from playhouse.snapshot_router import *  # noqa: F401,F403
from playhouse.snapshot_router import (  # noqa: F401
    SnapshotRouter as ReadReplicaRouter,
    SnapshotRouter as ReadReplicaDatabase,
    SnapshotRouter as ReplicaRouter,
    SnapshotRouter as SnapshotDatabase,
    RouteLog as RouteRecorder,
    create_snapshot_router as create_read_replica_router,
)
