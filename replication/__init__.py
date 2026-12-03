"""Reopenable, atomic SQLite batch replication built on aiosqlite.

The package implements a small replication interface for a reconciliation
replica:

- the caller owns a monotonic source sequence (``SourceChange.seq``) and a
  per-change target operation (``TargetOperation``);
- ``Replicator.apply_batch`` applies every target modification together
  with a per-sequence confirmation ledger and the watermark in one
  ``BEGIN IMMEDIATE``/``COMMIT`` transaction;
- every observed source stream is validated for strict monotonic order
  (``replication.order``), and a source-side audit can re-check the order
  observed from SQLite;
- reopening a target reads the watermark and resumes with
  ``seq > watermark``, so rolled-back batches are replayed while committed
  batches are never copied again.

Run the fault simulation with::

    python -m replication.simulate
"""

from .errors import BatchAborted, ReplicationError, SourceOrderError, SourceOrderViolation
from .faults import (
    DisconnectAfterCommitHook,
    InjectedFault,
    InjectedMidBatchError,
    MidBatchFault,
    SimulatedDisconnect,
    disconnect_after_commit,
)
from .model import BatchResult, CopyStats, SourceChange, TargetOperation
from .order import OrderAuditReport, audit_source_order, assert_source_order, check_stream_order
from .replicator import Replicator

__all__ = [
    "BatchAborted",
    "BatchResult",
    "CopyStats",
    "DisconnectAfterCommitHook",
    "InjectedFault",
    "InjectedMidBatchError",
    "MidBatchFault",
    "OrderAuditReport",
    "Replicator",
    "ReplicationError",
    "SimulatedDisconnect",
    "SourceChange",
    "SourceOrderError",
    "SourceOrderViolation",
    "TargetOperation",
    "assert_source_order",
    "audit_source_order",
    "check_stream_order",
    "disconnect_after_commit",
]

__version__ = "1.0.0"
