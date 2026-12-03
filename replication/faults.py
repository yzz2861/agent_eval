"""Fault-injection helpers used by the reopen/recovery simulation.

These helpers are intentionally small and explicit: the simulation drives
the same :class:`~replication.replicator.Replicator` code path as production,
only the failure source is injected.
"""

from __future__ import annotations

from typing import Awaitable, Callable, Optional

import aiosqlite

from .model import BatchResult, SourceChange


class InjectedFault(RuntimeError):
    """Marker base class for faults deliberately injected by the simulation."""


class InjectedMidBatchError(InjectedFault):
    """Raised inside a target operation to simulate a mid-batch failure."""


#: Signature of a post-commit hook (used to model an immediate disconnect).
CommitHook = Callable[[BatchResult], Awaitable[None]]

#: Alias kept for the public package exports.
DisconnectAfterCommitHook = CommitHook


class MidBatchFault:
    """Fail the target operation when the observed sequence hits ``fail_seq``."""

    def __init__(self, fail_seq: int, message: Optional[str] = None) -> None:
        self.fail_seq = fail_seq
        self.message = message or f"injected mid-batch failure at seq={fail_seq}"
        self.triggered = False

    def maybe_fail(self, change: SourceChange) -> None:
        if change.seq == self.fail_seq:
            self.triggered = True
            raise InjectedMidBatchError(self.message)


class SimulatedDisconnect(InjectedFault):
    """Raised after a batch commit to model an immediate connection drop."""


def disconnect_after_commit(
    connection: aiosqlite.Connection,
    *,
    at_seq_end: Optional[int] = None,
    message: str = "simulated disconnect immediately after commit",
) -> CommitHook:
    """Build an ``on_committed`` hook that closes ``connection`` then raises.

    The hook runs only after the batch's ``COMMIT`` has succeeded, so the
    batch's target modifications, ledger rows and watermark are already
    durable.  When ``at_seq_end`` is given, the disconnect happens only for
    the batch whose committed end sequence matches it.
    """

    async def hook(result: BatchResult) -> None:
        if at_seq_end is not None and result.seq_end != at_seq_end:
            return
        await connection.close()
        raise SimulatedDisconnect(
            f"{message} (batch {result.batch_id} committed seq ..{result.seq_end})"
        )

    return hook
