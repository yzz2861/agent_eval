"""Async mirror for bounded AOF transaction reconciliation."""

from __future__ import annotations

import asyncio
import os
from typing import Any, BinaryIO, Sequence

from redis.aof_recovery import (
    DEFAULT_AOF_TAIL_BUDGET,
    AofRecoveryResult,
    AofReplayResult,
    AofTransactionConflictError,
    AofTransactionError,
    AofTransactionGroup,
    AofTransactionReport,
    _manifest_matches,
    decode_aof_text,
    normalize_operations,
    transaction_manifest,
    transaction_marker_key,
)
from redis.aof_recovery import (
    inspect_aof_transaction as _inspect_aof_transaction_sync,
)


async def inspect_aof_transaction(
    source: str | os.PathLike[str] | BinaryIO,
    transaction_id: str,
    *,
    read_budget_bytes: int = DEFAULT_AOF_TAIL_BUDGET,
    expected_operations: Sequence[tuple[str, str]] | None = None,
) -> AofTransactionReport:
    """Asynchronously inspect the bounded AOF tail for one transaction."""
    return await asyncio.to_thread(
        _inspect_aof_transaction_sync,
        source,
        transaction_id,
        read_budget_bytes=read_budget_bytes,
        expected_operations=expected_operations,
    )


async def read_transaction_state(
    client: Any, group: AofTransactionGroup
) -> dict[str, str]:
    """Read the current business keys for a reconciled group."""
    if not group.keys:
        return {}
    values = await client.mget(*group.keys)
    return {
        key: decode_aof_text(value)
        for key, value in zip(group.keys, values, strict=True)
    }


async def replay_aof_transaction(
    client: Any,
    transaction_id: str,
    operations: Sequence[tuple[str, str]],
    *,
    manifest: str | None = None,
) -> AofReplayResult:
    """Apply a known key-value SET group idempotently asynchronously."""
    normalized = normalize_operations(operations)
    if not normalized:
        raise ValueError("operations must contain at least one key/value pair")
    marker_key = transaction_marker_key(transaction_id)
    marker_payload = manifest or transaction_manifest(transaction_id, normalized)
    keys = [key for key, _ in normalized]

    existing_marker = await client.get(marker_key)
    if existing_marker is not None:
        existing_text = decode_aof_text(existing_marker)
        if _manifest_matches(existing_text, transaction_id, normalized):
            values = await client.mget(*keys)
            state = {
                key: decode_aof_text(value)
                for key, value in zip(keys, values, strict=True)
            }
            return AofReplayResult(
                transaction_id=transaction_id,
                action="already_committed",
                marker_key=marker_key,
                state=state,
            )
        raise AofTransactionConflictError(
            f"transaction {transaction_id!r} already has a different marker"
        )

    pipeline = client.pipeline(transaction=True)
    pipeline.set(marker_key, marker_payload)
    for key, value in normalized:
        pipeline.set(key, value)
    responses = tuple(await pipeline.execute())
    values = await client.mget(*keys)
    state = {
        key: decode_aof_text(value) for key, value in zip(keys, values, strict=True)
    }
    return AofReplayResult(
        transaction_id=transaction_id,
        action="replayed",
        marker_key=marker_key,
        state=state,
        responses=responses,
    )


async def recover_aof_transaction(
    client: Any,
    source: str | os.PathLike[str] | BinaryIO,
    transaction_id: str,
    operations: Sequence[tuple[str, str]] | None = None,
    *,
    read_budget_bytes: int = DEFAULT_AOF_TAIL_BUDGET,
) -> AofRecoveryResult:
    """Reconcile and replay one startup transaction asynchronously."""
    report = await inspect_aof_transaction(
        source,
        transaction_id,
        read_budget_bytes=read_budget_bytes,
        expected_operations=operations,
    )

    if report.status == "committed" and report.group is not None:
        state = await read_transaction_state(client, report.group)
        return AofRecoveryResult(
            report=report,
            action="verified",
            state=state,
            replay=None,
        )

    if operations is not None:
        replay_operations = normalize_operations(operations)
    elif report.group is not None and report.group.operations:
        replay_operations = tuple(
            (operation.key, operation.value) for operation in report.group.operations
        )
    else:
        raise AofTransactionError(
            f"cannot replay transaction {transaction_id!r} without known operations"
        )

    replay = await replay_aof_transaction(client, transaction_id, replay_operations)
    action = "already_committed" if replay.action == "already_committed" else "replayed"
    return AofRecoveryResult(
        report=report,
        action=action,
        state=replay.state,
        replay=replay,
    )


class AsyncAofTransactionReconciler:
    """Bind an AOF source and transaction identity for async repeated checks."""

    def __init__(
        self,
        source: str | os.PathLike[str] | BinaryIO,
        transaction_id: str,
        *,
        read_budget_bytes: int = DEFAULT_AOF_TAIL_BUDGET,
    ) -> None:
        self.source = source
        self.transaction_id = transaction_id
        self.read_budget_bytes = read_budget_bytes

    async def inspect(
        self,
        expected_operations: Sequence[tuple[str, str]] | None = None,
    ) -> AofTransactionReport:
        return await inspect_aof_transaction(
            self.source,
            self.transaction_id,
            read_budget_bytes=self.read_budget_bytes,
            expected_operations=expected_operations,
        )

    async def recover(
        self,
        client: Any,
        operations: Sequence[tuple[str, str]] | None = None,
    ) -> AofRecoveryResult:
        return await recover_aof_transaction(
            client,
            self.source,
            self.transaction_id,
            operations,
            read_budget_bytes=self.read_budget_bytes,
        )
