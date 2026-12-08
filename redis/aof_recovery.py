"""Bounded reconciliation for transaction groups in a Redis AOF tail.

After a crash and an AOF truncation, the client cannot infer which logical
batch was lost from individual command replies.  This module reads only the
last bounded segment of an AOF file, decodes complete RESP command frames,
and groups a transaction by a stable application identity.

A group is reported as committed only when its identity marker and the
terminal EXEC frame are complete and its manifest checksum is valid.  A
partially written group is always reported as not_persisted as a whole; the
complete frames preceding the damaged boundary remain available in
confirmed_prefix.  Replay uses the same transaction identity and a reserved
marker key so a retried group does not apply the batch twice.
"""

from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, BinaryIO, Iterable, Literal, Sequence

from redis.exceptions import RedisError

AOF_TRANSACTION_SCHEMA = "redis-py.aof-transaction/v1"
AOF_TRANSACTION_KEY_PREFIX = "_redis-py:aof-txn:"
DEFAULT_AOF_TAIL_BUDGET = 512 * 1024
_CRLF = b"\r\n"

AofTransactionStatus = Literal["committed", "not_persisted", "absent"]
AofRecoveryAction = Literal["verified", "replayed", "already_committed"]


class AofTransactionError(RedisError):
    """Raised when an AOF transaction cannot be reconciled or replayed."""


class AofTransactionConflictError(AofTransactionError):
    """Raised when a transaction ID is reused with different operations."""


@dataclass(frozen=True, slots=True)
class AofFrame:
    """One complete RESP command frame in an AOF file."""

    offset: int
    end_offset: int
    command: str
    arguments: tuple[bytes, ...]


@dataclass(frozen=True, slots=True)
class AofTailDamage:
    """The first unreadable or incomplete tail region."""

    offset: int
    available_bytes: int
    reason: str


@dataclass(frozen=True, slots=True)
class AofOperation:
    """A verified key-value SET operation in a transaction group."""

    key: str
    value: str
    offset: int


@dataclass(frozen=True, slots=True)
class AofTransactionGroup:
    """The AOF frames belonging to one known transaction identity."""

    transaction_id: str
    schema: str
    marker_key: str
    start_offset: int
    safe_offset: int
    end_offset: int | None
    complete: bool
    integrity_valid: bool
    frames: tuple[AofFrame, ...] = field(default_factory=tuple)
    operations: tuple[AofOperation, ...] = field(default_factory=tuple)
    declared_operations: tuple[tuple[str, str], ...] = field(default_factory=tuple)
    digest: str | None = None
    identity_source: str = "marker"

    @property
    def keys(self) -> tuple[str, ...]:
        return tuple(operation.key for operation in self.operations)

    def state(self) -> dict[str, str]:
        return {operation.key: operation.value for operation in self.operations}


@dataclass(frozen=True, slots=True)
class AofTransactionReport:
    """Persistent conclusion for one known transaction identity."""

    transaction_id: str
    status: AofTransactionStatus
    path: str | None
    file_size: int
    tail_offset: int
    bytes_read: int
    read_calls: int
    group: AofTransactionGroup | None
    confirmed_prefix: tuple[AofFrame, ...]
    boundary_offset: int | None
    damage: AofTailDamage | None = None
    expected_matches: bool | None = None

    @property
    def persisted(self) -> bool:
        return self.status == "committed"


@dataclass(frozen=True, slots=True)
class AofReplayResult:
    """Result of checking or replaying one transaction group."""

    transaction_id: str
    action: AofRecoveryAction
    marker_key: str
    state: dict[str, str]
    responses: tuple[Any, ...] = field(default_factory=tuple)


@dataclass(frozen=True, slots=True)
class AofRecoveryResult:
    """The AOF reconciliation report plus the replay outcome."""

    report: AofTransactionReport
    action: AofRecoveryAction
    state: dict[str, str]
    replay: AofReplayResult | None = None


def decode_aof_text(value: bytes | str | None) -> str:
    """Decode an AOF bulk argument using UTF-8 with a stable replacement."""
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    return bytes(value).decode("utf-8", errors="replace")


def transaction_marker_key(transaction_id: str) -> str:
    """Return the reserved AOF identity key for a transaction."""
    return f"{AOF_TRANSACTION_KEY_PREFIX}{transaction_id}"


def normalize_operations(
    operations: Iterable[tuple[str, str]],
) -> tuple[tuple[str, str], ...]:
    return tuple((str(key), str(value)) for key, value in operations)


def transaction_manifest(
    transaction_id: str,
    operations: Sequence[tuple[str, str]],
) -> str:
    """Build the deterministic JSON marker value and its operation digest."""
    normalized = normalize_operations(operations)
    canonical = {
        "schema": AOF_TRANSACTION_SCHEMA,
        "id": transaction_id,
        "operations": [list(operation) for operation in normalized],
    }
    canonical_bytes = json.dumps(
        canonical, ensure_ascii=False, separators=(",", ":"), sort_keys=True
    ).encode("utf-8")
    digest = hashlib.sha256(canonical_bytes).hexdigest()
    manifest = dict(canonical)
    manifest["digest"] = digest
    return json.dumps(
        manifest, ensure_ascii=False, separators=(",", ":"), sort_keys=True
    )


def encode_resp_command(*arguments: str | bytes) -> bytes:
    """Encode one Redis RESP2 command array."""
    encoded = bytearray(b"*" + str(len(arguments)).encode("ascii") + _CRLF)
    for argument in arguments:
        data = (
            argument.encode("utf-8") if isinstance(argument, str) else bytes(argument)
        )
        encoded.extend(b"$" + str(len(data)).encode("ascii") + _CRLF)
        encoded.extend(data)
        encoded.extend(_CRLF)
    return bytes(encoded)


def encode_aof_transaction_group(
    transaction_id: str,
    operations: Sequence[tuple[str, str]],
    *,
    manifest: str | None = None,
) -> bytes:
    """Encode MULTI, identity marker, business SETs and EXEC frames."""
    marker = manifest or transaction_manifest(transaction_id, operations)
    frames = [encode_resp_command("MULTI")]
    frames.append(
        encode_resp_command("SET", transaction_marker_key(transaction_id), marker)
    )
    for key, value in normalize_operations(operations):
        frames.append(encode_resp_command("SET", key, value))
    frames.append(encode_resp_command("EXEC"))
    return b"".join(frames)


def _manifest_matches(
    marker_value: str,
    transaction_id: str,
    operations: Sequence[tuple[str, str]],
) -> bool:
    try:
        stored = json.loads(marker_value)
    except (json.JSONDecodeError, TypeError):
        return False
    if not isinstance(stored, dict):
        return False
    expected_operations = normalize_operations(operations)
    stored_operations = stored.get("operations")
    if stored.get("id") != transaction_id:
        return False
    if [tuple(operation) for operation in stored_operations or []] != list(
        expected_operations
    ):
        return False
    canonical = {
        "schema": stored.get("schema", AOF_TRANSACTION_SCHEMA),
        "id": transaction_id,
        "operations": [list(operation) for operation in expected_operations],
    }
    digest = hashlib.sha256(
        json.dumps(
            canonical, ensure_ascii=False, separators=(",", ":"), sort_keys=True
        ).encode("utf-8")
    ).hexdigest()
    return stored.get("digest") == digest


@dataclass(slots=True)
class _ReadCounters:
    bytes_read: int = 0
    read_calls: int = 0
    seeks: int = 0


def _read_tail(
    source: str | os.PathLike[str] | BinaryIO,
    budget_bytes: int,
) -> tuple[str | None, int, int, bytes, _ReadCounters]:
    counters = _ReadCounters()
    if isinstance(source, (str, os.PathLike)):
        path = Path(source)
        if path.is_dir():
            incremental_files = sorted(path.glob("*.incr.aof"))
            if incremental_files:
                path = incremental_files[-1]
            else:
                aof_files = sorted(path.glob("*.aof"))
                if not aof_files:
                    raise AofTransactionError(f"no AOF file found in {path}")
                path = aof_files[-1]
        file_size = path.stat().st_size
        tail_start = max(0, file_size - budget_bytes)
        with path.open("rb") as handle:
            handle.seek(tail_start)
            counters.seeks += 1
            chunks: list[bytes] = []
            remaining = file_size - tail_start
            while remaining > 0:
                chunk = handle.read(min(65_536, remaining))
                if not chunk:
                    break
                counters.bytes_read += len(chunk)
                counters.read_calls += 1
                chunks.append(chunk)
                remaining -= len(chunk)
        data = b"".join(chunks)
        return str(path), file_size, file_size - len(data), data, counters

    handle = source
    file_size: int | None = None
    tail_start = 0
    if hasattr(handle, "seek") and hasattr(handle, "tell"):
        try:
            file_size = handle.seek(0, os.SEEK_END)
            tail_start = max(0, file_size - budget_bytes)
            handle.seek(tail_start)
            counters.seeks += 1
        except OSError:
            file_size = None
    chunks = []
    remaining = budget_bytes
    while remaining > 0:
        chunk = handle.read(min(65_536, remaining))
        if not chunk:
            break
        counters.bytes_read += len(chunk)
        counters.read_calls += 1
        chunks.append(chunk)
        remaining -= len(chunk)
    data = b"".join(chunks)
    if file_size is None:
        file_size = tail_start + len(data)
    return None, file_size, tail_start, data, counters


def _next_frame_start(data: bytes, position: int) -> int | None:
    candidate = data.find(b"*", position + 1)
    while candidate != -1:
        line_end = data.find(_CRLF, candidate + 1)
        if line_end != -1 and data[candidate + 1 : line_end].isdigit():
            return candidate
        candidate = data.find(b"*", candidate + 1)
    return None


def _parse_resp_frames(
    data: bytes, base_offset: int
) -> tuple[tuple[AofFrame, ...], AofTailDamage | None]:
    frames: list[AofFrame] = []
    position = 0
    damage: AofTailDamage | None = None

    while position < len(data):
        if data[position] != ord("*"):
            next_position = _next_frame_start(data, position)
            if next_position is None:
                damage = AofTailDamage(
                    base_offset + position,
                    len(data) - position,
                    "unframed_tail",
                )
                break
            position = next_position
            continue

        frame_start = position
        header_end = data.find(_CRLF, position + 1)
        if header_end == -1:
            damage = AofTailDamage(
                base_offset + frame_start,
                len(data) - frame_start,
                "truncated_resp_header",
            )
            break

        header = data[position + 1 : header_end]
        if not header.isdigit():
            next_position = _next_frame_start(data, position)
            if next_position is None:
                damage = AofTailDamage(
                    base_offset + frame_start,
                    len(data) - frame_start,
                    "invalid_resp_header",
                )
                break
            position = next_position
            continue

        argument_count = int(header)
        position = header_end + len(_CRLF)
        arguments: list[bytes] = []
        truncated = False

        for _ in range(argument_count):
            if position >= len(data) or data[position] != ord("$"):
                truncated = True
                break
            length_end = data.find(_CRLF, position + 1)
            if length_end == -1:
                truncated = True
                break
            length_text = data[position + 1 : length_end]
            if not length_text.isdigit():
                truncated = True
                break
            bulk_length = int(length_text)
            position = length_end + len(_CRLF)
            if bulk_length < 0 or position + bulk_length + len(_CRLF) > len(data):
                truncated = True
                break
            arguments.append(data[position : position + bulk_length])
            position += bulk_length + len(_CRLF)

        if truncated:
            damage = AofTailDamage(
                base_offset + frame_start,
                len(data) - frame_start,
                "truncated_resp_frame",
            )
            break

        command = decode_aof_text(arguments[0]) if arguments else ""
        frames.append(
            AofFrame(
                offset=base_offset + frame_start,
                end_offset=base_offset + position,
                command=command.upper(),
                arguments=tuple(arguments),
            )
        )

    return tuple(frames), damage


def _build_group(
    transaction_id: str,
    group_frames: list[AofFrame],
    *,
    complete: bool,
    end_offset: int | None,
    expected_operations: Sequence[tuple[str, str]] | None = None,
) -> AofTransactionGroup | None:
    marker_frame: AofFrame | None = None
    manifest: dict[str, Any] | None = None
    direct_operations: list[AofOperation] = []

    for frame in group_frames:
        if frame.command != "SET" or len(frame.arguments) < 2:
            continue
        if len(frame.arguments) < 3:
            continue
        key = decode_aof_text(frame.arguments[1])
        if key.startswith(AOF_TRANSACTION_KEY_PREFIX):
            marker_frame = frame
            try:
                parsed = json.loads(decode_aof_text(frame.arguments[2]))
            except (json.JSONDecodeError, TypeError):
                parsed = None
            if isinstance(parsed, dict):
                manifest = parsed
        else:
            direct_operations.append(
                AofOperation(
                    key=key,
                    value=decode_aof_text(frame.arguments[2]),
                    offset=frame.offset,
                )
            )

    marker_key = transaction_marker_key(transaction_id)
    marker_id = transaction_id
    if marker_frame is not None:
        marker_key = decode_aof_text(marker_frame.arguments[1])
        if marker_key.startswith(AOF_TRANSACTION_KEY_PREFIX):
            marker_id = marker_key[len(AOF_TRANSACTION_KEY_PREFIX) :]

    manifest_id = manifest.get("id") if manifest else None
    expected = normalize_operations(expected_operations) if expected_operations else ()
    if marker_frame is not None:
        if marker_id != transaction_id and manifest_id != transaction_id:
            return None
        if manifest_id is not None and manifest_id != transaction_id:
            return None
        identity_source = "marker"
    else:
        actual_operations = tuple(
            (operation.key, operation.value) for operation in direct_operations
        )
        if not expected or actual_operations != expected:
            return None
        identity_source = "operations"

    declared: tuple[tuple[str, str], ...] = ()
    digest = None
    integrity_valid = marker_frame is not None or complete
    schema = AOF_TRANSACTION_SCHEMA
    if manifest is not None:
        schema = str(manifest.get("schema", AOF_TRANSACTION_SCHEMA))
        digest = manifest.get("digest")
        raw_operations = manifest.get("operations") or []
        declared = normalize_operations(
            (
                (str(item[0]), str(item[1]))
                for item in raw_operations
                if isinstance(item, (list, tuple))
            )
        )
        integrity_valid = _manifest_matches(
            decode_aof_text(marker_frame.arguments[2]) if marker_frame else "",
            transaction_id,
            declared,
        )
    elif marker_frame is None:
        integrity_valid = complete

    operations = tuple(direct_operations)
    if not operations and declared:
        operations = tuple(
            AofOperation(
                key=key,
                value=value,
                offset=marker_frame.offset if marker_frame else 0,
            )
            for key, value in declared
        )

    start_offset = group_frames[0].offset if group_frames else 0
    safe_offset = group_frames[-1].end_offset if group_frames else start_offset
    return AofTransactionGroup(
        transaction_id=transaction_id,
        schema=schema,
        marker_key=marker_key,
        start_offset=start_offset,
        safe_offset=safe_offset,
        end_offset=end_offset,
        complete=complete,
        integrity_valid=integrity_valid,
        frames=tuple(group_frames),
        operations=operations,
        declared_operations=declared,
        digest=str(digest) if digest is not None else None,
        identity_source=identity_source,
    )


def _find_matching_group(
    frames: tuple[AofFrame, ...],
    transaction_id: str,
    expected_operations: Sequence[tuple[str, str]] | None = None,
) -> AofTransactionGroup | None:
    matches: list[AofTransactionGroup] = []
    index = 0
    while index < len(frames):
        frame = frames[index]
        if frame.command != "MULTI":
            index += 1
            continue

        group_frames: list[AofFrame] = [frame]
        current = index + 1
        complete = False
        end_offset: int | None = None
        while current < len(frames):
            group_frame = frames[current]
            group_frames.append(group_frame)
            if group_frame.command == "EXEC":
                complete = True
                end_offset = group_frame.end_offset
                current += 1
                break
            current += 1

        group = _build_group(
            transaction_id,
            group_frames,
            complete=complete,
            end_offset=end_offset,
            expected_operations=expected_operations,
        )
        if group is not None:
            matches.append(group)
        index = current if complete else len(frames)

    return matches[-1] if matches else None


def inspect_aof_transaction(
    source: str | os.PathLike[str] | BinaryIO,
    transaction_id: str,
    *,
    read_budget_bytes: int = DEFAULT_AOF_TAIL_BUDGET,
    expected_operations: Sequence[tuple[str, str]] | None = None,
) -> AofTransactionReport:
    """Inspect the AOF tail for the durable outcome of one transaction ID.

    The source is read from its end in one bounded segment.  The returned
    report never treats a group without a valid terminal commit as persisted,
    even when some or all of its command frames are already present.
    """
    if not transaction_id or not isinstance(transaction_id, str):
        raise ValueError("transaction_id must be a non-empty string")
    if read_budget_bytes <= 0:
        raise ValueError("read_budget_bytes must be positive")

    path, file_size, tail_offset, data, counters = _read_tail(source, read_budget_bytes)
    frames, damage = _parse_resp_frames(data, tail_offset)
    expected = (
        normalize_operations(expected_operations) if expected_operations else None
    )
    group = _find_matching_group(frames, transaction_id, expected)
    expected_matches: bool | None = None
    if expected is not None and group is not None:
        actual = group.state()
        expected_matches = all(actual.get(key) == value for key, value in expected)
        expected_matches = expected_matches and len(actual) == len(expected)

    if group is None:
        return AofTransactionReport(
            transaction_id=transaction_id,
            status="absent",
            path=path,
            file_size=file_size,
            tail_offset=tail_offset,
            bytes_read=counters.bytes_read,
            read_calls=counters.read_calls,
            group=None,
            confirmed_prefix=(),
            boundary_offset=None,
            damage=damage,
            expected_matches=expected_matches,
        )

    if group.complete and group.integrity_valid:
        return AofTransactionReport(
            transaction_id=transaction_id,
            status="committed",
            path=path,
            file_size=file_size,
            tail_offset=tail_offset,
            bytes_read=counters.bytes_read,
            read_calls=counters.read_calls,
            group=group,
            confirmed_prefix=group.frames,
            boundary_offset=group.end_offset,
            damage=damage,
            expected_matches=expected_matches,
        )

    if damage is None:
        damage = AofTailDamage(
            offset=group.safe_offset,
            available_bytes=max(0, file_size - group.safe_offset),
            reason="missing_transaction_commit",
        )

    return AofTransactionReport(
        transaction_id=transaction_id,
        status="not_persisted",
        path=path,
        file_size=file_size,
        tail_offset=tail_offset,
        bytes_read=counters.bytes_read,
        read_calls=counters.read_calls,
        group=group,
        confirmed_prefix=group.frames,
        boundary_offset=group.safe_offset,
        damage=damage,
        expected_matches=expected_matches,
    )


def read_transaction_state(client: Any, group: AofTransactionGroup) -> dict[str, str]:
    """Read the current business keys for a reconciled group."""
    if not group.keys:
        return {}
    values = client.mget(*group.keys)
    return {
        key: decode_aof_text(value)
        for key, value in zip(group.keys, values, strict=True)
    }


def replay_aof_transaction(
    client: Any,
    transaction_id: str,
    operations: Sequence[tuple[str, str]],
    *,
    manifest: str | None = None,
) -> AofReplayResult:
    """Apply a known key-value SET group idempotently.

    A matching reserved marker makes the call return the existing state without
    sending the business pipeline again.  A different marker payload raises
    AofTransactionConflictError.
    """
    normalized = normalize_operations(operations)
    if not normalized:
        raise ValueError("operations must contain at least one key/value pair")
    marker_key = transaction_marker_key(transaction_id)
    marker_payload = manifest or transaction_manifest(transaction_id, normalized)
    keys = [key for key, _ in normalized]

    existing_marker = client.get(marker_key)
    if existing_marker is not None:
        existing_text = decode_aof_text(existing_marker)
        if _manifest_matches(existing_text, transaction_id, normalized):
            values = client.mget(*keys)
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
    responses = tuple(pipeline.execute())
    values = client.mget(*keys)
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


def recover_aof_transaction(
    client: Any,
    source: str | os.PathLike[str] | BinaryIO,
    transaction_id: str,
    operations: Sequence[tuple[str, str]] | None = None,
    *,
    read_budget_bytes: int = DEFAULT_AOF_TAIL_BUDGET,
) -> AofRecoveryResult:
    """Reconcile one startup transaction and replay it only when unpersisted."""
    report = inspect_aof_transaction(
        source,
        transaction_id,
        read_budget_bytes=read_budget_bytes,
        expected_operations=operations,
    )

    if report.status == "committed" and report.group is not None:
        state = read_transaction_state(client, report.group)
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

    replay = replay_aof_transaction(client, transaction_id, replay_operations)
    action: AofRecoveryAction = (
        "already_committed" if replay.action == "already_committed" else "replayed"
    )
    return AofRecoveryResult(
        report=report,
        action=action,
        state=replay.state,
        replay=replay,
    )


class AofTransactionReconciler:
    """Bind an AOF source and transaction identity for repeated checks."""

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

    def inspect(
        self,
        expected_operations: Sequence[tuple[str, str]] | None = None,
    ) -> AofTransactionReport:
        return inspect_aof_transaction(
            self.source,
            self.transaction_id,
            read_budget_bytes=self.read_budget_bytes,
            expected_operations=expected_operations,
        )

    def recover(
        self,
        client: Any,
        operations: Sequence[tuple[str, str]] | None = None,
    ) -> AofRecoveryResult:
        return recover_aof_transaction(
            client,
            self.source,
            self.transaction_id,
            operations,
            read_budget_bytes=self.read_budget_bytes,
        )
