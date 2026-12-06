"""Local acceptance checks for moving cache objects between Redis databases.

The checks use fakeredis' real ``DUMP``/``RESTORE`` commands and read the restored objects back through ordinary
client commands (``TYPE``, ``PTTL``, ``SISMEMBER``, ``HGET``, ``XRANGE``).  They deliberately do not compare the
server's internal Python dictionaries: the wire-visible type, contents and remaining expiry are the contract.

``DUMP`` does not include the key's TTL, just as on a real Redis server, so each sample carries an explicit TTL
declaration.  A declaration can be a plain TTL or a TTL shifted for time spent in the backup/restore path.
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Any, Literal

from redis.exceptions import ResponseError

from fakeredis._clients._sync import FakeRedis
from fakeredis._core._server import FakeServer

Kind = Literal["set", "hash", "stream"]


def _text(value: Any) -> str:
    """Normalise bytes replies and decoded replies to the same comparison form."""
    if isinstance(value, bytes):
        return value.decode()
    return str(value)


@dataclass(frozen=True)
class TtlDeclaration:
    """How the destination TTL is declared when RESTORE is issued.

    ``ttl_ms`` is the TTL the object had when it was dumped.  ``ttl_shift_ms`` is an optional migration offset
    (negative when the restore happens later than the declaration was captured) applied to that baseline.  A
    shifted declaration still describes a live key, so its translated TTL is clamped to at least one millisecond.
    """

    ttl_ms: int | None = None
    ttl_shift_ms: int = 0

    def __post_init__(self) -> None:
        if self.ttl_ms is not None and self.ttl_ms <= 0:
            raise ValueError("ttl_ms must be positive when declared")
        if self.ttl_ms is None and self.ttl_shift_ms != 0:
            raise ValueError("ttl_shift_ms requires ttl_ms")

    @property
    def restore_ttl_ms(self) -> int:
        """The exact millisecond value passed to RESTORE (zero means no expiry)."""
        if self.ttl_ms is None:
            return 0
        return max(1, self.ttl_ms + self.ttl_shift_ms)

    @property
    def mode(self) -> str:
        if self.ttl_ms is None:
            return "persistent"
        if self.ttl_shift_ms:
            return "shifted-ttl"
        return "ttl"


@dataclass(frozen=True)
class CacheSample:
    """One small object to move from the source database to the destination database."""

    name: str
    key: str
    kind: Kind
    payload: Any
    ttl: TtlDeclaration = TtlDeclaration()


@dataclass(frozen=True)
class AcceptanceResult:
    name: str
    detail: str


def default_samples() -> tuple[CacheSample, ...]:
    """Small set, hash and stream samples covering both TTL declaration styles."""
    return (
        CacheSample(
            "set-ttl",
            "cache:acceptance:set:ttl",
            "set",
            ("alpha", "beta", "gamma"),
            TtlDeclaration(ttl_ms=6000),
        ),
        CacheSample(
            "set-shifted-ttl",
            "cache:acceptance:set:shifted",
            "set",
            ("red", "green", "blue"),
            TtlDeclaration(ttl_ms=6000, ttl_shift_ms=-1500),
        ),
        CacheSample(
            "hash-ttl",
            "cache:acceptance:hash:ttl",
            "hash",
            {"user": "42", "state": "ready"},
            TtlDeclaration(ttl_ms=7000),
        ),
        CacheSample(
            "hash-shifted-ttl",
            "cache:acceptance:hash:shifted",
            "hash",
            {"region": "cn", "version": "v3"},
            TtlDeclaration(ttl_ms=7000, ttl_shift_ms=-2500),
        ),
        CacheSample(
            "stream-ttl",
            "cache:acceptance:stream:ttl",
            "stream",
            (
                ("1-0", {"event": "created", "id": "1"}),
                ("2-0", {"event": "updated", "id": "1"}),
            ),
            TtlDeclaration(ttl_ms=8000),
        ),
        CacheSample(
            "stream-shifted-ttl",
            "cache:acceptance:stream:shifted",
            "stream",
            (
                ("10-0", {"event": "queued", "job": "a"}),
                ("11-0", {"event": "queued", "job": "b"}),
                ("12-0", {"event": "started", "job": "b"}),
            ),
            TtlDeclaration(ttl_ms=8000, ttl_shift_ms=-3000),
        ),
    )


def _seed(source: FakeRedis, sample: CacheSample) -> None:
    if sample.kind == "set":
        source.sadd(sample.key, *sample.payload)
    elif sample.kind == "hash":
        source.hset(sample.key, mapping=sample.payload)
    else:
        for entry_id, fields in sample.payload:
            source.xadd(sample.key, fields, id=entry_id)

    if sample.ttl.ttl_ms is not None:
        source.pexpire(sample.key, sample.ttl.ttl_ms)


def _verify_payload(client: FakeRedis, key: str, sample: CacheSample) -> None:
    actual_type = _text(client.type(key))
    if actual_type != sample.kind:
        raise AssertionError(f"{key}: expected type {sample.kind}, got {actual_type}")

    if sample.kind == "set":
        expected_members = {_text(member) for member in sample.payload}
        actual_members = {_text(member) for member in client.smembers(key)}
        if actual_members != expected_members:
            raise AssertionError(f"{key}: expected members {expected_members}, got {actual_members}")
        if client.scard(key) != len(expected_members):
            raise AssertionError(f"{key}: expected cardinality {len(expected_members)}, got {client.scard(key)}")
    elif sample.kind == "hash":
        expected_fields = {_text(field): _text(value) for field, value in sample.payload.items()}
        actual_fields = {_text(field) for field in client.hkeys(key)}
        if actual_fields != set(expected_fields):
            raise AssertionError(f"{key}: expected fields {set(expected_fields)}, got {actual_fields}")
        if client.hlen(key) != len(expected_fields):
            raise AssertionError(f"{key}: expected field count {len(expected_fields)}, got {client.hlen(key)}")
        for field, expected_value in expected_fields.items():
            if _text(client.hget(key, field)) != expected_value:
                raise AssertionError(f"{key}: expected {field}={expected_value}, got {client.hget(key, field)!r}")
    else:
        expected_entries = [
            (_text(entry_id), {_text(field): _text(value) for field, value in fields.items()})
            for entry_id, fields in sample.payload
        ]
        actual_entries = [
            (_text(entry_id), {_text(field): _text(value) for field, value in fields.items()})
            for entry_id, fields in client.xrange(key)
        ]
        if client.xlen(key) != len(expected_entries):
            raise AssertionError(f"{key}: expected length {len(expected_entries)}, got {client.xlen(key)}")
        if actual_entries != expected_entries:
            raise AssertionError(f"{key}: expected entries {expected_entries}, got {actual_entries}")


def _verify_ttl(client: FakeRedis, key: str, expected_ms: int | None) -> int:
    actual_ms = int(client.pttl(key))
    if expected_ms is None or expected_ms == 0:
        if actual_ms != -1:
            raise AssertionError(f"{key}: expected no expiry, got PTTL={actual_ms}")
        return actual_ms

    if actual_ms <= 0:
        raise AssertionError(f"{key}: expected a live TTL of {expected_ms}ms, got PTTL={actual_ms}")

    tolerance_ms = max(1000, expected_ms // 10)
    if actual_ms > expected_ms or actual_ms < expected_ms - tolerance_ms:
        raise AssertionError(f"{key}: expected PTTL about {expected_ms}ms, got {actual_ms}ms")
    return actual_ms


def _dump_and_restore(source: FakeRedis, target: FakeRedis, sample: CacheSample) -> bytes:
    payload = source.dump(sample.key)
    if payload is None:
        raise AssertionError(f"{sample.key}: DUMP returned no payload")
    target.restore(sample.key, sample.ttl.restore_ttl_ms, payload)
    return payload


def _expect_response_error(action: Callable[[], Any], expected_message: str) -> str:
    try:
        action()
    except ResponseError as exc:
        actual_message = _text(exc)
        if expected_message not in actual_message:
            raise AssertionError(f"expected error containing {expected_message!r}, got {actual_message!r}") from exc
        return actual_message
    raise AssertionError(f"expected Redis error containing {expected_message!r}, but the command succeeded")


def _verify_source(source: FakeRedis, sample: CacheSample) -> tuple[str, int]:
    _verify_payload(source, sample.key, sample)
    source_pttl = _verify_ttl(source, sample.key, sample.ttl.ttl_ms)
    return _text(source.type(sample.key)), source_pttl


def _verify_restored(source: FakeRedis, target: FakeRedis, sample: CacheSample) -> tuple[str, int, str, int]:
    source_type, source_pttl = _verify_source(source, sample)
    _dump_and_restore(source, target, sample)
    _verify_payload(target, sample.key, sample)
    target_type = _text(target.type(sample.key))
    target_pttl = _verify_ttl(target, sample.key, sample.ttl.restore_ttl_ms)
    return source_type, source_pttl, target_type, target_pttl


def _check_busykey(source: FakeRedis, target: FakeRedis, sample: CacheSample) -> str:
    intruder = CacheSample(
        "busykey-intruder",
        "cache:acceptance:busykey:intruder",
        "set",
        ("intruder",),
        TtlDeclaration(ttl_ms=5000),
    )
    _seed(source, intruder)
    payload = source.dump(intruder.key)
    source.delete(intruder.key)
    if payload is None:
        raise AssertionError(f"{sample.key}: DUMP returned no payload")
    before_type = _text(target.type(sample.key))
    before_pttl = int(target.pttl(sample.key))
    message = _expect_response_error(
        lambda: target.restore(sample.key, 0, payload), "BUSYKEY Target key name already exists."
    )
    _verify_payload(target, sample.key, sample)
    if sample.kind == "set" and target.sismember(sample.key, "intruder"):
        raise AssertionError(f"{sample.key}: failed restore leaked the rejected payload")
    after_type = _text(target.type(sample.key))
    after_pttl = int(target.pttl(sample.key))
    ttl_changed = (before_pttl == -1 and after_pttl != -1) or (
        before_pttl > 0 and (after_pttl <= 0 or after_pttl > before_pttl)
    )
    if after_type != before_type or ttl_changed:
        raise AssertionError(
            f"{sample.key}: failed restore changed the existing key "
            f"from {before_type}/PTTL={before_pttl} to {after_type}/PTTL={after_pttl}"
        )
    return f"error={message}; existing key preserved ({after_type}, PTTL={after_pttl}ms)"


def _check_after_error_stream(source: FakeRedis, target: FakeRedis, key: str) -> str:
    sample = CacheSample(
        "stream-after-error",
        key,
        "stream",
        (
            ("20-0", {"event": "resumed", "job": "c"}),
            ("21-0", {"event": "finished", "job": "c"}),
        ),
        TtlDeclaration(ttl_ms=5000, ttl_shift_ms=-1200),
    )
    _seed(source, sample)
    _dump_and_restore(source, target, sample)
    _verify_payload(target, sample.key, sample)
    pttl_ms = _verify_ttl(target, sample.key, sample.ttl.restore_ttl_ms)
    rows = target.xrange(sample.key)
    return f"type={_text(target.type(sample.key))} PTTL={pttl_ms}ms XRANGE={rows!r}"


def run_acceptance(
    source: FakeRedis | None = None,
    target: FakeRedis | None = None,
    samples: Sequence[CacheSample] | None = None,
    emit: Callable[[str], None] | None = None,
) -> list[AcceptanceResult]:
    """Run the checks and return one result per scenario.

    By default, source and target are two clients on the same fresh FakeServer using db 0 and db 1.  Passing
    clients explicitly lets a caller inspect the databases afterwards.  The function raises on the first failed
    check so the CLI can report the exact Redis protocol error without substituting a custom one.
    """
    if source is None and target is None:
        server = FakeServer(version=(8,))
        source = FakeRedis(server=server, db=0)
        target = FakeRedis(server=server, db=1)
    elif source is None or target is None:
        raise ValueError("pass both source and target, or neither")

    selected_samples = tuple(samples) if samples is not None else default_samples()
    if not selected_samples:
        raise ValueError("at least one sample is required")
    results: list[AcceptanceResult] = []

    def record(name: str, detail: str) -> None:
        results.append(AcceptanceResult(name=name, detail=detail))
        if emit is not None:
            emit(f"PASS {name}: {detail}")

    for sample in selected_samples:
        _seed(source, sample)
        source_type, source_pttl, target_type, target_pttl = _verify_restored(source, target, sample)
        detail = (
            f"source=db0 type={source_type} PTTL={source_pttl}ms -> target=db1 type={target_type} PTTL={target_pttl}ms"
        )
        if sample.ttl.ttl_shift_ms:
            detail += f" (declared {sample.ttl.ttl_ms}ms shifted by {sample.ttl.ttl_shift_ms}ms)"
        record(f"{sample.kind}/{sample.ttl.mode}/{sample.name}", detail)

    occupied_sample = next((sample for sample in selected_samples if sample.kind == "set"), selected_samples[0])
    busy_detail = _check_busykey(source, target, occupied_sample)
    record("restore/busykey", busy_detail)

    payload = source.dump(occupied_sample.key)
    if payload is None:
        raise AssertionError(f"{occupied_sample.key}: DUMP returned no payload")
    checksum_message = _expect_response_error(
        lambda: target.restore("cache:acceptance:bad-checksum", 0, payload[:-1]),
        "DUMP payload version or checksum are wrong",
    )
    record("restore/bad-checksum", f"error={checksum_message}")

    ttl_message = _expect_response_error(
        lambda: target.restore("cache:acceptance:bad-ttl", -1, payload),
        "Invalid TTL value, must be >= 0",
    )
    record("restore/bad-ttl", f"error={ttl_message}")

    stream_detail = _check_after_error_stream(source, target, "cache:acceptance:stream:after-error")
    record("stream/read-after-errors", stream_detail)
    return results
