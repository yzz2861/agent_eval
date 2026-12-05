"""
Business merge creator for weather-station calibration parameters.

Several weather stations publish versioned calibration parameters.  The
business rule implemented here is a *quorum merge*:

* two healthy stations are enough to keep computing (a "half-old",
  :attr:`MergeTier.PARTIAL` merge);
* only when the third station recovers does the merge upgrade to a
  :attr:`MergeTier.FULL` merge;
* every merge freezes the exact source versions and merge thresholds that
  were used for that invocation inside its :class:`MergeRecord`;
* partial and full merges carry their own invalidation horizon
  (``partial_ttl`` vs ``full_ttl``), so the half-old value expires on its
  own shorter rule;
* every cached payload is a :class:`MergedCalibration` whose record explains
  which merge a caller received -- including threads that blocked on the
  dogpile creation lock and reused the leader's merge;
* a :class:`MergeRevisionGuard` (plugged in as a dogpile
  :class:`~dogpile.cache.proxy.ProxyBackend`) applies monotonic
  compare-and-swap publication, so a late publication of an older merge can
  never replace a newer merge that has already taken its place.

The scenario in which one source fails and later recovers is exercised by
``python -m dogpile.cache.weather_merge`` and by
``tests/cache/test_weather_merge.py`` using the in-memory backend.

This module is intentionally self-contained: it only builds on the public
dogpile.cache region/backend/proxy primitives.
"""

from __future__ import annotations

import dataclasses
import enum
import threading
import time
from collections.abc import Callable
from collections.abc import Mapping
from collections.abc import Sequence
from typing import Any

from .api import CachedValue
from .api import CacheMutex
from .exception import DogpileCacheException
from .proxy import ProxyBackend
from .region import make_region
from .region import value_version

__all__ = [
    "WEATHER_MERGE_KEY",
    "ROLE_CACHE_HIT",
    "ROLE_CREATOR_LEADER",
    "ROLE_LOCK_WAITER",
    "CallAttribution",
    "InstrumentedMutex",
    "LockTrace",
    "LockWaitEvent",
    "MergeCacheProxy",
    "MergeCreator",
    "MergeExplanation",
    "MergeFetch",
    "MergeJournal",
    "MergePolicy",
    "MergeQuorumError",
    "MergeRecord",
    "MergeRevisionGuard",
    "MergeThresholds",
    "MergeTier",
    "MergedCalibration",
    "PublishDecision",
    "SourceUnavailable",
    "StationCalibration",
    "StationSource",
    "WeatherMergeService",
    "merge_calibrations",
    "run_demo",
]

#: Single business key under which the merged calibration is cached.
WEATHER_MERGE_KEY = "weather.calibration.merge"

#: The calling thread ran the dogpile creator and produced the merge.
ROLE_CREATOR_LEADER = "creator_leader"
#: The calling thread blocked on the dogpile mutex and reused the leader merge.
ROLE_LOCK_WAITER = "lock_waiter"
#: The call found a fresh cached merge and never entered creation.
ROLE_CACHE_HIT = "cache_hit"

_ROLE_LABEL_ZH = {
    ROLE_CREATOR_LEADER: "本次创建者（持锁生成新合并）",
    ROLE_LOCK_WAITER: "锁等待者（复用持锁线程发布的合并）",
    ROLE_CACHE_HIT: "缓存命中（直接读取当前合并）",
}


class SourceUnavailable(Exception):
    """Raised by a :class:`StationSource` when the station cannot be read."""

    def __init__(self, station_id: str, message: str | None = None):
        self.station_id = station_id
        super().__init__(message or f"station {station_id!r} is unavailable")


class MergeQuorumError(DogpileCacheException):
    """Raised when fewer than ``min_quorum`` sources can be merged."""


class MergeTier(str, enum.Enum):
    """Business tier of a produced merge.

    ``PARTIAL`` is the two-source, half-old merge that keeps the interface
    running while one station is down.  ``FULL`` is the upgraded merge
    produced once every expected station has recovered.
    """

    PARTIAL = "partial"
    FULL = "full"

    @property
    def label_zh(self) -> str:
        if self is MergeTier.PARTIAL:
            return "半旧双源合并（降级继续）"
        return "三源全量升级合并"

    @property
    def rank(self) -> int:
        return 1 if self is MergeTier.PARTIAL else 2


@dataclasses.dataclass(frozen=True)
class StationCalibration:
    """A single versioned calibration publication from one weather station."""

    station_id: str
    version: int
    coefficients: Mapping[str, float]
    observed_at: float = 0.0
    weight: float = 1.0

    def items(self) -> tuple[tuple[str, float], ...]:
        """Return the frozen-ordered ``(parameter, value)`` pairs."""
        return tuple(sorted((name, float(value)) for name, value
                             in self.coefficients.items()))


class StationSource:
    """A simulated weather-station calibration endpoint.

    The source can fail (``fail``) and recover (``recover`` / ``publish``).
    ``fetch_hook`` is invoked after a successful health check and outside the
    internal lock; tests use it to park the creator inside the dogpile lock
    while lock waiters pile up.
    """

    def __init__(
        self,
        station_id: str,
        calibration: StationCalibration | None = None,
        *,
        available: bool = True,
        fetch_hook: Callable[[StationSource], None] | None = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.station_id = station_id
        self._lock = threading.RLock()
        self._calibration = calibration
        self._available = available
        self.fetch_hook = fetch_hook
        self._clock = clock
        self.fetch_count = 0

    def publish(
        self,
        coefficients: Mapping[str, float],
        *,
        version: int | None = None,
        weight: float | None = None,
    ) -> StationCalibration:
        """Publish a new calibration version and mark the station healthy."""
        with self._lock:
            if version is None:
                version = (
                    self._calibration.version + 1
                    if self._calibration is not None
                    else 1
                )
            calibration = StationCalibration(
                station_id=self.station_id,
                version=int(version),
                coefficients=dict(coefficients),
                observed_at=self._clock(),
                weight=(
                    self._calibration.weight if weight is None else weight
                ),
            )
            self._calibration = calibration
            self._available = True
            return calibration

    def fail(self) -> None:
        """Simulate the station going offline."""
        with self._lock:
            self._available = False

    def recover(
        self,
        coefficients: Mapping[str, float] | None = None,
        *,
        version: int | None = None,
        weight: float | None = None,
    ) -> StationCalibration | None:
        """Mark the station healthy, optionally publishing fresh values."""
        with self._lock:
            self._available = True
        if coefficients is not None:
            return self.publish(coefficients, version=version, weight=weight)
        return self.current()

    def current(self) -> StationCalibration | None:
        with self._lock:
            return self._calibration

    def fetch(self) -> StationCalibration:
        """Fetch the station calibration; raise SourceUnavailable if down."""
        with self._lock:
            self.fetch_count += 1
            if not self._available:
                raise SourceUnavailable(self.station_id)
            calibration = self._calibration
            if calibration is None:
                raise SourceUnavailable(
                    self.station_id, f"station {self.station_id!r} has no "
                    "calibration publication"
                )
        if self.fetch_hook is not None:
            self.fetch_hook(self)
        return calibration


@dataclasses.dataclass(frozen=True)
class MergeThresholds:
    """Frozen business thresholds and invalidation horizons for a merge."""

    min_quorum: int = 2
    upgrade_quorum: int = 3
    agreement_tolerance: float = 0.25
    partial_ttl: float = 30.0
    full_ttl: float = 300.0
    trim_outliers: bool = True

    def __post_init__(self) -> None:
        if self.min_quorum < 1:
            raise ValueError("min_quorum must be >= 1")
        if self.upgrade_quorum < self.min_quorum:
            raise ValueError("upgrade_quorum must be >= min_quorum")
        if self.agreement_tolerance < 0:
            raise ValueError("agreement_tolerance must be >= 0")
        if self.partial_ttl <= 0 or self.full_ttl <= 0:
            raise ValueError("ttl values must be positive")

    def ttl_for(self, tier: MergeTier) -> float:
        """Return the independent invalidation horizon for ``tier``."""
        return self.full_ttl if tier is MergeTier.FULL else self.partial_ttl

    def as_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


def _weighted_mean(
    pairs: list[tuple[StationCalibration, float, float]],
) -> float:
    total_weight = sum(weight for _, _, weight in pairs)
    if total_weight <= 0:
        return sum(value for _, value, _ in pairs) / len(pairs)
    return sum(value * weight for _, value, weight in pairs) / total_weight


def _merge_one_parameter(
    name: str,
    pairs: list[tuple[StationCalibration, float, float]],
    thresholds: MergeThresholds,
) -> tuple[float, str | None]:
    """Weighted merge of one parameter with threshold-based gating."""
    mean = _weighted_mean(pairs)
    scale = max(abs(mean), 1e-12)
    deviations = [
        (abs(value - mean) / scale, index)
        for index, (_, value, _) in enumerate(pairs)
    ]
    max_deviation, worst_index = max(deviations, key=lambda item: item[0])
    tolerance = thresholds.agreement_tolerance

    if max_deviation > tolerance:
        worst_source = pairs[worst_index][0]
        if thresholds.trim_outliers and len(pairs) >= 3:
            kept = [pair for index, pair in enumerate(pairs)
                    if index != worst_index]
            merged = _weighted_mean(kept)
            note = (
                f"参数 {name}: {worst_source.station_id} 相对偏差 "
                f"{max_deviation:.3f} 超过阈值 {tolerance:.2f}，"
                "按阈值剔除离群来源后加权合并"
            )
            return merged, note
        note = (
            f"参数 {name}: 来源间相对偏差 {max_deviation:.3f} 超过阈值 "
            f"{tolerance:.2f}，按 {len(pairs)} 份来源的法定人数规则保留并加权"
            "合并"
        )
        return mean, note
    return mean, None


def merge_calibrations(
    readings: Sequence[StationCalibration],
    thresholds: MergeThresholds,
) -> tuple[dict[str, float], tuple[str, ...]]:
    """Merge versioned station readings into one calibration parameter set.

    Returns the merged ``{parameter: value}`` mapping and a tuple of human
    readable gating notes (threshold actions taken during the merge).
    """
    names = sorted(
        {name for reading in readings for name in reading.coefficients}
    )
    parameters: dict[str, float] = {}
    notes: list[str] = []
    for name in names:
        pairs = [
            (reading, float(reading.coefficients[name]),
             max(float(reading.weight), 0.0))
            for reading in readings
            if name in reading.coefficients
        ]
        if not pairs:
            continue
        merged, note = _merge_one_parameter(name, pairs, thresholds)
        parameters[name] = merged
        if note is not None:
            notes.append(note)
    return parameters, tuple(notes)


class MergePolicy:
    """Business quorum and merge configuration used by a creator."""

    def __init__(self, thresholds: MergeThresholds | None = None) -> None:
        self.thresholds = thresholds or MergeThresholds()

    def tier_for_count(self, source_count: int) -> MergeTier:
        thresholds = self.thresholds
        if source_count >= thresholds.upgrade_quorum:
            return MergeTier.FULL
        if source_count >= thresholds.min_quorum:
            return MergeTier.PARTIAL
        raise MergeQuorumError(
            f"only {source_count} calibration source(s) available; "
            f"min_quorum={thresholds.min_quorum}"
        )

    def merge(
        self, readings: Sequence[StationCalibration]
    ) -> tuple[dict[str, float], tuple[str, ...]]:
        return merge_calibrations(readings, self.thresholds)


@dataclasses.dataclass(frozen=True)
class MergeRecord:
    """Frozen provenance and rule snapshot for one concrete merge.

    Once a merge is produced this object is never mutated: it records the
    monotonic fencing ``seq``, the tier, every source version actually used,
    and the exact thresholds/TTL applied to that invocation.
    """

    merge_id: str
    seq: int
    tier: MergeTier
    cache_key: str
    source_versions: tuple[tuple[str, int], ...]
    thresholds: MergeThresholds
    ttl_seconds: float
    created_at: float
    quorum: int
    available_sources: tuple[str, ...]
    missing_sources: tuple[str, ...]
    notes: tuple[str, ...] = ()

    @property
    def source_version_map(self) -> dict[str, int]:
        return dict(self.source_versions)

    def explain(self) -> str:
        versions = "、".join(
            f"{station_id}@v{version}"
            for station_id, version in self.source_versions
        ) or "无"
        missing = "、".join(self.missing_sources) or "无"
        return (
            f"合并 {self.merge_id}（seq={self.seq}，"
            f"{self.tier.value}/{self.tier.label_zh}，"
            f"{len(self.source_versions)} 份来源）\n"
            f"  冻结来源版本: {versions}\n"
            f"  冻结阈值: min_quorum={self.thresholds.min_quorum}, "
            f"upgrade_quorum={self.thresholds.upgrade_quorum}, "
            f"agreement_tolerance={self.thresholds.agreement_tolerance:.2f}, "
            f"partial_ttl={self.thresholds.partial_ttl:g}s, "
            f"full_ttl={self.thresholds.full_ttl:g}s\n"
            f"  本次独立失效规则: TTL={self.ttl_seconds:g}s；"
            f"缺失来源: {missing}"
        )


@dataclasses.dataclass(frozen=True)
class MergeExplanation:
    """Structured, caller-facing description of the merge that was received."""

    merge_id: str
    seq: int
    tier: str
    tier_label: str
    role: str | None
    source_versions: dict[str, int]
    thresholds: dict[str, Any]
    ttl_seconds: float
    created_at: float
    parameters: dict[str, float]
    missing_sources: tuple[str, ...] = ()
    notes: tuple[str, ...] = ()

    def render(self) -> str:
        role_label = _ROLE_LABEL_ZH.get(self.role or "", "未标注调用角色")
        versions = "、".join(
            f"{station_id}@v{version}"
            for station_id, version in sorted(self.source_versions.items())
        ) or "无"
        parameters = "、".join(
            f"{name}={value:.6g}"
            for name, value in sorted(self.parameters.items())
        ) or "无"
        lines = [
            f"【合并解释】{self.merge_id} seq={self.seq} "
            f"状态={self.tier}（{self.tier_label}）",
            f"  调用角色: {role_label}",
            f"  冻结来源版本: {versions}",
            "  冻结阈值: "
            f"min_quorum={self.thresholds['min_quorum']}, "
            f"upgrade_quorum={self.thresholds['upgrade_quorum']}, "
            f"agreement_tolerance="
            f"{self.thresholds['agreement_tolerance']:.2f}, "
            f"partial_ttl={self.thresholds['partial_ttl']:g}s, "
            f"full_ttl={self.thresholds['full_ttl']:g}s",
            f"  本次失效规则: 独立 TTL={self.ttl_seconds:g}s",
            f"  合并参数: {parameters}",
        ]
        if self.missing_sources:
            lines.append(f"  缺失来源: {'、'.join(self.missing_sources)}")
        for note in self.notes:
            lines.append(f"  阈值处理: {note}")
        return "\n".join(lines)

    def __str__(self) -> str:
        return self.render()


@dataclasses.dataclass(frozen=True)
class MergedCalibration:
    """The payload cached by dogpile: merged parameters plus frozen record."""

    parameters: dict[str, float]
    record: MergeRecord

    @property
    def merge_id(self) -> str:
        return self.record.merge_id

    @property
    def seq(self) -> int:
        return self.record.seq

    @property
    def tier(self) -> MergeTier:
        return self.record.tier

    def explanation(self, role: str | None = None) -> MergeExplanation:
        record = self.record
        return MergeExplanation(
            merge_id=record.merge_id,
            seq=record.seq,
            tier=record.tier.value,
            tier_label=record.tier.label_zh,
            role=role,
            source_versions=record.source_version_map,
            thresholds=record.thresholds.as_dict(),
            ttl_seconds=record.ttl_seconds,
            created_at=record.created_at,
            parameters=dict(self.parameters),
            missing_sources=record.missing_sources,
            notes=record.notes,
        )

    def explain(self, role: str | None = None) -> str:
        return self.explanation(role).render()


@dataclasses.dataclass
class CallAttribution:
    """Per-call marker used to tell leader calls apart from lock waiters."""

    is_leader: bool = False
    merge_id: str | None = None
    seq: int | None = None
    thread_id: int | None = None

    def mark_leader(self, record: MergeRecord) -> None:
        self.is_leader = True
        self.merge_id = record.merge_id
        self.seq = record.seq
        self.thread_id = threading.get_ident()


@dataclasses.dataclass(frozen=True)
class MergeFetch:
    """Result of an explained :meth:`WeatherMergeService.get_merge` call."""

    result: MergedCalibration
    role: str
    thread_id: int
    explanation: MergeExplanation

    @property
    def merge_id(self) -> str:
        return self.result.merge_id

    def explain(self) -> str:
        return self.explanation.render()


@dataclasses.dataclass(frozen=True)
class LockWaitEvent:
    key: str
    thread_id: int
    waited: bool
    at: float


class LockTrace:
    """Thread-safe record of dogpile mutex acquisitions per thread."""

    def __init__(self, clock: Callable[[], float] = time.time) -> None:
        self._lock = threading.Lock()
        self._events: list[LockWaitEvent] = []
        self._clock = clock

    def acquired(self, key: str, thread_id: int, waited: bool) -> None:
        with self._lock:
            self._events.append(
                LockWaitEvent(key, thread_id, waited, self._clock())
            )

    def was_waiting(self, thread_id: int) -> bool:
        with self._lock:
            return any(
                event.thread_id == thread_id and event.waited
                for event in self._events
            )

    def waited_thread_ids(self, key: str | None = None) -> set[int]:
        with self._lock:
            return {
                event.thread_id
                for event in self._events
                if event.waited and (key is None or event.key == key)
            }

    def events(self) -> tuple[LockWaitEvent, ...]:
        with self._lock:
            return tuple(self._events)


class InstrumentedMutex(CacheMutex):
    """A ``threading`` mutex that reports whether a caller blocked."""

    def __init__(self, key: str, trace: LockTrace) -> None:
        self.key = key
        self.trace = trace
        self._condition = threading.Condition(threading.Lock())
        self._held = False
        self._waiters = 0

    def acquire(self, wait: bool = True) -> bool:
        thread_id = threading.get_ident()
        with self._condition:
            if self._held:
                if not wait:
                    return False
                self._waiters += 1
                try:
                    while self._held:
                        self._condition.wait()
                finally:
                    self._waiters -= 1
                waited = True
            else:
                waited = False
            self._held = True
            self.trace.acquired(self.key, thread_id, waited)
            return True

    def release(self) -> None:
        with self._condition:
            self._held = False
            self._condition.notify_all()

    def locked(self) -> bool:
        with self._condition:
            return self._held

    @property
    def waiter_count(self) -> int:
        with self._condition:
            return self._waiters


@dataclasses.dataclass(frozen=True)
class PublishDecision:
    """Outcome of a monotonic guarded publication attempt."""

    accepted: bool
    reason: str
    candidate_merge_id: str
    candidate_seq: int
    current_merge_id: str | None
    current_seq: int | None
    at: float


class MergeJournal:
    """Monotonic sequence allocation and merge/publication history."""

    def __init__(self, clock: Callable[[], float] = time.time) -> None:
        self._lock = threading.RLock()
        self._seq = 0
        self._records: list[MergeRecord] = []
        self._decisions: list[PublishDecision] = []
        self._clock = clock

    def next_seq(self) -> int:
        with self._lock:
            self._seq += 1
            return self._seq

    def add_record(self, record: MergeRecord) -> None:
        with self._lock:
            self._records.append(record)

    def add_decision(self, decision: PublishDecision) -> None:
        with self._lock:
            self._decisions.append(decision)

    @property
    def records(self) -> tuple[MergeRecord, ...]:
        with self._lock:
            return tuple(self._records)

    @property
    def decisions(self) -> tuple[PublishDecision, ...]:
        with self._lock:
            return tuple(self._decisions)

    @property
    def last_record(self) -> MergeRecord | None:
        with self._lock:
            return self._records[-1] if self._records else None


class MergeRevisionGuard:
    """Compare-and-swap guard rejecting out-of-order merge publications.

    The fencing token is the monotonic ``seq`` frozen into every
    :class:`MergeRecord` when the merge was computed.  A delayed delivery of an
    older merge therefore carries its original lower seq and is rejected
    against the newer merge currently stored.
    """

    def __init__(
        self,
        journal: MergeJournal | None = None,
        trace: LockTrace | None = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.journal = journal or MergeJournal(clock=clock)
        self.trace = trace or LockTrace(clock=clock)
        self._lock = threading.RLock()
        self._clock = clock
        self.last_decision: PublishDecision | None = None

    def admit(
        self,
        candidate: MergedCalibration,
        current: MergedCalibration | None,
    ) -> PublishDecision:
        candidate_record = candidate.record
        current_record = current.record if current is not None else None
        with self._lock:
            if current_record is None:
                decision = PublishDecision(
                    True,
                    "empty-cache: first merge wins",
                    candidate_record.merge_id,
                    candidate_record.seq,
                    None,
                    None,
                    self._clock(),
                )
            elif candidate_record.merge_id == current_record.merge_id:
                decision = PublishDecision(
                    True,
                    "same-merge-id: idempotent republish",
                    candidate_record.merge_id,
                    candidate_record.seq,
                    current_record.merge_id,
                    current_record.seq,
                    self._clock(),
                )
            elif candidate_record.seq < current_record.seq:
                decision = PublishDecision(
                    False,
                    "stale-publication: "
                    f"{candidate_record.merge_id} seq={candidate_record.seq}"
                    f" is older than current {current_record.merge_id}"
                    f" seq={current_record.seq}",
                    candidate_record.merge_id,
                    candidate_record.seq,
                    current_record.merge_id,
                    current_record.seq,
                    self._clock(),
                )
            elif candidate_record.seq == current_record.seq:
                decision = PublishDecision(
                    False,
                    "seq-conflict: distinct merges share one fencing seq",
                    candidate_record.merge_id,
                    candidate_record.seq,
                    current_record.merge_id,
                    current_record.seq,
                    self._clock(),
                )
            else:
                decision = PublishDecision(
                    True,
                    "newer-merge: "
                    f"seq={candidate_record.seq} replaces "
                    f"seq={current_record.seq}",
                    candidate_record.merge_id,
                    candidate_record.seq,
                    current_record.merge_id,
                    current_record.seq,
                    self._clock(),
                )
            self.last_decision = decision
            self.journal.add_decision(decision)
            return decision


class MergeCacheProxy(ProxyBackend):
    """Dogpile proxy backend that enforces merge publication ordering.

    Wrapping the plain in-memory backend means every dogpile write goes
    through :class:`MergeRevisionGuard`; the same proxy also hands the region
    an instrumented per-key mutex so lock waiters can be identified.
    """

    def __init__(self, guard: MergeRevisionGuard | None = None) -> None:
        self.guard = guard or MergeRevisionGuard()
        self._mutexes: dict[str, InstrumentedMutex] = {}

    def set(self, key: str, value: CachedValue | Any) -> None:
        payload = value.payload if isinstance(value, CachedValue) else value
        if isinstance(payload, MergedCalibration):
            existing = self.proxied.get(key)
            current = (
                existing.payload if isinstance(existing, CachedValue) else None
            )
            decision = self.guard.admit(payload, current)
            if not decision.accepted:
                # Drop the stale write; the stored newer merge is untouched.
                return
        self.proxied.set(key, value)

    def set_multi(self, mapping: Mapping[str, CachedValue | Any]) -> None:
        for key, value in mapping.items():
            self.set(key, value)

    def get_mutex(self, key: str) -> CacheMutex:
        mutex = self._mutexes.get(key)
        if mutex is None:
            mutex = InstrumentedMutex(key, self.guard.trace)
            self._mutexes[key] = mutex
        return mutex

    def mutex_for(self, key: str) -> InstrumentedMutex | None:
        return self._mutexes.get(key)

    def publish(
        self, candidate: MergedCalibration, key: str = WEATHER_MERGE_KEY
    ) -> PublishDecision:
        """Publish a merge through the same guarded ``set`` choke point."""
        cached = CachedValue(
            candidate, {"ct": time.time(), "v": value_version}
        )
        self.set(key, cached)
        assert self.guard.last_decision is not None
        return self.guard.last_decision


class MergeCreator:
    """The business creator callable handed to ``region.get_or_create``.

    It collects station readings, applies the two-source quorum / three-source
    upgrade rule, merges parameters with the frozen thresholds, allocates a
    monotonic merge identity, and returns a :class:`MergedCalibration` whose
    record freezes exactly the source versions and thresholds used.
    """

    def __init__(
        self,
        sources: Sequence[StationSource],
        policy: MergePolicy,
        journal: MergeJournal,
        key: str = WEATHER_MERGE_KEY,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.sources = tuple(sources)
        self.policy = policy
        self.journal = journal
        self.key = key
        self._clock = clock

    def collect(
        self,
    ) -> tuple[
        list[StationCalibration], tuple[str, ...], tuple[str, ...], MergeTier
    ]:
        readings: list[StationCalibration] = []
        available: list[str] = []
        missing: list[str] = []
        for source in self.sources:
            try:
                reading = source.fetch()
            except SourceUnavailable as exc:
                missing.append(exc.station_id)
                continue
            readings.append(reading)
            available.append(reading.station_id)
        tier = self.policy.tier_for_count(len(readings))
        return (
            readings,
            tuple(available),
            tuple(missing),
            tier,
        )

    def __call__(
        self, attribution: CallAttribution | None = None
    ) -> MergedCalibration:
        readings, available, missing, tier = self.collect()
        thresholds = self.policy.thresholds
        parameters, notes = self.policy.merge(readings)
        seq = self.journal.next_seq()
        record = MergeRecord(
            merge_id=f"merge-{seq:06d}",
            seq=seq,
            tier=tier,
            cache_key=self.key,
            source_versions=tuple(
                sorted(
                    (reading.station_id, int(reading.version))
                    for reading in readings
                )
            ),
            thresholds=thresholds,
            ttl_seconds=thresholds.ttl_for(tier),
            created_at=self._clock(),
            quorum=(
                thresholds.upgrade_quorum
                if tier is MergeTier.FULL
                else thresholds.min_quorum
            ),
            available_sources=available,
            missing_sources=missing,
            notes=notes,
        )
        result = MergedCalibration(parameters=parameters, record=record)
        self.journal.add_record(record)
        if attribution is not None:
            attribution.mark_leader(record)
        return result


class WeatherMergeService:
    """Wires :class:`MergeCreator` to a dogpile in-memory region.

    The service owns the region (``dogpile.cache.memory`` plus the
    :class:`MergeCacheProxy` guard), the policy and the journal.  Its
    :meth:`get_merge` returns an explained :class:`MergeFetch` that states
    whether the calling thread created the merge, waited on the dogpile lock,
    or hit a fresh cache entry.
    """

    def __init__(
        self,
        sources: Sequence[StationSource],
        *,
        thresholds: MergeThresholds | None = None,
        key: str = WEATHER_MERGE_KEY,
        cache_dict: dict[str, Any] | None = None,
        journal: MergeJournal | None = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.sources = list(sources)
        self.key = key
        self._clock = clock
        self.policy = MergePolicy(thresholds)
        self.journal = journal or MergeJournal(clock=clock)
        self.guard = MergeRevisionGuard(journal=self.journal, clock=clock)
        self.proxy = MergeCacheProxy(self.guard)
        self.cache_dict: dict[str, Any] = (
            {} if cache_dict is None else cache_dict
        )
        self.region = make_region(
            name="weather-calibration-merge"
        ).configure(
            "dogpile.cache.memory",
            arguments={"cache_dict": self.cache_dict},
            wrap=[self.proxy],
        )
        self.creator = MergeCreator(
            self.sources,
            self.policy,
            self.journal,
            key=key,
            clock=clock,
        )
        self.calls: list[MergeFetch] = []

    def current_merge(self) -> MergedCalibration | None:
        """Return the merge currently stored, ignoring dogpile TTL checks."""
        cached = self.region.get_value_metadata(
            self.key, ignore_expiration=True
        )
        if cached is None:
            return None
        payload = cached.payload
        return payload if isinstance(payload, MergedCalibration) else None

    def _ttl_for_next_call(self) -> float:
        current = self.current_merge()
        if current is not None:
            # The rule frozen into the stored merge governs its own expiry.
            return current.record.ttl_seconds
        return self.policy.thresholds.partial_ttl

    def get_merge(self, *, force_refresh: bool = False) -> MergeFetch:
        """Return the current merge through dogpile's lock/creation flow.

        The expiration horizon passed to dogpile is the TTL frozen into the
        currently stored merge, which gives partial merges their own shorter
        invalidation rule independently of full merges.
        """
        thread_id = threading.get_ident()
        attribution = CallAttribution()
        expiration_time = 0.0 if force_refresh else self._ttl_for_next_call()
        result = self.region.get_or_create(
            self.key,
            self.creator,
            expiration_time=expiration_time,
            creator_args=((attribution,), {}),
        )
        if not isinstance(result, MergedCalibration):
            raise MergeQuorumError(
                f"creator returned unexpected payload: {result!r}"
            )
        if attribution.is_leader:
            role = ROLE_CREATOR_LEADER
        elif self.guard.trace.was_waiting(thread_id):
            role = ROLE_LOCK_WAITER
        else:
            role = ROLE_CACHE_HIT
        fetch = MergeFetch(
            result=result,
            role=role,
            thread_id=thread_id,
            explanation=result.explanation(role=role),
        )
        self.calls.append(fetch)
        return fetch

    def publish_late(
        self, candidate: MergedCalibration, key: str | None = None
    ) -> PublishDecision:
        """Publish a delayed/old merge through the revision guard."""
        return self.proxy.publish(candidate, key=key or self.key)

    def invalidate(self) -> None:
        """Remove the merge key from the in-memory backend."""
        self.region.delete(self.key)


def _demo_stations() -> tuple[
    list[StationSource], StationSource, StationSource
]:
    station_a = StationSource(
        "station-a",
        StationCalibration(
            "station-a",
            1,
            {"temp_offset": 1.0, "humidity_gain": 0.5},
            observed_at=0.0,
        ),
    )
    station_b = StationSource(
        "station-b",
        StationCalibration(
            "station-b",
            1,
            {"temp_offset": 1.0,
             "humidity_gain": 0.5},
            observed_at=0.0,
        ),
    )
    station_c = StationSource(
        "station-c",
        StationCalibration(
            "station-c",
            1,
            {"temp_offset": 1.05, "humidity_gain": 0.52},
            observed_at=0.0,
        ),
        available=False,
    )
    return [station_a, station_b, station_c], station_c, station_a


def _check(condition: bool, message: str) -> None:
    if condition:
        print(f"  PASS  {message}")
    else:
        print(f"  FAIL  {message}")
        raise AssertionError(message)


def run_demo() -> int:
    """Run the end-to-end fail/recover/late-publish/waiter verification."""
    print("== 气象站校准参数业务合并 creator 核对（dogpile.cache memory） ==")

    sources, station_c, station_a = _demo_stations()
    thresholds = MergeThresholds(
        min_quorum=2,
        upgrade_quorum=3,
        agreement_tolerance=0.25,
        partial_ttl=30.0,
        full_ttl=300.0,
    )
    service = WeatherMergeService(sources, thresholds=thresholds)

    print("\n[1] 第三份来源 station-c 失败：两份数据先继续算（半旧合并）")
    first = service.get_merge()
    print(first.explain())
    _check(first.result.tier is MergeTier.PARTIAL, "首合并为 PARTIAL 双源")
    _check(first.merge_id == "merge-000001", "首合并 seq=1")
    _check(
        dict(first.result.record.source_versions)
        == {"station-a": 1, "station-b": 1},
        "冻结来源版本仅含 A/B 的 v1",
    )
    _check(
        first.result.record.thresholds == thresholds,
        "当次阈值被冻结进 MergeRecord",
    )

    print("\n[2] 合并后来源升级版本、业务阈值调整：旧合并冻结内容不变")
    station_a.publish(
        {"temp_offset": 1.01, "humidity_gain": 0.505}, version=7
    )
    service.policy.thresholds = dataclasses.replace(
        thresholds, agreement_tolerance=0.9, partial_ttl=1.0
    )
    frozen = first.result.record
    _check(
        frozen.source_version_map["station-a"] == 1,
        "旧合并仍记录 station-a@v1（未被后续发布改写）",
    )
    _check(
        frozen.thresholds.agreement_tolerance == 0.25
        and frozen.thresholds.partial_ttl == 30.0,
        "旧合并仍使用旧阈值快照",
    )

    print("\n[3] station-c 恢复并发布 v2：升级为三源 FULL 新合并")
    station_c.recover(
        {"temp_offset": 1.02, "humidity_gain": 0.51}, version=2
    )
    upgraded = service.get_merge(force_refresh=True)
    print(upgraded.explain())
    _check(upgraded.result.tier is MergeTier.FULL, "恢复后升级为 FULL")
    _check(upgraded.merge_id == "merge-000002", "新合并 seq=2 替换旧合并")
    _check(
        upgraded.result.record.source_version_map["station-c"] == 2,
        "新合并冻结 station-c@v2",
    )
    _check(
        upgraded.result.record.thresholds.agreement_tolerance == 0.9,
        "新合并冻结调用时的新阈值",
    )
    _check(
        service.current_merge().merge_id == upgraded.merge_id,
        "内存 backend 当前值为新合并",
    )

    print("\n[4] 迟到发布旧的 merge-000001：CAS 守卫必须拒绝")
    decision = service.publish_late(first.result)
    print(f"  发布决策: accepted={decision.accepted} reason={decision.reason}")
    _check(decision.accepted is False, "迟到的旧合并发布被拒绝")
    _check(
        decision.current_merge_id == upgraded.merge_id,
        "拒绝时当前合并仍是 seq=2 新合并",
    )
    _check(
        service.current_merge().merge_id == upgraded.merge_id,
        "迟到发布没有覆盖已替换的新合并",
    )

    print("\n[5] 锁等待者并发：4 个线程同时取冷键，解释拿到的同一次合并")
    leader_inside = threading.Event()
    release_leader = threading.Event()

    def parked_fetch(source: StationSource) -> None:
        leader_inside.set()
        release_leader.wait(10)

    waiter_sources = [
        StationSource(
            "station-a",
            StationCalibration(
                "station-a", 1,
                {"temp_offset": 1.0, "humidity_gain": 0.5},
            ),
            fetch_hook=parked_fetch,
        ),
        StationSource(
            "station-b",
            StationCalibration(
                "station-b", 1,
                {"temp_offset": 1.0, "humidity_gain": 0.5},
            ),
        ),
        StationSource(
            "station-c",
            StationCalibration(
                "station-c", 1,
                {"temp_offset": 1.0, "humidity_gain": 0.5},
            ),
        ),
    ]
    waiter_service = WeatherMergeService(
        waiter_sources,
        thresholds=MergeThresholds(partial_ttl=60.0, full_ttl=600.0),
    )
    thread_count = 4
    fetches: list[MergeFetch | None] = [None] * thread_count
    errors: list[BaseException] = []
    start = threading.Event()

    def worker(index: int) -> None:
        start.wait(5)
        try:
            fetches[index] = waiter_service.get_merge()
        except BaseException as exc:  # pragma: no cover - demo guard
            errors.append(exc)

    threads = [
        threading.Thread(
            target=worker,
            args=(index,),
            name=f"merge-waiter-{index}",
        )
        for index in range(thread_count)
    ]
    for thread in threads:
        thread.start()
    start.set()
    _check(leader_inside.wait(5), "持锁创建者进入 creator")
    mutex = waiter_service.proxy.mutex_for(WEATHER_MERGE_KEY)
    deadline = time.time() + 5.0
    while mutex is not None and mutex.waiter_count < thread_count - 1 \
            and time.time() < deadline:
        time.sleep(0.01)
    _check(mutex is not None and mutex.waiter_count == thread_count - 1,
           "3 个线程阻塞在 dogpile 创建锁上")
    release_leader.set()
    for thread in threads:
        thread.join(10)
        _check(not thread.is_alive(), f"线程 {thread.name} 已结束")
    _check(not errors, f"并发调用无异常（{errors!r}）")

    completed = [fetch for fetch in fetches if fetch is not None]
    roles = [fetch.role for fetch in completed]
    _check(roles.count(ROLE_CREATOR_LEADER) == 1, "恰好 1 个创建者线程")
    _check(roles.count(ROLE_LOCK_WAITER) == thread_count - 1, "3 个锁等待者")
    merge_ids = {fetch.merge_id for fetch in completed}
    _check(len(merge_ids) == 1, f"所有线程拿到同一次合并 {merge_ids}")
    leader_fetch = next(
        fetch for fetch in completed if fetch.role == ROLE_CREATOR_LEADER
    )
    for fetch in completed:
        _check(
            fetch.explanation.merge_id == leader_fetch.merge_id,
            f"{fetch.thread_id} 的调用可解释为 {fetch.explanation.merge_id}"
            f"（角色={fetch.role}）",
        )
    waiter_fetch = next(
        fetch for fetch in completed if fetch.role == ROLE_LOCK_WAITER
    )
    print("  锁等待者拿到的合并解释：")
    print(waiter_fetch.explain())
    _check(
        waiter_fetch.result is leader_fetch.result,
        "内存 backend 下等待者复用领导者发布的同一合并对象",
    )
    _check(
        len(waiter_service.journal.records) == 1,
        "dogpile 单飞：creator 只执行了一次",
    )

    print("\n== 全部核对通过：冻结来源版本/阈值、双源继续/三源升级、"
          "半旧独立 TTL、锁等待者可解释、迟到发布被拒 ==")
    return 0


def main() -> None:
    raise SystemExit(run_demo())


if __name__ == "__main__":
    main()
