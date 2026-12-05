"""Tests for the business weather-station calibration merge creator.

Covers the task requirements against the in-memory dogpile backend:

* two sources keep the interface running (PARTIAL / half-old merge) and the
  third source's recovery upgrades it to FULL;
* each merge freezes the source versions and thresholds it used;
* partial and full merges have independent TTL invalidation rules;
* lock waiters receive -- and can explain -- the exact leader merge;
* a late publication of an older merge cannot overwrite the replaced newer
  merge (monotonic revision guard).
"""

from __future__ import annotations

import dataclasses
import threading
import time

import pytest

from dogpile.cache.weather_merge import MergeThresholds
from dogpile.cache.weather_merge import MergeTier
from dogpile.cache.weather_merge import ROLE_CACHE_HIT
from dogpile.cache.weather_merge import ROLE_CREATOR_LEADER
from dogpile.cache.weather_merge import ROLE_LOCK_WAITER
from dogpile.cache.weather_merge import SourceUnavailable
from dogpile.cache.weather_merge import StationCalibration
from dogpile.cache.weather_merge import StationSource
from dogpile.cache.weather_merge import WeatherMergeService
from dogpile.cache.weather_merge import WEATHER_MERGE_KEY
from dogpile.cache.weather_merge import MergeQuorumError
from dogpile.cache.weather_merge import merge_calibrations
from dogpile.cache.weather_merge import run_demo


def _calibration(
    station_id: str,
    version: int = 1,
    *,
    temp: float = 1.0,
    humidity: float = 0.5,
    weight: float = 1.0,
) -> StationCalibration:
    return StationCalibration(
        station_id=station_id,
        version=version,
        coefficients={"temp_offset": temp, "humidity_gain": humidity},
        observed_at=0.0,
        weight=weight,
    )


def _three_stations(
    *,
    third_available: bool = False,
    third_version: int = 1,
) -> tuple[StationSource, StationSource, StationSource]:
    station_a = StationSource("station-a", _calibration("station-a", 1))
    station_b = StationSource("station-b", _calibration("station-b", 1))
    station_c = StationSource(
        "station-c",
        _calibration("station-c", third_version, temp=1.05, humidity=0.52),
        available=third_available,
    )
    return station_a, station_b, station_c


def _wait_until(
    predicate,
    timeout: float = 5.0,
    interval: float = 0.01,
) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if predicate():
            return True
        time.sleep(interval)
    return predicate()


def test_merge_math_uses_threshold_gating() -> None:
    thresholds = MergeThresholds(agreement_tolerance=0.25)
    readings = [
        _calibration("station-a", temp=1.0),
        _calibration("station-b", temp=1.0),
        _calibration("station-c", temp=2.0),
    ]
    parameters, notes = merge_calibrations(readings, thresholds)

    # The divergent third reading is beyond the tolerance and is trimmed,
    # leaving the two agreeing sources at exactly 1.0.
    assert parameters["temp_offset"] == pytest.approx(1.0)
    assert any("station-c" in note for note in notes)

    loose = MergeThresholds(agreement_tolerance=10.0, trim_outliers=False)
    parameters, notes = merge_calibrations(readings, loose)
    assert parameters["temp_offset"] == pytest.approx((1.0 + 1.0 + 2.0) / 3)
    assert notes == ()

    # Two disagreeing sources stay merged under the quorum rule but produce
    # a threshold note instead of trimming below the quorum.
    two = [
        _calibration("station-a", temp=1.0),
        _calibration("station-b", temp=3.0),
    ]
    parameters, notes = merge_calibrations(
        two, MergeThresholds(agreement_tolerance=0.25)
    )
    assert parameters["temp_offset"] == pytest.approx(2.0)
    assert notes and "超过阈值" in notes[0]


def test_quorum_rule_two_partial_three_full_one_raises() -> None:
    thresholds = MergeThresholds()
    only_one = WeatherMergeService(
        [StationSource("station-a", _calibration("station-a"))],
        thresholds=thresholds,
    )
    with pytest.raises(MergeQuorumError):
        only_one.get_merge()
    assert only_one.current_merge() is None

    two_sources = WeatherMergeService(
        [
            StationSource("station-a", _calibration("station-a")),
            StationSource("station-b", _calibration("station-b")),
        ],
        thresholds=thresholds,
    )
    partial = two_sources.get_merge()
    assert partial.result.tier is MergeTier.PARTIAL
    assert partial.merge_id == "merge-000001"

    three_sources = WeatherMergeService(
        [
            StationSource("station-a", _calibration("station-a")),
            StationSource("station-b", _calibration("station-b")),
            StationSource("station-c", _calibration("station-c")),
        ],
        thresholds=thresholds,
    )
    full = three_sources.get_merge()
    assert full.result.tier is MergeTier.FULL
    assert full.merge_id == "merge-000001"

    # An extra station that stays down is reported as missing while the
    # three healthy sources still produce the FULL upgrade.
    with_extra_down = WeatherMergeService(
        [
            StationSource("station-a", _calibration("station-a")),
            StationSource("station-b", _calibration("station-b")),
            StationSource("station-c", _calibration("station-c")),
            StationSource("station-d", available=False),
        ],
        thresholds=thresholds,
    )
    again = with_extra_down.get_merge()
    assert again.result.tier is MergeTier.FULL
    assert again.result.record.missing_sources == ("station-d",)


def test_creator_freezes_source_versions_and_thresholds() -> None:
    thresholds = MergeThresholds(
        agreement_tolerance=0.12, partial_ttl=7.0, full_ttl=90.0
    )
    station_a, station_b, station_c = _three_stations()
    service = WeatherMergeService(
        [station_a, station_b, station_c], thresholds=thresholds
    )

    fetch = service.get_merge()
    record = fetch.result.record

    assert record.tier is MergeTier.PARTIAL
    assert dict(record.source_versions) == {
        "station-a": 1,
        "station-b": 1,
    }
    assert record.thresholds == thresholds
    assert record.ttl_seconds == 7.0
    assert record.created_at > 0

    # Later source publications and policy changes must not reach the frozen
    # record of the merge already produced.
    station_a.publish({"temp_offset": 9.0, "humidity_gain": 9.0}, version=99)
    service.policy.thresholds = dataclasses.replace(
        thresholds,
        agreement_tolerance=0.99,
        partial_ttl=1.0,
        full_ttl=2.0,
    )

    assert record.source_version_map["station-a"] == 1
    assert record.thresholds.agreement_tolerance == 0.12
    assert record.thresholds.partial_ttl == 7.0
    assert record.thresholds.full_ttl == 90.0

    explanation = fetch.explanation
    assert explanation.merge_id == fetch.merge_id
    assert "station-a@v1" in fetch.explain()
    assert "半旧" in fetch.explain()
    assert explanation.role == ROLE_CREATOR_LEADER


def test_fail_then_recover_upgrades_and_late_publish_is_rejected() -> None:
    thresholds = MergeThresholds(partial_ttl=30.0, full_ttl=300.0)
    station_a, station_b, station_c = _three_stations(third_available=False)
    service = WeatherMergeService(
        [station_a, station_b, station_c], thresholds=thresholds
    )

    first = service.get_merge()
    assert first.role == ROLE_CREATOR_LEADER
    assert first.result.tier is MergeTier.PARTIAL
    assert first.merge_id == "merge-000001"
    assert first.result.parameters["temp_offset"] == pytest.approx(1.0)
    assert first.result.parameters["humidity_gain"] == pytest.approx(0.5)

    # The third station recovers with a fresh calibration version.
    station_c.recover(
        {"temp_offset": 1.02, "humidity_gain": 0.51}, version=2
    )
    upgraded = service.get_merge(force_refresh=True)
    assert upgraded.result.tier is MergeTier.FULL
    assert upgraded.merge_id == "merge-000002"
    assert upgraded.result.record.source_version_map["station-c"] == 2
    assert upgraded.result.record.ttl_seconds == 300.0
    assert upgraded.result.parameters["temp_offset"] == pytest.approx(
        (1.0 + 1.0 + 1.02) / 3
    )
    assert upgraded.result.parameters["humidity_gain"] == pytest.approx(
        (0.5 + 0.5 + 0.51) / 3
    )
    assert service.current_merge().merge_id == upgraded.merge_id

    # A delayed publication of the OLD partial merge arrives after the
    # replacement; the revision guard must drop it.
    decision = service.publish_late(first.result)
    assert decision.accepted is False
    assert "stale-publication" in decision.reason
    assert decision.candidate_merge_id == first.merge_id
    assert decision.current_merge_id == upgraded.merge_id
    assert service.current_merge().merge_id == upgraded.merge_id

    # Republishing the current merge is an idempotent no-op success.
    idempotent = service.publish_late(upgraded.result)
    assert idempotent.accepted is True
    assert idempotent.reason.startswith("same-merge-id")
    assert service.current_merge().merge_id == upgraded.merge_id

    # Concurrent late retries of the old merge are all rejected atomically.
    decisions_before = len(service.journal.decisions)
    errors: list[BaseException] = []

    def republish_old() -> None:
        try:
            service.publish_late(first.result)
        except BaseException as exc:  # pragma: no cover - assertion guard
            errors.append(exc)

    threads = [threading.Thread(target=republish_old) for _ in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(10)
        assert not thread.is_alive()
    assert errors == []

    late_decisions = service.journal.decisions[decisions_before:]
    assert len(late_decisions) == 8
    assert all(not decision.accepted for decision in late_decisions)
    assert all(
        decision.candidate_merge_id == first.merge_id
        for decision in late_decisions
    )
    assert service.current_merge().merge_id == upgraded.merge_id


def test_partial_and_full_merges_have_independent_ttl_rules() -> None:
    thresholds = MergeThresholds(partial_ttl=0.12, full_ttl=5.0)
    station_a, station_b, station_c = _three_stations(third_available=False)
    service = WeatherMergeService(
        [station_a, station_b, station_c], thresholds=thresholds
    )

    partial = service.get_merge()
    assert partial.result.tier is MergeTier.PARTIAL
    partial_id = partial.merge_id

    # Immediately re-reading is a fresh cache hit under the partial TTL.
    fresh = service.get_merge()
    assert fresh.role == ROLE_CACHE_HIT
    assert fresh.merge_id == partial_id

    # After the short partial TTL elapses the half-old merge is regenerated
    # even though station-c is still down.
    time.sleep(0.25)
    renewed_partial = service.get_merge()
    assert renewed_partial.result.tier is MergeTier.PARTIAL
    assert renewed_partial.role == ROLE_CREATOR_LEADER
    assert renewed_partial.merge_id != partial_id

    # Recovery upgrades to a full merge whose long TTL is independent.
    station_c.recover(
        {"temp_offset": 1.03, "humidity_gain": 0.53}, version=2
    )
    full = service.get_merge(force_refresh=True)
    assert full.result.tier is MergeTier.FULL
    full_id = full.merge_id

    time.sleep(0.25)
    still_fresh = service.get_merge()
    assert still_fresh.role == ROLE_CACHE_HIT
    assert still_fresh.merge_id == full_id
    assert service.current_merge().merge_id == full_id


def test_lock_waiters_receive_and_explain_leader_merge() -> None:
    leader_inside = threading.Event()
    release_leader = threading.Event()

    def parked_fetch(source: StationSource) -> None:
        leader_inside.set()
        assert release_leader.wait(10)

    station_a = StationSource(
        "station-a",
        _calibration("station-a"),
        fetch_hook=parked_fetch,
    )
    station_b = StationSource("station-b", _calibration("station-b"))
    station_c = StationSource("station-c", _calibration("station-c"))
    service = WeatherMergeService(
        [station_a, station_b, station_c],
        thresholds=MergeThresholds(partial_ttl=60.0, full_ttl=600.0),
    )

    thread_count = 4
    fetches: list[object] = [None] * thread_count
    errors: list[BaseException] = []
    start = threading.Event()

    def worker(index: int) -> None:
        assert start.wait(5)
        try:
            fetches[index] = service.get_merge()
        except BaseException as exc:  # pragma: no cover - failure reporting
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

    assert leader_inside.wait(5)
    mutex = service.proxy.mutex_for(WEATHER_MERGE_KEY)
    assert mutex is not None
    assert _wait_until(lambda: mutex.waiter_count >= thread_count - 1)
    assert mutex.waiter_count == thread_count - 1

    release_leader.set()
    for thread in threads:
        thread.join(10)
        assert not thread.is_alive()
    assert errors == []

    completed = [fetch for fetch in fetches if fetch is not None]
    assert len(completed) == thread_count
    roles = [fetch.role for fetch in completed]
    assert roles.count(ROLE_CREATOR_LEADER) == 1
    assert roles.count(ROLE_LOCK_WAITER) == thread_count - 1

    merge_ids = {fetch.merge_id for fetch in completed}
    assert len(merge_ids) == 1
    leader_fetch = next(
        fetch for fetch in completed if fetch.role == ROLE_CREATOR_LEADER
    )
    waiters = [
        fetch for fetch in completed if fetch.role == ROLE_LOCK_WAITER
    ]

    # The plain in-memory backend hands waiters the leader's exact payload.
    for waiter in waiters:
        assert waiter.result is leader_fetch.result
        rendered = waiter.explain()
        assert leader_fetch.merge_id in rendered
        assert "锁等待者" in rendered
        assert "station-a@v1" in rendered
        assert waiter.explanation.tier == MergeTier.FULL.value
        assert waiter.explanation.role == ROLE_LOCK_WAITER

    # Dogpile single-flight: the business creator ran exactly once.
    assert len(service.journal.records) == 1
    assert service.journal.records[0].merge_id == leader_fetch.merge_id


def test_failed_source_exception_type_is_marked() -> None:
    source = StationSource("station-x", available=False)
    with pytest.raises(SourceUnavailable) as exc_info:
        source.fetch()
    assert exc_info.value.station_id == "station-x"


def test_module_demo_scenario_passes() -> None:
    assert run_demo() == 0
