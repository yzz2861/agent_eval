"""
Tests for the buzz-plan submission receipt layer.

The headline scenario pins the datastore write boundary with
:class:`WriteBoundaryClamp`, lets the client-side wait time out first, then
queries the receipt and the schedule and proves the same-intent resend creates
exactly one schedule.
"""

from __future__ import annotations

import time
from datetime import datetime

import pytest

from apscheduler.buzz import (
    BuzzPlanRequest,
    BuzzPlanSubmissionService,
    BuzzPlanValidationError,
    ClampedDataStore,
    ScheduleIntent,
    SubmissionStatus,
    WriteBoundaryClamp,
    intent_fingerprint,
)
from apscheduler.datastores.memory import MemoryDataStore


def make_request(**overrides) -> BuzzPlanRequest:
    params: dict[str, object] = {
        "name": "VIP 回访蜂鸣",
        "target": "agent:u1001",
        "schedule": ScheduleIntent.cron("0 9 * * 1-5", timezone="Asia/Shanghai"),
        "plan_id": "buzz-vip-001",
        "message": "请在 10 分钟内回访",
        "sound": "chime",
        "priority": "high",
    }
    params.update(overrides)
    return BuzzPlanRequest(**params)  # type: ignore[arg-type]


@pytest.fixture
def service():
    svc = BuzzPlanSubmissionService(data_store=MemoryDataStore())
    svc.start()
    try:
        yield svc
    finally:
        svc.close()


@pytest.fixture
def clamped_service():
    clamp = WriteBoundaryClamp(hold_timeout=10.0)
    store = ClampedDataStore(MemoryDataStore(), clamp)
    svc = BuzzPlanSubmissionService(data_store=store)
    svc.start()
    try:
        yield svc, clamp, store
    finally:
        clamp.release()
        svc.close()


# ---------------------------------------------------------------------------
# Model / state machine
# ---------------------------------------------------------------------------


def test_status_states_have_chinese_labels_and_terminal_flags():
    assert SubmissionStatus.QUEUED.chinese_label == "还在异步队列"
    assert SubmissionStatus.ACCEPTED.chinese_label == "存储已受理"
    assert SubmissionStatus.REJECTED.chinese_label == "业务拒绝"
    assert SubmissionStatus.CONFLICT.chinese_label == "重发冲突"
    assert not SubmissionStatus.QUEUED.is_terminal
    assert SubmissionStatus.ACCEPTED.is_terminal
    assert SubmissionStatus.REJECTED.is_terminal
    assert SubmissionStatus.CONFLICT.is_terminal


def test_fingerprint_is_stable_and_sensitive_to_intent():
    request = make_request()
    fp1 = intent_fingerprint("create", request, "buzz-vip-001")
    fp2 = intent_fingerprint("create", make_request(), "buzz-vip-001")
    assert fp1 == fp2 and len(fp1) == 64

    reordered = make_request(metadata={"b": 2, "a": 1})
    reordered2 = make_request(metadata={"a": 1, "b": 2})
    assert intent_fingerprint("create", reordered, "p") == intent_fingerprint(
        "create", reordered2, "p"
    )
    assert intent_fingerprint("update", request, "buzz-vip-001") != fp1
    assert (
        intent_fingerprint("create", make_request(name="其他"), "buzz-vip-001") != fp1
    )
    assert intent_fingerprint("create", request, "other-plan") != fp1


def test_structural_validation_rejects_bad_requests():
    with pytest.raises(BuzzPlanValidationError):
        make_request(name="  ").validate_structure(operation="create")
    with pytest.raises(BuzzPlanValidationError):
        make_request(target="").validate_structure(operation="create")
    update_without_id = make_request(plan_id=None)
    with pytest.raises(BuzzPlanValidationError):
        update_without_id.validate_structure(operation="update")
    with pytest.raises(BuzzPlanValidationError):
        ScheduleIntent.interval(seconds=0)
    with pytest.raises(BuzzPlanValidationError):
        ScheduleIntent.cron("0 9 * *")
    with pytest.raises(BuzzPlanValidationError):
        ScheduleIntent.at(datetime(2030, 1, 1))


# ---------------------------------------------------------------------------
# Create / update / query
# ---------------------------------------------------------------------------


def test_create_returns_queryable_accepted_receipt_and_schedule(service):
    receipt = service.submit_create(make_request(), submission_id="sub-create-1")
    assert receipt.status is SubmissionStatus.QUEUED
    assert receipt.submission_id == "sub-create-1"

    final = service.wait_for_receipt("sub-create-1", timeout=5)
    assert final is not None
    assert final.status is SubmissionStatus.ACCEPTED
    assert final.schedule_id == "buzz-vip-001"
    assert final.accepted_at is not None
    assert service.get_receipt("sub-create-1") is final

    plan = service.get_plan("buzz-vip-001")
    assert plan is not None
    assert plan.name == "VIP 回访蜂鸣"
    assert plan.target == "agent:u1001"
    assert plan.sound == "chime"
    assert plan.priority == "high"
    assert plan.enabled is True
    assert plan.intent_fingerprint == final.intent_fingerprint
    assert "mon-fri" in plan.trigger_description
    assert len(service.list_plans()) == 1

    report = service.reconcile("sub-create-1")
    assert report is not None
    assert report.consistent is True
    assert report.schedule_present is True
    assert report.matching_schedule_count == 1
    assert report.duplicate_count == 0

    snapshot = final.snapshot()
    assert snapshot["status"] == "accepted"
    assert snapshot["status_label"] == "存储已受理"


def test_create_generates_stable_plan_id_from_business_key(service):
    request = make_request(plan_id=None, business_key="ticket-42")
    service.submit_create(request, submission_id="sub-bizkey")
    final = service.wait_for_receipt("sub-bizkey", timeout=5)
    assert final.status is SubmissionStatus.ACCEPTED
    assert final.plan_id.startswith("buzz-") and len(final.plan_id) == len("buzz-") + 16
    assert service.get_plan(final.plan_id) is not None

    random_request = make_request(plan_id=None, business_key=None)
    service.submit_create(random_request, submission_id="sub-random")
    random_final = service.wait_for_receipt("sub-random", timeout=5)
    assert random_final.status is SubmissionStatus.ACCEPTED
    assert random_final.plan_id.startswith("buzz-")


def test_update_replaces_same_schedule_without_adding_one(service):
    service.submit_create(make_request(message="v1"), submission_id="sub-up-c")
    create_final = service.wait_for_receipt("sub-up-c", timeout=5)
    assert create_final.status is SubmissionStatus.ACCEPTED

    updated = make_request(
        name="VIP 回访蜂鸣（改）",
        target="group:vip-service",
        schedule=ScheduleIntent.interval(seconds=1800),
        message="v2",
        priority="urgent",
        enabled=False,
    )
    update_receipt = service.submit_update(updated, submission_id="sub-up-u")
    assert update_receipt.operation == "update"
    update_final = service.wait_for_receipt("sub-up-u", timeout=5)
    assert update_final.status is SubmissionStatus.ACCEPTED
    assert update_final.schedule_id == "buzz-vip-001"

    plan = service.get_plan("buzz-vip-001")
    assert plan is not None
    assert plan.name == "VIP 回访蜂鸣（改）"
    assert plan.target == "group:vip-service"
    assert plan.priority == "urgent"
    assert plan.enabled is False
    assert "IntervalTrigger" in plan.trigger_description
    assert len(service.list_plans()) == 1
    assert service.reconcile("sub-up-u").consistent is True


def test_update_missing_plan_is_business_rejection(service):
    request = make_request(plan_id="does-not-exist")
    service.submit_update(request, submission_id="sub-update-missing")
    final = service.wait_for_receipt("sub-update-missing", timeout=5)
    assert final is not None
    assert final.status is SubmissionStatus.REJECTED
    assert final.reject_code == "plan_not_found"
    assert "does-not-exist" in (final.reject_reason or "")
    assert final.done.is_set()
    assert service.get_plan("does-not-exist") is None
    assert service.list_plans() == []


def test_invalid_schedule_spec_is_business_rejection(service):
    request = make_request(
        plan_id="bad-cron",
        schedule=ScheduleIntent.cron("99 9 * * *"),
    )
    receipt = service.submit_create(request, submission_id="sub-bad-cron")
    final = service.wait_for_receipt("sub-bad-cron", timeout=5)
    assert receipt is not None
    assert final.status is SubmissionStatus.REJECTED
    assert final.reject_code == "invalid_schedule"
    assert service.get_plan("bad-cron") is None
    assert service.list_plans() == []


# ---------------------------------------------------------------------------
# Idempotent resend and conflict detection
# ---------------------------------------------------------------------------


def test_same_credential_same_intent_replays_without_second_write():
    clamp = WriteBoundaryClamp(hold=False)
    store = ClampedDataStore(MemoryDataStore(), clamp)
    svc = BuzzPlanSubmissionService(data_store=store)
    svc.start()
    try:
        request = make_request()
        first = svc.submit_create(request, submission_id="sub-idem")
        assert (
            svc.wait_for_receipt("sub-idem", timeout=5).status
            is SubmissionStatus.ACCEPTED
        )
        assert clamp.write_count == 1

        second = svc.submit_create(request, submission_id="sub-idem")
        assert second is first or second.submission_id == first.submission_id
        assert second.status is SubmissionStatus.ACCEPTED
        assert second.replays == 1
        assert clamp.write_count == 1
        assert len(svc.list_plans()) == 1

        third = svc.submit_create(request, submission_id="sub-idem")
        assert third.replays == 2
        assert clamp.write_count == 1
        assert len(svc.list_plans()) == 1
    finally:
        svc.close()


def test_same_credential_different_intent_is_conflict(service):
    request = make_request()
    first = service.submit_create(request, submission_id="sub-key-clash")
    assert (
        service.wait_for_receipt("sub-key-clash", timeout=5).status
        is SubmissionStatus.ACCEPTED
    )

    different = make_request(name="完全不同的意图", target="agent:other")
    conflict = service.submit_create(different, submission_id="sub-key-clash")
    assert conflict.status is SubmissionStatus.CONFLICT
    assert conflict.conflict_code == "idempotency_key_intent_mismatch"
    assert conflict.conflict_expected_fingerprint == first.intent_fingerprint
    assert conflict.conflict_actual_fingerprint != first.intent_fingerprint

    queried = service.get_receipt("sub-key-clash")
    assert queried is not None
    assert queried.status is SubmissionStatus.CONFLICT
    # The originally accepted schedule must not have been overwritten.
    plan = service.get_plan("buzz-vip-001")
    assert plan is not None and plan.name == "VIP 回访蜂鸣"
    assert len(service.list_plans()) == 1


def test_storage_id_clash_with_different_intent_is_conflict(service):
    request = make_request()
    service.submit_create(request, submission_id="sub-owner")
    assert (
        service.wait_for_receipt("sub-owner", timeout=5).status
        is SubmissionStatus.ACCEPTED
    )

    intruder = make_request(name="外来计划", target="agent:intruder")
    clash = service.submit_create(intruder, submission_id="sub-intruder")
    final = service.wait_for_receipt((clash.submission_id), timeout=5)
    assert final.status is SubmissionStatus.CONFLICT
    assert final.conflict_code == "schedule_id_conflict"
    assert final.conflict_expected_fingerprint == request_fingerprint(request)

    plan = service.get_plan("buzz-vip-001")
    assert plan is not None and plan.name == "VIP 回访蜂鸣"
    assert len(service.list_plans()) == 1


def test_identical_intent_resend_with_new_credential_reconciles(service):
    request = make_request()
    service.submit_create(request, submission_id="sub-first")
    assert (
        service.wait_for_receipt("sub-first", timeout=5).status
        is SubmissionStatus.ACCEPTED
    )

    # The console lost the original credential but retries the exact intent.
    service.submit_create(request, submission_id="sub-retry-new-key")
    final = service.wait_for_receipt("sub-retry-new-key", timeout=5)
    assert final.status is SubmissionStatus.ACCEPTED
    assert final.reconciled is True
    assert final.schedule_id == "buzz-vip-001"
    assert len(service.list_plans()) == 1

    report = service.reconcile("sub-retry-new-key")
    assert report.consistent is True
    assert report.matching_schedule_count == 1


# ---------------------------------------------------------------------------
# Headline: clamp the write boundary, client times out first, reconcile
# ---------------------------------------------------------------------------


def test_timeout_first_then_query_and_retry_has_single_plan(clamped_service):
    svc, clamp, _store = clamped_service
    request = make_request()
    submission_id = "sub-timeout-recovery"

    started = time.monotonic()
    receipt = svc.submit_create(request, submission_id=submission_id)
    assert receipt.status is SubmissionStatus.QUEUED

    # The worker reaches the clamped datastore write boundary and blocks there.
    assert clamp.entered.wait(timeout=2.0)
    assert clamp.write_count == 1
    assert clamp.active_writes == 1

    # The console's synchronous wait has a short client deadline: it times out
    # while the datastore write is still clamped.
    timed_out = svc.wait_for_receipt(submission_id, timeout=0.1)
    elapsed = time.monotonic() - started
    assert timed_out is not None
    assert timed_out.status is SubmissionStatus.QUEUED
    assert elapsed < 2.0  # the client deadline fired well before the gate release

    # Query the credential: still in the async queue / inside the boundary.
    queried = svc.get_receipt(submission_id)
    assert queried is not None
    assert queried.status is SubmissionStatus.QUEUED
    assert queried.status.chinese_label == "还在异步队列"

    # Query the schedule: the clamped write has not reached the store yet.
    assert svc.get_plan("buzz-vip-001") is None
    assert svc.list_plans() == []
    mid_report = svc.reconcile(submission_id)
    assert mid_report.schedule_present is False
    assert mid_report.matching_schedule_count == 0
    assert mid_report.consistent is False

    # Uncertain same-intent resend while the first write is still in flight:
    # the service coalesces it; no second boundary write may happen.
    retry_in_flight = svc.submit_create(request, submission_id=submission_id)
    assert retry_in_flight.status is SubmissionStatus.QUEUED
    assert retry_in_flight.replays == 1
    assert clamp.write_count == 1

    # Release the boundary: the original write lands and the receipt accepted.
    clamp.release()
    final = svc.wait_for_receipt(submission_id, timeout=5.0)
    assert final is not None
    assert final.status is SubmissionStatus.ACCEPTED
    assert final.schedule_id == "buzz-vip-001"

    # The console's actual retry after observing the timeout now replays again.
    retry_after = svc.submit_create(request, submission_id=submission_id)
    assert retry_after.status is SubmissionStatus.ACCEPTED
    assert retry_after.replays == 2
    assert clamp.write_count == 1

    # Cross-check credential + schedule: exactly one buzz plan exists.
    plans = svc.list_plans()
    assert [plan.plan_id for plan in plans] == ["buzz-vip-001"]
    plan = svc.get_plan("buzz-vip-001")
    assert plan is not None
    assert plan.name == "VIP 回访蜂鸣"
    assert plan.next_fire_time is not None
    assert plan.next_fire_time.hour == 9

    report = svc.reconcile(submission_id)
    assert report.consistent is True
    assert report.schedule_present is True
    assert report.matching_schedule_count == 1
    assert report.duplicate_count == 0


def test_client_timeout_during_update_also_coalesces(clamped_service):
    svc, clamp, _store = clamped_service
    create_request = make_request(schedule=ScheduleIntent.interval(seconds=3600))
    svc.submit_create(create_request, submission_id="sub-up-timeout-c")
    assert clamp.entered.wait(timeout=2.0)
    clamp.release()
    assert (
        svc.wait_for_receipt("sub-up-timeout-c", timeout=5).status
        is SubmissionStatus.ACCEPTED
    )
    clamp.reset()

    update_request = make_request(
        name="超时修改",
        target="group:after-timeout",
        schedule=ScheduleIntent.interval(seconds=600),
    )
    update_id = "sub-up-timeout-u"
    svc.submit_update(update_request, submission_id=update_id)
    assert clamp.entered.wait(timeout=2.0)

    timed_out = svc.wait_for_receipt(update_id, timeout=0.05)
    assert timed_out.status is SubmissionStatus.QUEUED
    assert svc.get_plan("buzz-vip-001").name == "VIP 回访蜂鸣"

    # Same intent update retry is coalesced.
    svc.submit_update(update_request, submission_id=update_id)
    assert clamp.write_count == 1

    clamp.release()
    final = svc.wait_for_receipt(update_id, timeout=5)
    assert final.status is SubmissionStatus.ACCEPTED
    plan = svc.get_plan("buzz-vip-001")
    assert plan.name == "超时修改"
    assert plan.target == "group:after-timeout"
    assert len(svc.list_plans()) == 1


def test_clamped_boundary_failure_keeps_receipt_retryable_then_recovers():
    clamp = WriteBoundaryClamp(hold=False, fail=RuntimeError("datastore stall"))
    store = ClampedDataStore(MemoryDataStore(), clamp)
    svc = BuzzPlanSubmissionService(data_store=store)
    svc.start()
    try:
        request = make_request()
        svc.submit_create(request, submission_id="sub-boundary-fail")
        time.sleep(0.3)
        current = svc.get_receipt("sub-boundary-fail")
        assert current.status is SubmissionStatus.QUEUED
        assert "datastore stall" in (current.last_error or "")
        assert clamp.write_count == 1

        clamp.fail = None
        svc.retry("sub-boundary-fail")
        final = svc.wait_for_receipt("sub-boundary-fail", timeout=5)
        assert final.status is SubmissionStatus.ACCEPTED
        assert clamp.write_count == 2
        assert len(svc.list_plans()) == 1
    finally:
        clamp.release()
        svc.close()


# ---------------------------------------------------------------------------
# Real APScheduler execution
# ---------------------------------------------------------------------------


def test_buzz_plan_fires_through_sync_scheduler(service):
    request = BuzzPlanRequest(
        name="高频蜂鸣",
        target="agent:oncall",
        schedule=ScheduleIntent.interval(seconds=0.1),
        plan_id="buzz-fire",
        message="ring ring",
        sound="beep",
        priority="urgent",
    )
    service.submit_create(request, submission_id="sub-fire")
    final = service.wait_for_receipt("sub-fire", timeout=5)
    assert final.status is SubmissionStatus.ACCEPTED

    assert service.dispatcher.wait_for("buzz-fire", count=1, timeout=6)
    records = service.dispatcher.records("buzz-fire")
    assert records
    assert records[0].plan_id == "buzz-fire"
    assert records[0].target == "agent:oncall"
    assert records[0].sound == "beep"
    assert records[0].priority == "urgent"


def request_fingerprint(request: BuzzPlanRequest) -> str:
    return intent_fingerprint("create", request, request.plan_id or "")
