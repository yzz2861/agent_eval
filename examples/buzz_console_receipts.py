"""
End-to-end demo: queryable submission receipts for buzz plans (蜂鸣计划).

The customer-service console creates/modifies buzz plans through the
synchronous APScheduler API.  When a call times out at the datastore boundary,
the console retries the same intent with the same submission credential.
This script deterministically clamps the ``DataStore.add_schedule`` write
boundary so the client deadline expires first, then queries the receipt and
the schedule and verifies the resend did not create a duplicate plan.

Run from the repository root:

    PYTHONPATH=src python examples/buzz_console_receipts.py
"""

from __future__ import annotations

import time

from apscheduler.buzz import (
    BuzzPlanRequest,
    BuzzPlanSubmissionService,
    ClampedDataStore,
    ScheduleIntent,
    SubmissionStatus,
    WriteBoundaryClamp,
)
from apscheduler.datastores.memory import MemoryDataStore


def section(title: str) -> None:
    print(f"\n=== {title} ===")


def main() -> int:
    clamp = WriteBoundaryClamp(hold_timeout=15.0)
    data_store = ClampedDataStore(MemoryDataStore(), clamp)
    request = BuzzPlanRequest(
        name="VIP 客户回访蜂鸣",
        target="group:vip-service",
        schedule=ScheduleIntent.cron("0 9 * * 1-5", timezone="Asia/Shanghai"),
        plan_id="buzz-vip-callback-001",
        message="请在 9:00 回访 VIP 客户",
        sound="chime",
        priority="high",
        business_key="vip-callback-daily",
    )

    with BuzzPlanSubmissionService(data_store=data_store) as service:
        section("1. 控制台提交创建意图，拿到提交凭证")
        receipt = service.submit_create(request, submission_id="sub-buzz-0001")
        print(f"submission_id={receipt.submission_id}")
        print(
            f"initial receipt: {receipt.status.value} ({receipt.status.chinese_label})"
        )

        assert clamp.entered.wait(timeout=5.0), "write boundary was never reached"
        print(
            f"worker reached the datastore write boundary "
            f"(write_count={clamp.write_count}); clamping it..."
        )

        section("2. 客户端等待超时（写入仍被夹住）")
        started = time.monotonic()
        timed_out = service.wait_for_receipt("sub-buzz-0001", timeout=0.1)
        print(
            f"client wait gave up after {time.monotonic() - started:.3f}s: "
            f"receipt={timed_out.status.value} ({timed_out.status.chinese_label})"
        )
        assert timed_out.status is SubmissionStatus.QUEUED

        section("3. 超时后查询凭证与 schedule")
        queried = service.get_receipt("sub-buzz-0001")
        print(
            f"receipt query: {queried.status.value} "
            f"({queried.status.chinese_label}), plan_id={queried.plan_id}"
        )
        print(
            f"schedule query while write blocked: {service.get_plan('buzz-vip-callback-001')}"
        )
        report = service.reconcile("sub-buzz-0001")
        print(
            f"reconciliation: present={report.schedule_present}, "
            f"matching={report.matching_schedule_count}, duplicate={report.duplicate_count}"
        )

        section("4. 用同一凭证、同一意图补一次（首次写入仍在飞）")
        replay = service.submit_create(request, submission_id="sub-buzz-0001")
        print(
            f"replay receipt: {replay.status.value}, replays={replay.replays}, "
            f"datastore writes={clamp.write_count}"
        )
        assert clamp.write_count == 1

        section("5. 放开写入边界，原始写入落库")
        clamp.release()
        final = service.wait_for_receipt("sub-buzz-0001", timeout=5.0)
        print(
            f"final receipt: {final.status.value} ({final.status.chinese_label}), "
            f"schedule_id={final.schedule_id}"
        )
        assert final.status is SubmissionStatus.ACCEPTED

        section("6. 控制台再次补一次并核对：只有一条计划")
        service.submit_create(request, submission_id="sub-buzz-0001")
        plans = service.list_plans()
        report = service.reconcile("sub-buzz-0001")
        plan = service.get_plan("buzz-vip-callback-001")
        print(f"datastore writes total: {clamp.write_count}")
        print(f"schedules: {[item.plan_id for item in plans]}")
        print(
            f"stored plan: name={plan.name!r}, target={plan.target!r}, "
            f"next_fire={plan.next_fire_time}"
        )
        print(
            f"reconciliation: consistent={report.consistent}, "
            f"matching={report.matching_schedule_count}, duplicate={report.duplicate_count}"
        )
        assert clamp.write_count == 1
        assert len(plans) == 1
        assert report.consistent and report.duplicate_count == 0

        section("7. 其余三种凭证状态巡览")
        missing_update = BuzzPlanRequest(
            name="修改不存在的计划",
            target="agent:1",
            schedule=ScheduleIntent.interval(seconds=60),
            plan_id="buzz-missing",
        )
        rejected = service.submit_update(missing_update, submission_id="sub-reject-1")
        rejected = service.wait_for_receipt("sub-reject-1", timeout=5)
        print(
            f"update missing plan -> {rejected.status.value} "
            f"({rejected.status.chinese_label}): {rejected.reject_code}"
        )
        assert rejected.status is SubmissionStatus.REJECTED

        conflicting = BuzzPlanRequest(
            name="同一凭证的不同意图",
            target="agent:2",
            schedule=ScheduleIntent.interval(seconds=30),
            plan_id="buzz-vip-callback-001",
        )
        conflict = service.submit_create(conflicting, submission_id="sub-buzz-0001")
        print(
            f"same credential + different intent -> {conflict.status.value} "
            f"({conflict.status.chinese_label}): {conflict.conflict_code}"
        )
        assert conflict.status is SubmissionStatus.CONFLICT

    print("\nDEMO OK: timeout-first recovery produced exactly one buzz plan.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
