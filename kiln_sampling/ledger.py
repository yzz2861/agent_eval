"""采样台账：保存计划条目、读数与事件，并生成周期状态快照。"""

from __future__ import annotations

import datetime as dt
from typing import Any

from kiln_sampling.model import CycleStatus
from kiln_sampling.model import Measurement
from kiln_sampling.model import ItemState
from kiln_sampling.model import ItemStatus
from kiln_sampling.model import LedgerEvent
from kiln_sampling.model import PlanItem
from kiln_sampling.policy import SamplingWindowPolicy


class SampleLedger:
    """按 ``cycle_id`` 组织的内存台账（测试与演示使用；生产可替换为持久化实现）。"""

    def __init__(self):
        self._cycles: dict[str, dict[str, PlanItem]] = {}
        self.events: list[LedgerEvent] = []

    def register(self, item: PlanItem) -> PlanItem:
        cycle = self._cycles.setdefault(item.cycle_id, {})
        if item.item_id in cycle:
            raise ValueError(f"重复的计划条目: {item.cycle_id}/{item.item_id}")
        cycle[item.item_id] = item
        self.events.append(LedgerEvent(
            at=item.scheduled_at, cycle_id=item.cycle_id,
            item_id=item.item_id, kind="plan.registered",
            detail=(f"计划采样 {item.scheduled_at:%Y-%m-%d %H:%M:%S}，"
                    f"正常期限 {item.deadline:%H:%M:%S}，"
                    f"补办截止 {item.backfill_deadline:%H:%M:%S}")))
        return item

    def get(self, cycle_id: str, item_id: str) -> PlanItem:
        try:
            return self._cycles[cycle_id][item_id]
        except KeyError:
            raise KeyError(f"台账中找不到计划条目: {cycle_id}/{item_id}") from None

    def find(self, cycle_id: str, item_id: str | None) -> PlanItem | None:
        if not item_id:
            return None
        return self._cycles.get(cycle_id, {}).get(item_id)

    def items(self, cycle_id: str) -> list[PlanItem]:
        return list(self._cycles.get(cycle_id, {}).values())

    def add_measurement(self, item: PlanItem, measurement: Measurement) -> Measurement:
        """登记一笔读数并挂到对应计划条目上。"""
        item.measurements.append(measurement)
        return measurement

    def record_event(self, cycle_id: str, kind: str, detail: str = "",
                     item_id: str | None = None, at: dt.datetime | None = None,
                     task_id: str | None = None,
                     extra: dict[str, Any] | None = None) -> LedgerEvent:
        event = LedgerEvent(
            at=at or dt.datetime.now(), cycle_id=cycle_id, item_id=item_id,
            kind=kind, detail=detail, task_id=task_id, extra=extra or {})
        self.events.append(event)
        item = self.find(cycle_id, item_id)
        if item is not None:
            item.events.append(event)
        return event

    def cycle_events(self, cycle_id: str) -> list[LedgerEvent]:
        return [event for event in self.events if event.cycle_id == cycle_id]

    def snapshot(self, cycle_id: str, now: dt.datetime,
                 policy: SamplingWindowPolicy,
                 huey: Any | None = None) -> CycleStatus:
        queue_ids, schedule_map = self._huey_locations(huey)
        item_statuses: list[ItemStatus] = []
        counts: dict[str, int] = {state.value: 0 for state in ItemState}

        for item in self.items(cycle_id):
            decision = policy.evaluate_item(item, now)
            counts[item.state.value] += 1
            reading = item.authoritative_measurement()
            item_statuses.append(ItemStatus(
                item_id=item.item_id,
                label=item.label,
                state=item.state.value,
                state_label=_state_label(item.state),
                phase=decision.phase.value,
                phase_reason=decision.reason,
                scheduled_at=item.scheduled_at.isoformat(sep=" ", timespec="seconds"),
                deadline=item.deadline.isoformat(sep=" ", timespec="seconds"),
                backfill_deadline=item.backfill_deadline.isoformat(
                    sep=" ", timespec="seconds"),
                primary_task_id=item.primary_task_id,
                backfill_task_id=item.backfill_task_id,
                attempts=item.attempts,
                retry_signals=item.retry_signals,
                primary_location=_primary_location(item, queue_ids, schedule_map),
                backfill_location=_task_location(item.backfill_task_id,
                                                 queue_ids, schedule_map,
                                                 finished=item.state is ItemState.BACKFILLED),
                reading=reading.to_dict() if reading is not None else None,
                measurements=[m.to_dict() for m in item.measurements],
                events=[e.to_dict() for e in item.events],
            ))

        huey_info: dict[str, Any] = {}
        if huey is not None:
            huey_info = {
                "pending_count": huey.pending_count(),
                "scheduled_count": huey.scheduled_count(),
                "result_count": huey.result_count(),
                "queued_task_ids": sorted(queue_ids),
                "scheduled_task_etas": {
                    task_id: eta.isoformat(sep=" ", timespec="seconds")
                    if isinstance(eta, dt.datetime) else str(eta)
                    for task_id, eta in schedule_map.items()
                },
            }

        return CycleStatus(cycle_id=cycle_id, queried_at=now,
                          items=item_statuses, counts=counts, huey=huey_info)

    @staticmethod
    def _huey_locations(huey: Any | None) -> tuple[set[str], dict[str, dt.datetime]]:
        if huey is None:
            return set(), {}
        queue_ids = {task.id for task in huey.pending()}
        schedule_map = {task.id: task.eta for task in huey.scheduled()}
        return queue_ids, schedule_map


def _state_label(state: ItemState) -> str:
    from kiln_sampling.model import STATE_LABEL_ZH
    return STATE_LABEL_ZH[state]


def _task_location(task_id: str | None, queue_ids: set[str],
                   schedule_map: dict[str, dt.datetime], finished: bool) -> str | None:
    if task_id is None:
        return None
    if finished:
        return "finished"
    if task_id in queue_ids:
        return "ready_queue"
    if task_id in schedule_map:
        return f"schedule(eta={schedule_map[task_id]:%Y-%m-%d %H:%M:%S})"
    return "unknown"


def _primary_location(item: PlanItem, queue_ids: set[str],
                      schedule_map: dict[str, dt.datetime]) -> str | None:
    if item.state is ItemState.COMPLETED:
        return "finished"
    if item.state is ItemState.BACKFILLED:
        return "expired-after-retries"
    if item.state is ItemState.EXPIRED:
        return "expired"
    return _task_location(item.primary_task_id, queue_ids, schedule_map,
                          finished=False)
