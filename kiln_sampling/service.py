"""陶瓷炉采样服务：把采样计划写入 Huey，并落实超窗补办规则与状态查询。

一个 :class:`KilnSamplingService` 绑定一个 :class:`huey.MemoryHuey` 实例和
一个采样周期，注册两类 Huey 任务：

- ``kiln_collect_primary``：普通采样任务。按 ``eta=计划时刻`` 投递、
  ``expires=正常期限`` 约束；读数设备停电抛出的
  :class:`~kiln_sampling.devices.DeviceOfflineError` 触发 Huey 自动重试；
  若重试投递时已过期限，Huey 直接发 ``expired`` 信号、不再执行任务体。
- ``kiln_backfill_inventory``：显式补办任务。任务体内再次执行
  :class:`~kiln_sampling.policy.SamplingWindowPolicy` 守卫，只有处于
  ``backfill_open`` 区间才读取库存温度计并记为 ``backfill`` 测量。

普通任务过期、自动重试与补办是三条互相独立、可在同一周期内同时存在的
路径；:meth:`query` 汇总台账与 Huey 队列/调度状态，给出每笔的权威读数。
"""

from __future__ import annotations

import datetime as dt
import logging
from typing import Any

from huey.api import MemoryHuey
from huey import signals as huey_signals

from kiln_sampling.clock import Clock
from kiln_sampling.clock import SystemClock
from kiln_sampling.devices import InventoryThermometer
from kiln_sampling.devices import KilnProbeDevice
from kiln_sampling.ledger import SampleLedger
from kiln_sampling.model import ItemState
from kiln_sampling.model import Measurement
from kiln_sampling.model import MeasurementKind
from kiln_sampling.model import PlanItem
from kiln_sampling.model import ReadingSource
from kiln_sampling.policy import BackfillWindowError
from kiln_sampling.policy import SamplingWindowPolicy
from kiln_sampling.runner import VirtualClockHuey

logger = logging.getLogger("kiln_sampling")


class PrimaryWindowClosed(RuntimeError):
    """规则层兜底：普通任务在非正常窗口被执行（正常情况下 Huey expires 已拦截）。"""


class KilnSamplingService:
    CYCLE_ID = "kiln-cycle-20261207-am"
    TASK_PRIMARY = "kiln_collect_primary"
    TASK_BACKFILL = "kiln_backfill_inventory"

    def __init__(self,
                 cycle_id: str = CYCLE_ID,
                 clock: Clock | None = None,
                 policy: SamplingWindowPolicy | None = None,
                 probe: KilnProbeDevice | None = None,
                 inventory: InventoryThermometer | None = None,
                 huey: MemoryHuey | None = None,
                 ledger: SampleLedger | None = None,
                 primary_retries: int = 2,
                 primary_retry_delay: float = 90.0):
        self.cycle_id = cycle_id
        self.clock: Clock = clock or SystemClock()
        self.policy = policy or SamplingWindowPolicy()
        self.probe = probe or KilnProbeDevice()
        self.inventory = inventory or InventoryThermometer()
        self.ledger = ledger or SampleLedger()
        self.huey = huey or VirtualClockHuey(
            name=f"kiln-sampling-{cycle_id}", results=True, utc=False,
            clock=self.clock)
        self.primary_retries = primary_retries
        self.primary_retry_delay = primary_retry_delay

        self.collect_primary = None
        self.backfill_inventory = None
        self._define_tasks()
        # 统一记录 Huey 生命周期信号，形成状态查询所需的事件留痕。
        self.huey._signal.connect(self._on_huey_signal)

    # ---- 计划装配 -------------------------------------------------------

    def add_plan_item(self, item_id: str, label: str,
                      scheduled_at: dt.datetime,
                      normal_window_seconds: float | None = None,
                      backfill_grace_seconds: float | None = None) -> PlanItem:
        """登记周期内的一笔采样并按规则算出正常期限与补办截止。"""
        rule = self.policy.rule
        normal_seconds = (rule.normal_window_seconds
                          if normal_window_seconds is None
                          else normal_window_seconds)
        grace_seconds = (rule.backfill_grace_seconds
                         if backfill_grace_seconds is None
                         else backfill_grace_seconds)
        deadline = scheduled_at + dt.timedelta(seconds=normal_seconds)
        backfill_deadline = deadline + dt.timedelta(seconds=grace_seconds)
        item = PlanItem(
            item_id=item_id, label=label, cycle_id=self.cycle_id,
            scheduled_at=scheduled_at, deadline=deadline,
            backfill_deadline=backfill_deadline)
        return self.ledger.register(item)

    def plan_items(self) -> list[PlanItem]:
        return self.ledger.items(self.cycle_id)

    def publish(self, item_ids: list[str] | None = None) -> dict[str, str]:
        """把计划条目写成 Huey 普通任务并等待投递。

        任务带 ``eta=scheduled_at``（未到期时由 Huey 调度保管）与
        ``expires=deadline``（超窗后 Huey 直接判过期）。
        """
        selected = self._select_items(item_ids)
        task_ids: dict[str, str] = {}
        for item in selected:
            result = self.collect_primary.schedule(
                (item.item_id,),
                eta=item.scheduled_at,
                expires=item.deadline,
                retries=self.primary_retries,
                retry_delay=self.primary_retry_delay)
            item.primary_task_id = result.id
            task_ids[item.item_id] = result.id
            decision = self.policy.evaluate_item(item, self.clock.now())
            self.ledger.record_event(
                self.cycle_id, "plan.published",
                (f"普通采样任务已写入 Huey task={result.id} "
                 f"eta={item.scheduled_at:%Y-%m-%d %H:%M:%S} "
                 f"expires={item.deadline:%H:%M:%S}；当前判定：{decision.reason}"),
                item_id=item.item_id, at=self.clock.now(), task_id=result.id)
        return task_ids

    def request_backfill(self, item_id: str, reason: str = "") -> str:
        """按显式规则发起超窗补办：规则放行后才把补办任务写入 Huey。"""
        item = self.ledger.get(self.cycle_id, item_id)
        now = self.clock.now()
        decision = self.policy.require_backfill(item, now)
        result = self.backfill_inventory(item_id, reason=reason or decision.reason)
        item.backfill_task_id = result.id
        self.ledger.record_event(
            self.cycle_id, "backfill.requested",
            f"补办规则放行（{decision.phase.value}）：{decision.reason} "
            f"→ Huey 补办任务 task={result.id}，读数来源="
            f"{ReadingSource.INVENTORY_THERMOMETER.value}",
            item_id=item_id, at=now, task_id=result.id,
            extra={"phase": decision.phase.value,
                   "required_source": decision.required_source.value})
        return result.id

    # ---- 状态查询 -------------------------------------------------------

    def query(self, now: dt.datetime | None = None) -> CycleStatus:
        """查询整个周期的状态：三笔各自状态、Huey 位置与权威读数。"""
        return self.ledger.snapshot(
            self.cycle_id, now or self.clock.now(), self.policy, huey=self.huey)

    def get_item(self, item_id: str) -> PlanItem:
        return self.ledger.get(self.cycle_id, item_id)

    # ---- Huey 任务定义 ---------------------------------------------------

    def _define_tasks(self) -> None:
        service = self

        @self.huey.task(name=self.TASK_PRIMARY,
                         retries=self.primary_retries,
                         retry_delay=self.primary_retry_delay)
        def collect_primary(item_id: str) -> dict[str, Any]:
            """正常窗口的炉内温度采集；停电等瞬时故障交给 Huey 重试。"""
            item = service.ledger.get(service.cycle_id, item_id)
            now = service.clock.now()
            decision = service.policy.evaluate_item(item, now)
            if not decision.allow_primary:
                # 正常情况下 Huey 的 expires 判定会先拦截过期投递；
                # 这里是显式规则层的兜底，保证规则不被绕过。
                service.ledger.record_event(
                    service.cycle_id, "primary.blocked",
                    f"规则拒绝主测量：{decision.reason}",
                    item_id=item_id, at=now)
                raise PrimaryWindowClosed(decision.reason)

            item.attempts += 1
            value_c = service.probe.read(item_id, at=now)
            measurement = Measurement(
                item_id=item_id, cycle_id=service.cycle_id,
                source=ReadingSource.KILN_PROBE,
                kind=MeasurementKind.PRIMARY,
                value_c=value_c, observed_at=now,
                note="正常窗口内炉内读数设备主测量")
            service.ledger.add_measurement(item, measurement)
            item.state = ItemState.COMPLETED
            item.completed_at = now
            service.ledger.record_event(
                service.cycle_id, "reading.primary",
                f"炉内读数设备读数 {value_c:.1f}℃（主测量）",
                item_id=item_id, at=now)
            return {"item_id": item_id,
                    "source": ReadingSource.KILN_PROBE.value,
                    "kind": MeasurementKind.PRIMARY.value,
                    "value_c": value_c}

        @self.huey.task(name=self.TASK_BACKFILL, retries=0)
        def backfill_inventory(item_id: str, reason: str = "") -> dict[str, Any]:
            """超窗补办：规则守卫通过后补取库存温度（第二种测量）。"""
            item = service.ledger.get(service.cycle_id, item_id)
            now = service.clock.now()
            decision = service.policy.evaluate_item(item, now)
            if not decision.allow_backfill:
                item.state = ItemState.REJECTED
                service.ledger.record_event(
                    service.cycle_id, "backfill.rejected",
                    f"补办任务执行时规则拒绝：{decision.reason}；原始原因：{reason}",
                    item_id=item_id, at=now)
                raise BackfillWindowError(decision.reason)

            value_c = service.inventory.read(item_id, at=now)
            measurement = Measurement(
                item_id=item_id, cycle_id=service.cycle_id,
                source=ReadingSource.INVENTORY_THERMOMETER,
                kind=MeasurementKind.BACKFILL,
                value_c=value_c, observed_at=now,
                note=f"超窗补办：{reason or decision.reason}")
            service.ledger.add_measurement(item, measurement)
            item.state = ItemState.BACKFILLED
            item.backfilled_at = now
            service.ledger.record_event(
                service.cycle_id, "reading.backfill",
                f"补取库存温度 {value_c:.1f}℃（第二种测量）；原因：{reason}",
                item_id=item_id, at=now)
            return {"item_id": item_id,
                    "source": ReadingSource.INVENTORY_THERMOMETER.value,
                    "kind": MeasurementKind.BACKFILL.value,
                    "value_c": value_c}

        self.collect_primary = collect_primary
        self.backfill_inventory = backfill_inventory

    # ---- Huey 信号 → 台账状态 -------------------------------------------

    def _on_huey_signal(self, signal: str, task: Any, *args: Any) -> None:
        try:
            item_id = self._item_id_of(task)
            now = self.clock.now()
            item = self.ledger.find(self.cycle_id, item_id)

            if signal == huey_signals.SIGNAL_ENQUEUED:
                self.ledger.record_event(
                    self.cycle_id, "huey.enqueued",
                    f"task={task.name} id={task.id} "
                    f"eta={task.eta} expires_resolved={task.expires_resolved}",
                    item_id=item_id, at=now, task_id=task.id)
                if item is not None:
                    if task.name == self.TASK_BACKFILL:
                        item.backfill_task_id = task.id
                    elif item.primary_task_id is None:
                        item.primary_task_id = task.id

            elif signal == huey_signals.SIGNAL_EXECUTING:
                self.ledger.record_event(
                    self.cycle_id, "huey.executing",
                    f"开始执行 task={task.name} id={task.id} "
                    f"retries={task.retries}",
                    item_id=item_id, at=now, task_id=task.id)
                if item is not None and item.state in (
                        ItemState.PENDING, ItemState.RETRYING):
                    item.state = ItemState.COLLECTING

            elif signal == huey_signals.SIGNAL_ERROR:
                error = args[0] if args else None
                self.ledger.record_event(
                    self.cycle_id, "huey.error",
                    f"任务异常：{type(error).__name__ if error else 'Error'}: {error}",
                    item_id=item_id, at=now, task_id=task.id,
                    extra={"error_type": type(error).__name__ if error else None})

            elif signal == huey_signals.SIGNAL_RETRYING:
                self.ledger.record_event(
                    self.cycle_id, "huey.retrying",
                    f"Huey 自动重试已排队 task={task.id} "
                    f"剩余重试次数={task.retries}",
                    item_id=item_id, at=now, task_id=task.id)
                if item is not None:
                    item.retry_signals += 1
                    item.state = ItemState.RETRYING

            elif signal == huey_signals.SIGNAL_EXPIRED:
                self.ledger.record_event(
                    self.cycle_id, "huey.expired",
                    f"普通任务超过 expires={task.expires_resolved}，"
                    f"Huey 判定过期、不再执行 task={task.id}",
                    item_id=item_id, at=now, task_id=task.id)
                if item is not None and item.state is not ItemState.COMPLETED:
                    item.state = ItemState.EXPIRED
                    item.expired_at = now

            elif signal == huey_signals.SIGNAL_COMPLETE:
                self.ledger.record_event(
                    self.cycle_id, "huey.complete",
                    f"任务完成 task={task.name} id={task.id}",
                    item_id=item_id, at=now, task_id=task.id)

            elif signal == huey_signals.SIGNAL_SCHEDULED:
                self.ledger.record_event(
                    self.cycle_id, "huey.scheduled",
                    f"任务进入 Huey 调度 eta={task.eta} id={task.id}",
                    item_id=item_id, at=now, task_id=task.id)

        except Exception:  # 信号接收器绝不能影响 Huey 主流程
            logger.exception("kiln_sampling signal handler failed for %s", signal)

    # ---- 辅助 -----------------------------------------------------------

    def _select_items(self, item_ids: list[str] | None) -> list[PlanItem]:
        items = self.plan_items()
        if item_ids is None:
            return items
        wanted = set(item_ids)
        selected = [item for item in items if item.item_id in wanted]
        missing = wanted - {item.item_id for item in selected}
        if missing:
            raise KeyError(f"未知计划条目: {sorted(missing)}")
        return selected

    @staticmethod
    def _item_id_of(task: Any) -> str | None:
        if getattr(task, "args", None):
            return task.args[0]
        return (getattr(task, "kwargs", {}) or {}).get("item_id")
