"""显式的超窗补办规则（纯领域规则，不依赖 Huey）。

时间线约定（全部为 naive local time，与 ``MemoryHuey(utc=False)`` 对齐）：

::

    scheduled_at          deadline                  backfill_deadline
        |------ 正常窗口 ------|------ 补办窗口 ------|
        主测量(kiln_probe)   普通任务 expires=deadline
                             补办(inventory_temperature)

- ``now < scheduled_at``：未到期，普通任务保持 Huey 调度（``eta``），
  不允许任何采集。
- ``scheduled_at <= now <= deadline``：正常窗口，只接受炉内读数设备的
  主测量；Huey 任务以 ``expires=deadline`` 投递，过期由 Huey 拦截。
- ``deadline < now <= backfill_deadline``：超窗补办区间。普通任务已过期、
  不再执行；只允许独立补办任务读取库存温度（第二种测量），并显式记录
  测量类型为 ``backfill``。
- ``now > backfill_deadline``：补办通道关闭，该笔彻底错过。

边界均为闭区间（``now == deadline`` 仍属正常窗口，与 Huey 的
``expires_resolved < timestamp`` 严格小于判定一致；
``now == backfill_deadline`` 仍可补办）。
"""

from __future__ import annotations

import dataclasses
import datetime as dt
import enum

from kiln_sampling.model import PlanItem
from kiln_sampling.model import ReadingSource


class WindowPhase(str, enum.Enum):
    NOT_DUE = "not_due"
    WITHIN_WINDOW = "within_window"
    BACKFILL_OPEN = "backfill_open"
    BACKFILL_CLOSED = "backfill_closed"


class BackfillWindowError(RuntimeError):
    """当前时间不在超窗补办窗口内，补办请求被规则拒绝。"""


@dataclasses.dataclass(frozen=True)
class WindowRule:
    """窗口时长配置（秒）。"""

    normal_window_seconds: float = 600.0       # 计划时刻 +10 分钟为正常期限
    backfill_grace_seconds: float = 1200.0      # 正常期限后再开放 20 分钟补办

    def deadline_for(self, scheduled_at: dt.datetime) -> dt.datetime:
        return scheduled_at + dt.timedelta(seconds=self.normal_window_seconds)

    def backfill_deadline_for(self, scheduled_at: dt.datetime) -> dt.datetime:
        return (self.deadline_for(scheduled_at)
                + dt.timedelta(seconds=self.backfill_grace_seconds))


@dataclasses.dataclass(frozen=True)
class WindowDecision:
    """一次窗口判定的结果与理由，供状态查询与任务守卫共用。"""

    phase: WindowPhase
    now: dt.datetime
    scheduled_at: dt.datetime
    deadline: dt.datetime
    backfill_deadline: dt.datetime
    allow_primary: bool
    allow_backfill: bool
    required_source: ReadingSource | None
    reason: str


class SamplingWindowPolicy:
    """显式超窗补办规则。"""

    def __init__(self, rule: WindowRule | None = None):
        self.rule = rule or WindowRule()

    def deadlines(self, scheduled_at: dt.datetime) -> tuple[dt.datetime, dt.datetime]:
        deadline = self.rule.deadline_for(scheduled_at)
        backfill_deadline = self.rule.backfill_deadline_for(scheduled_at)
        return deadline, backfill_deadline

    def evaluate(self, scheduled_at: dt.datetime, now: dt.datetime) -> WindowDecision:
        deadline, backfill_deadline = self.deadlines(scheduled_at)

        if now < scheduled_at:
            return WindowDecision(
                phase=WindowPhase.NOT_DUE, now=now,
                scheduled_at=scheduled_at, deadline=deadline,
                backfill_deadline=backfill_deadline,
                allow_primary=False, allow_backfill=False, required_source=None,
                reason=f"未到计划采样时刻 {scheduled_at:%Y-%m-%d %H:%M:%S}，"
                       f"任务保持 Huey 调度等待投递")

        if now <= deadline:
            return WindowDecision(
                phase=WindowPhase.WITHIN_WINDOW, now=now,
                scheduled_at=scheduled_at, deadline=deadline,
                backfill_deadline=backfill_deadline,
                allow_primary=True, allow_backfill=False,
                required_source=ReadingSource.KILN_PROBE,
                reason=f"处于正常采集窗口（至 {deadline:%H:%M:%S}），"
                       f"使用炉内读数设备主测量")

        if now <= backfill_deadline:
            return WindowDecision(
                phase=WindowPhase.BACKFILL_OPEN, now=now,
                scheduled_at=scheduled_at, deadline=deadline,
                backfill_deadline=backfill_deadline,
                allow_primary=False, allow_backfill=True,
                required_source=ReadingSource.INVENTORY_THERMOMETER,
                reason=f"已错过正常期限 {deadline:%H:%M:%S}，但在补办截止 "
                       f"{backfill_deadline:%H:%M:%S} 之前：普通任务过期，"
                       f"允许补取库存温度作为第二种测量")

        return WindowDecision(
            phase=WindowPhase.BACKFILL_CLOSED, now=now,
            scheduled_at=scheduled_at, deadline=deadline,
            backfill_deadline=backfill_deadline,
            allow_primary=False, allow_backfill=False, required_source=None,
            reason=f"已超过补办截止 {backfill_deadline:%Y-%m-%d %H:%M:%S}，"
                   f"主测量与库存温度补办均不再受理")

    def evaluate_item(self, item: PlanItem, now: dt.datetime) -> WindowDecision:
        return self.evaluate(item.scheduled_at, now)

    def require_primary_window(self, item: PlanItem, now: dt.datetime) -> WindowDecision:
        decision = self.evaluate_item(item, now)
        if not decision.allow_primary:
            raise BackfillWindowError(
                f"{item.item_id} 当前不允许主测量采集：{decision.reason}")
        return decision

    def require_backfill(self, item: PlanItem, now: dt.datetime) -> WindowDecision:
        decision = self.evaluate_item(item, now)
        if not decision.allow_backfill:
            raise BackfillWindowError(
                f"{item.item_id} 补办被规则拒绝：{decision.reason}")
        return decision
