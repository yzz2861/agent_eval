"""陶瓷炉采样计划 × Huey：超窗补办规则与周期状态查询。

本包在 Huey 任务队列之上实现一个可确定性测试的陶瓷炉采样场景：

- 普通采样任务按计划时刻 ``eta`` 投递、以正常期限 ``expires`` 约束，
  超期由 Huey 判定为 ``expired``；
- 读数设备停电等瞬时故障通过 Huey 的 ``retries`` / ``retry_delay`` 自动重试；
- 错过正常期限但仍在显式补办窗口内时，由独立的补办任务补取
  ``inventory_temperature``（库存温度）作为第二种测量；
- :class:`~kiln_sampling.service.KilnSamplingService` 提供同一周期内
  三笔采样的状态查询，明确每笔最终采用的读数来源。
"""

from kiln_sampling.clock import Clock
from kiln_sampling.clock import FakeClock
from kiln_sampling.clock import SystemClock
from kiln_sampling.devices import DeviceOfflineError
from kiln_sampling.devices import InventoryThermometer
from kiln_sampling.devices import KilnProbeDevice
from kiln_sampling.ledger import SampleLedger
from kiln_sampling.model import CycleStatus
from kiln_sampling.model import ItemState
from kiln_sampling.model import ItemStatus
from kiln_sampling.model import Measurement
from kiln_sampling.model import MeasurementKind
from kiln_sampling.model import PlanItem
from kiln_sampling.model import ReadingSource
from kiln_sampling.policy import BackfillWindowError
from kiln_sampling.policy import SamplingWindowPolicy
from kiln_sampling.policy import WindowDecision
from kiln_sampling.policy import WindowPhase
from kiln_sampling.policy import WindowRule
from kiln_sampling.runner import VirtualConsumer
from kiln_sampling.service import KilnSamplingService

__all__ = [
    "BackfillWindowError",
    "Clock",
    "CycleStatus",
    "DeviceOfflineError",
    "FakeClock",
    "InventoryThermometer",
    "ItemState",
    "ItemStatus",
    "KilnProbeDevice",
    "KilnSamplingService",
    "Measurement",
    "MeasurementKind",
    "PlanItem",
    "ReadingSource",
    "SampleLedger",
    "SamplingWindowPolicy",
    "SystemClock",
    "VirtualConsumer",
    "WindowDecision",
    "WindowPhase",
    "WindowRule",
]
