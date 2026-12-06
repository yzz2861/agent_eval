"""确定性场景：同一个陶瓷炉采样周期内的三笔计划。

虚拟时间线（2026-12-07，naive local）：

=======  ======  ========  ======================  ============================
笔号     采样点  计划时刻   正常期限(+10min)        补办截止(期限+20min)
=======  ======  ========  ======================  ============================
K-01     窑头一号 09:30     09:40                   10:00
K-02     窑中二号 09:45     09:55（停电错过）       10:15
K-03     窑尾三号 10:10     10:20（查询时未到期）   10:40
=======  ======  ========  ======================  ============================

推进过程中让 Huey 的重试、过期与补办都真实经过 Huey 的任务/信号路径，
测试与 ``python -m kiln_sampling.demo`` 共用同一条时间线。
"""

from __future__ import annotations

import dataclasses
import datetime as dt

from kiln_sampling.clock import FakeClock
from kiln_sampling.devices import InventoryThermometer
from kiln_sampling.devices import KilnProbeDevice
from kiln_sampling.model import CycleStatus
from kiln_sampling.runner import VirtualConsumer
from kiln_sampling.service import KilnSamplingService

CYCLE_ID = "kiln-cycle-20261207-am"

T_0930 = dt.datetime(2026, 12, 7, 9, 30, 0)
T_0945 = dt.datetime(2026, 12, 7, 9, 45, 0)
T_0947 = dt.datetime(2026, 12, 7, 9, 47, 0)
T_0956 = dt.datetime(2026, 12, 7, 9, 56, 0)
T_0958 = dt.datetime(2026, 12, 7, 9, 58, 0)
T_1000 = dt.datetime(2026, 12, 7, 10, 0, 0)
T_1010 = dt.datetime(2026, 12, 7, 10, 10, 0)

# 脚本化读数：K-01 按期采到炉温；K-02 主设备停电（1302.7 永远不会被读到）；
# K-02 补办时读到库存温度；K-03 尚未到期。
PROBE_READINGS = {
    "K-01": 1286.4,
    "K-02": 1302.7,
    "K-03": 1290.1,
}
INVENTORY_READINGS = {
    "K-01": 1188.0,
    "K-02": 1196.2,
    "K-03": 1190.5,
}

PLAN_SPECS = [
    ("K-01", "窑头一号", T_0930),
    ("K-02", "窑中二号", T_0945),
    ("K-03", "窑尾三号", T_1010),
]

BACKFILL_REASON_K02 = (
    "读数设备短暂停电，K-02 的 09:45 采样错过 09:55 正常期限；"
    "设备恢复后普通任务已被 Huey 判过期，按显式超窗补办规则补取库存温度")


@dataclasses.dataclass
class CycleScenario:
    service: KilnSamplingService
    consumer: VirtualConsumer
    clock: FakeClock
    probe: KilnProbeDevice
    inventory: InventoryThermometer


def build_scenario() -> CycleScenario:
    """构建三笔周期场景（不启动任何真实线程/网络）。"""
    clock = FakeClock(T_0930)
    probe = KilnProbeDevice(readings=dict(PROBE_READINGS), online=True)
    inventory = InventoryThermometer(readings=dict(INVENTORY_READINGS))
    service = KilnSamplingService(
        cycle_id=CYCLE_ID,
        clock=clock,
        probe=probe,
        inventory=inventory,
        primary_retries=2,
        primary_retry_delay=90.0)
    for item_id, label, scheduled_at in PLAN_SPECS:
        service.add_plan_item(item_id, label, scheduled_at)
    consumer = VirtualConsumer(service.huey, clock)
    return CycleScenario(service=service, consumer=consumer, clock=clock,
                         probe=probe, inventory=inventory)


def run_timeline(scenario: CycleScenario) -> CycleStatus:
    """按虚拟时间线跑完整个周期，返回 10:00 的周期状态快照。"""
    service = scenario.service
    consumer = scenario.consumer
    clock = scenario.clock

    # 1) 把三笔计划写入 Huey：K-01 eta=09:30、K-02 eta=09:45、K-03 eta=10:10，
    #    普通任务 expires 分别为 09:40 / 09:55 / 10:20。
    service.publish()

    # 2) 09:30 消费第一波：K-01 在窗口内读到炉内主读数；
    #    K-02/K-03 因 eta 未到被 Huey 转入调度。
    clock.set(T_0930)
    consumer.pump(T_0930)

    # 3) 读数设备短暂停电（约 09:44–09:49），覆盖 K-02 的前两次投递。
    scenario.probe.power_outage()

    # 4) 09:45 K-02 首次投递：设备离线 → Huey 自动重试（剩余 2→1）。
    clock.set(T_0945)
    consumer.pump(T_0945)

    # 5) 09:47 第二次投递仍停电 → 再次自动重试（剩余 1→0）。
    clock.set(T_0947)
    consumer.pump(T_0947)

    # 设备在 09:49 左右恢复供电，但 K-02 的下一次重试投递排在虚拟 09:56。
    scenario.probe.restore_power()

    # 6) 09:56 第三次投递：已过 09:55 期限，Huey 直接发 expired，任务体不执行。
    clock.set(T_0956)
    consumer.pump(T_0956)

    # 7) 09:58 仍在补办窗口（截止 10:15）：规则放行，补办任务读取库存温度。
    clock.set(T_0958)
    service.request_backfill("K-02", reason=BACKFILL_REASON_K02)
    consumer.pump_ready(T_0958)

    # 8) 10:00 状态查询：K-01 已完成、K-02 已补办、K-03 尚未到期。
    clock.set(T_1000)
    return service.query(T_1000)
