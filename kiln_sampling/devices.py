"""读数设备的确定性模拟。

- :class:`KilnProbeDevice` 是炉内读数设备（主测量源），可模拟短暂停电；
  停电时抛出 :class:`DeviceOfflineError`，作为 Huey 自动重试的瞬时故障。
- :class:`InventoryThermometer` 是库存温度传感器，始终可用，
  仅在显式超窗补办规则放行时被补办任务调用。
"""

from __future__ import annotations

import datetime as dt


class DeviceOfflineError(RuntimeError):
    """读数设备停电/离线：瞬时故障，应由 Huey 自动重试。"""


class _ScriptedDevice:
    def __init__(self, readings: dict[str, float] | None = None,
                 source_name: str = "device"):
        self._readings = dict(readings or {})
        self.source_name = source_name
        self.read_calls: list[tuple[str, dt.datetime | None, bool]] = []

    def script(self, item_id: str, value_c: float) -> None:
        self._readings[item_id] = float(value_c)

    def _value(self, item_id: str) -> float:
        if item_id not in self._readings:
            raise KeyError(f"{self.source_name} 没有 {item_id} 的脚本读数")
        return float(self._readings[item_id])


class KilnProbeDevice(_ScriptedDevice):
    """炉内温度读数设备（主测量）。"""

    def __init__(self, readings: dict[str, float] | None = None, online: bool = True):
        super().__init__(readings, source_name="kiln-probe")
        self.online = online

    def power_outage(self) -> None:
        self.online = False

    def restore_power(self) -> None:
        self.online = True

    def read(self, item_id: str, at: dt.datetime | None = None) -> float:
        self.read_calls.append((item_id, at, self.online))
        if not self.online:
            raise DeviceOfflineError(
                f"炉温读数设备短暂停电，{item_id} 主读数无法采集")
        return self._value(item_id)


class InventoryThermometer(_ScriptedDevice):
    """库存温度传感器（超窗补办的第二种测量源）。"""

    def read(self, item_id: str, at: dt.datetime | None = None) -> float:
        self.read_calls.append((item_id, at, True))
        return self._value(item_id)


__all__ = ["DeviceOfflineError", "InventoryThermometer", "KilnProbeDevice"]
