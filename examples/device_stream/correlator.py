"""按设备号关联设备声明与测点值的有界窗口关联器。

语义约定：

* 测点可以先于设备声明到达；未匹配测点进入容量为 ``max_pending`` 的
  FIFO 等待窗口。
* 窗口已满时新到的未匹配测点会把窗口中最老的测点逐出，被逐出的测点
  永久离开等待范围，即使其设备声明之后到达也不会再被合并。
* 同一设备号的重复声明以第一次为准，后续声明只记录不覆盖。
* 流结束时仍在窗口内的测点按“缺少设备声明”上报。
"""

from collections import deque
from dataclasses import dataclass


@dataclass(frozen=True)
class Measurement:
    measurement_id: str
    device_id: str
    value: float
    ts: str
    seq: int


@dataclass(frozen=True)
class DeviceDeclaration:
    device_id: str
    model: str
    location: str
    seq: int


@dataclass(frozen=True)
class Merged:
    measurement: Measurement
    declaration: DeviceDeclaration


@dataclass(frozen=True)
class Evicted:
    measurement: Measurement
    capacity: int


@dataclass(frozen=True)
class DuplicateDeclaration:
    declaration: DeviceDeclaration
    kept: DeviceDeclaration


@dataclass(frozen=True)
class MissingDeclaration:
    measurement: Measurement


@dataclass(frozen=True)
class StreamComplete:
    merged_count: int
    declared_device_count: int
    evicted: tuple
    missing: tuple
    duplicates: tuple
    merged_by_device: dict


class DeviceCorrelator:
    """维护声明表与有界待匹配窗口，逐条消费流记录。"""

    def __init__(self, max_pending):
        if max_pending <= 0:
            raise ValueError("max_pending 必须为正整数")
        self.max_pending = max_pending
        self._declarations = {}
        self._pending = deque()
        self._evicted = []
        self._duplicates = []
        self._merged_by_device = {}
        self.merged_count = 0

    @property
    def pending_count(self):
        return len(self._pending)

    def _record_merge(self, measurement, declaration):
        self._merged_by_device.setdefault(declaration.device_id, []).append(
            measurement.measurement_id
        )
        self.merged_count += 1

    def handle_measurement(self, measurement):
        """处理一条测点，返回本次产生的事件列表。"""
        declaration = self._declarations.get(measurement.device_id)
        if declaration is not None:
            self._record_merge(measurement, declaration)
            return [Merged(measurement, declaration)]

        events = []
        if len(self._pending) >= self.max_pending:
            oldest = self._pending.popleft()
            self._evicted.append(oldest)
            events.append(Evicted(oldest, self.max_pending))
        self._pending.append(measurement)
        return events

    def handle_declaration(self, declaration):
        """处理一条设备声明，并排空该设备在窗口中的待匹配测点。"""
        existing = self._declarations.get(declaration.device_id)
        if existing is not None:
            self._duplicates.append((declaration, existing))
            return [DuplicateDeclaration(declaration, existing)]

        self._declarations[declaration.device_id] = declaration
        events = []
        remaining = deque()
        while self._pending:
            measurement = self._pending.popleft()
            if measurement.device_id == declaration.device_id:
                self._record_merge(measurement, declaration)
                events.append(Merged(measurement, declaration))
            else:
                remaining.append(measurement)
        self._pending = remaining
        return events

    def finish(self):
        """结束流：窗口中剩余测点全部判定为缺少声明。"""
        missing = tuple(MissingDeclaration(m) for m in self._pending)
        self._pending.clear()
        return StreamComplete(
            merged_count=self.merged_count,
            declared_device_count=len(self._declarations),
            evicted=tuple(self._evicted),
            missing=missing,
            duplicates=tuple(self._duplicates),
            merged_by_device={
                device_id: tuple(ids)
                for device_id, ids in self._merged_by_device.items()
            },
        )
