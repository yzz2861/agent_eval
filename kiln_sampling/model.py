"""陶瓷炉采样周期的领域模型。

三笔“采样”对应同一采样周期内的三个计划条目（例如三个窑点/三个采样时刻）。
每笔最终只保留一个权威读数：按期完成时用炉内读数设备的主测量；
超窗补办完成时用库存温度计的第二测量；尚未到期则没有读数。
"""

from __future__ import annotations

import dataclasses
import datetime as dt
import enum
import unicodedata
from typing import Any


class ReadingSource(str, enum.Enum):
    """读数来源：主测量设备与补办用的第二种测量。"""

    KILN_PROBE = "kiln_probe"
    INVENTORY_THERMOMETER = "inventory_temperature"

    @property
    def label_zh(self) -> str:
        if self is ReadingSource.KILN_PROBE:
            return "炉内读数设备"
        return "库存温度计"

    @property
    def description_zh(self) -> str:
        if self is ReadingSource.KILN_PROBE:
            return "炉温探头（正常窗口主测量）"
        return "库存温度传感器（超窗补办第二测量）"


class MeasurementKind(str, enum.Enum):
    PRIMARY = "primary"
    BACKFILL = "backfill"

    @property
    def label_zh(self) -> str:
        return "按期主测量" if self is MeasurementKind.PRIMARY else "超窗补办测量"


class ItemState(str, enum.Enum):
    """计划条目在周期状态查询中的生命周期状态。"""

    PENDING = "pending"                # 还没到计划采样时刻
    COLLECTING = "collecting"          # 普通任务已投递、正在执行
    RETRYING = "retrying"              # 瞬时故障，Huey 自动重试已排队
    COMPLETED = "completed"            # 正常窗口内主测量完成
    EXPIRED = "expired"                # 普通任务超过期限，被 Huey 判过期
    BACKFILLED = "backfilled"          # 超窗补办完成，采用库存温度
    MISSED = "missed"                  # 补办窗口也关闭，彻底错过
    REJECTED = "rejected"              # 补办请求被显式规则拒绝


STATE_LABEL_ZH = {
    ItemState.PENDING: "未到期",
    ItemState.COLLECTING: "采集中",
    ItemState.RETRYING: "自动重试中",
    ItemState.COMPLETED: "已完成·炉内主读数",
    ItemState.EXPIRED: "普通任务已过期",
    ItemState.BACKFILLED: "已补办·库存温度读数",
    ItemState.MISSED: "已错过·补办窗口关闭",
    ItemState.REJECTED: "补办被规则拒绝",
}


def iso(value: dt.datetime | None) -> str | None:
    return value.isoformat(sep=" ", timespec="seconds") if value else None


@dataclasses.dataclass
class Measurement:
    """一笔温度读数（主测量或补办的第二测量）。"""

    item_id: str
    cycle_id: str
    source: ReadingSource
    kind: MeasurementKind
    value_c: float
    observed_at: dt.datetime
    task_id: str | None = None
    note: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "item_id": self.item_id,
            "cycle_id": self.cycle_id,
            "source": self.source.value,
            "source_label": self.source.label_zh,
            "kind": self.kind.value,
            "kind_label": self.kind.label_zh,
            "value_c": self.value_c,
            "observed_at": iso(self.observed_at),
            "task_id": self.task_id,
            "note": self.note,
        }


@dataclasses.dataclass
class LedgerEvent:
    """台账事件：Huey 生命周期信号与领域规则事件统一留痕。"""

    at: dt.datetime
    cycle_id: str
    kind: str
    item_id: str | None = None
    detail: str = ""
    task_id: str | None = None
    extra: dict[str, Any] = dataclasses.field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "at": iso(self.at),
            "cycle_id": self.cycle_id,
            "item_id": self.item_id,
            "kind": self.kind,
            "detail": self.detail,
            "task_id": self.task_id,
            "extra": self.extra,
        }


@dataclasses.dataclass
class PlanItem:
    """采样计划中的一笔（一个窑点/一个采样时刻）。"""

    item_id: str
    label: str
    cycle_id: str
    scheduled_at: dt.datetime
    deadline: dt.datetime
    backfill_deadline: dt.datetime
    state: ItemState = ItemState.PENDING
    primary_task_id: str | None = None
    backfill_task_id: str | None = None
    attempts: int = 0
    retry_signals: int = 0
    expired_at: dt.datetime | None = None
    completed_at: dt.datetime | None = None
    backfilled_at: dt.datetime | None = None
    measurements: list[Measurement] = dataclasses.field(default_factory=list)
    events: list[LedgerEvent] = dataclasses.field(default_factory=list)

    def authoritative_measurement(self) -> Measurement | None:
        """该笔最终用于上报的读数：优先按期主测量，否则取补办测量。"""
        for measurement in self.measurements:
            if measurement.kind is MeasurementKind.PRIMARY:
                return measurement
        for measurement in self.measurements:
            if measurement.kind is MeasurementKind.BACKFILL:
                return measurement
        return None


@dataclasses.dataclass
class ItemStatus:
    """单笔采样的状态查询快照。"""

    item_id: str
    label: str
    state: str
    state_label: str
    phase: str
    phase_reason: str
    scheduled_at: str | None
    deadline: str | None
    backfill_deadline: str | None
    primary_task_id: str | None
    backfill_task_id: str | None
    attempts: int
    retry_signals: int
    primary_location: str | None
    backfill_location: str | None
    reading: dict[str, Any] | None
    measurements: list[dict[str, Any]]
    events: list[dict[str, Any]]

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


def _display_width(text: str) -> int:
    return sum(2 if unicodedata.east_asian_width(ch) in ("W", "F") else 1
               for ch in text)


def _pad(text: str, width: int) -> str:
    return text + " " * max(0, width - _display_width(text))


@dataclasses.dataclass
class CycleStatus:
    """一个采样周期的状态查询结果：三笔计划各自的状态与读数。"""

    cycle_id: str
    queried_at: dt.datetime
    items: list[ItemStatus]
    counts: dict[str, int]
    huey: dict[str, Any]

    def reading_rows(self) -> list[dict[str, Any]]:
        """逐笔说明“用什么读数”的结构化结果。"""
        rows = []
        for item in self.items:
            reading = item.reading
            rows.append({
                "item_id": item.item_id,
                "label": item.label,
                "state": item.state,
                "state_label": item.state_label,
                "reading_source": reading["source"] if reading else None,
                "reading_source_label": reading["source_label"] if reading else "无读数",
                "measurement_kind": reading["kind"] if reading else None,
                "value_c": reading["value_c"] if reading else None,
                "observed_at": reading["observed_at"] if reading else None,
                "primary_task_id": item.primary_task_id,
                "backfill_task_id": item.backfill_task_id,
            })
        return rows

    def render_reading_table(self) -> str:
        """渲染三笔读数对照表，直接回答“三笔各用什么读数”。"""
        headers = ["笔号", "采样点", "周期状态", "读数来源", "温度(℃)", "测量类型/时刻"]
        rows: list[list[str]] = []
        for row in self.reading_rows():
            if row["value_c"] is None:
                value = "—"
                kind_time = "尚未采集"
                source = "—"
            else:
                value = f"{row['value_c']:.1f}"
                source = f"{row['reading_source_label']}({row['reading_source']})"
                kind_label = ("主测量" if row["measurement_kind"] == "primary"
                              else "补办第二测量")
                kind_time = f"{kind_label} @{row['observed_at'][11:]}"
            rows.append([
                row["item_id"],
                row["label"],
                row["state_label"],
                source,
                value,
                kind_time,
            ])
        widths = [max(_display_width(headers[i]),
                      max(_display_width(r[i]) for r in rows))
                  for i in range(len(headers))]
        line = "  ".join("─" * widths[i] for i in range(len(headers)))
        head = "  ".join(_pad(headers[i], widths[i]) for i in range(len(headers)))
        body = ["  ".join(_pad(cell, widths[i]) for i, cell in enumerate(row))
                for row in rows]
        title = (f"采样周期 {self.cycle_id} 状态查询 "
                 f"@ {iso(self.queried_at)}")
        return "\n".join([title, line, head, line, *body, line])

    def to_dict(self) -> dict[str, Any]:
        return {
            "cycle_id": self.cycle_id,
            "queried_at": iso(self.queried_at),
            "counts": self.counts,
            "huey": self.huey,
            "reading_rows": self.reading_rows(),
            "items": [item.to_dict() for item in self.items],
        }
