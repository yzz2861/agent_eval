"""把关联事件与结束报告渲染成业务可读的中文文案。"""

from .correlator import (
    DuplicateDeclaration,
    Evicted,
    Merged,
    MissingDeclaration,
    StreamComplete,
)


def render_event(event):
    if isinstance(event, Merged):
        measurement = event.measurement
        return (
            f"[已合并] 测点 {measurement.measurement_id} 已关联设备 "
            f"{measurement.device_id}（{event.declaration.location}），"
            f"值={measurement.value} @ {measurement.ts}"
        )
    if isinstance(event, Evicted):
        measurement = event.measurement
        return (
            f"[超出等待范围] 测点 {measurement.measurement_id}（设备 "
            f"{measurement.device_id}）因等待窗口已满（容量 {event.capacity}）"
            f"被 FIFO 逐出，之后到达的声明也无法再合并"
        )
    if isinstance(event, DuplicateDeclaration):
        declaration = event.declaration
        return (
            f"[重复声明] 设备 {declaration.device_id} 在 seq={declaration.seq} "
            f"重复声明，保留 seq={event.kept.seq} 的首次声明"
        )
    if isinstance(event, MissingDeclaration):
        measurement = event.measurement
        return (
            f"[缺失声明] 流结束时测点 {measurement.measurement_id}（设备 "
            f"{measurement.device_id}）仍未等到设备声明"
        )
    raise TypeError(f"未知事件类型: {type(event).__name__}")


def render_summary(summary):
    if not isinstance(summary, StreamComplete):
        raise TypeError("summary 必须是 StreamComplete")
    lines = [
        "[结束] 流处理完成：",
        f"  - 已合并测点数: {summary.merged_count}",
        f"  - 已声明设备数: {summary.declared_device_count}",
        f"  - 重复声明数: {len(summary.duplicates)}",
        f"  - 逐出测点数: {len(summary.evicted)}",
        f"  - 缺失声明测点数: {len(summary.missing)}",
    ]
    for device_id, ids in sorted(summary.merged_by_device.items()):
        lines.append(f"  - 设备 {device_id} 合并: {', '.join(ids)}")
    return "\n".join(lines)
