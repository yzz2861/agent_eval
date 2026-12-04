"""用 ijson 异步接口逐条消费混合 JSON 流。

输入是一个顶层对象，records 数组中混放两类记录：

* type=device_declaration：设备声明
* type=measurement：测点值

数据按任意小的字节分段喂给解析器，用来模拟声明迟到和窗口被打满。
"""

import asyncio

import ijson

from .correlator import DeviceDeclaration, DeviceCorrelator, Measurement


async def iter_chunks(payload, chunk_size, delay=0):
    """把完整 JSON 字节串切成模拟异步到达的字节段。"""
    for offset in range(0, len(payload), chunk_size):
        if delay:
            await asyncio.sleep(delay)
        yield payload[offset : offset + chunk_size]


def _build_measurement(raw, seq):
    return Measurement(
        measurement_id=raw["measurement_id"],
        device_id=raw["device_id"],
        value=raw["value"],
        ts=raw["ts"],
        seq=seq,
    )


def _build_declaration(raw, seq):
    return DeviceDeclaration(
        device_id=raw["device_id"],
        model=raw["model"],
        location=raw["location"],
        seq=seq,
    )


def _dispatch(correlator, raw, seq):
    record_type = raw.get("type")
    if record_type == "measurement":
        return correlator.handle_measurement(_build_measurement(raw, seq))
    if record_type == "device_declaration":
        return correlator.handle_declaration(_build_declaration(raw, seq))
    raise ValueError(f"seq={seq} 出现未知记录类型: {record_type!r}")


async def process_stream(chunks, max_pending):
    """逐段解析并逐条关联，返回 (事件列表, 结束报告)。"""
    correlator = DeviceCorrelator(max_pending=max_pending)
    reader = ijson.from_iter(chunks)
    events = []
    seq = 0
    async for raw in ijson.items_async(reader, "records.item"):
        events.extend(_dispatch(correlator, raw, seq))
        seq += 1
    return events, correlator.finish()
