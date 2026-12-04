"""异步分段输入演示：声明迟到 与 等待窗口满。"""

import asyncio
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / "src"
for path in (str(ROOT), str(SRC)):
    if path not in sys.path:
        sys.path.insert(0, path)

from examples.device_stream.report import render_event, render_summary
from examples.device_stream.streaming import iter_chunks, process_stream


LATE_DECLARATION_PAYLOAD = {
    "records": [
        {"type": "measurement", "measurement_id": "m-1", "device_id": "D1",
         "value": 21.5, "ts": "10:00:01"},
        {"type": "measurement", "measurement_id": "m-2", "device_id": "D2",
         "value": 18.0, "ts": "10:00:02"},
        {"type": "device_declaration", "device_id": "D1",
         "model": "TH-100", "location": "1 号厂房"},
        {"type": "device_declaration", "device_id": "D1",
         "model": "TH-100", "location": "1 号厂房"},
    ]
}

WINDOW_FULL_PAYLOAD = {
    "records": [
        {"type": "measurement", "measurement_id": "m-1", "device_id": "D1",
         "value": 1.0, "ts": "10:00:01"},
        {"type": "measurement", "measurement_id": "m-2", "device_id": "D2",
         "value": 2.0, "ts": "10:00:02"},
        {"type": "measurement", "measurement_id": "m-3", "device_id": "D3",
         "value": 3.0, "ts": "10:00:03"},
        {"type": "measurement", "measurement_id": "m-4", "device_id": "D1",
         "value": 4.0, "ts": "10:00:04"},
        {"type": "device_declaration", "device_id": "D1",
         "model": "TH-100", "location": "1 号厂房"},
        {"type": "device_declaration", "device_id": "D2",
         "model": "TH-200", "location": "2 号厂房"},
    ]
}


async def run_scenario(name, payload, max_pending, chunk_size):
    raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    print(f"===== 场景：{name}（窗口容量 {max_pending}，每段 {chunk_size} 字节）=====")
    events, summary = await process_stream(
        iter_chunks(raw, chunk_size=chunk_size, delay=0),
        max_pending=max_pending,
    )
    for event in events:
        print(render_event(event))
    print(render_summary(summary))
    print()
    return events, summary


async def main():
    await run_scenario("声明迟到 + 重复声明", LATE_DECLARATION_PAYLOAD, 4, 16)
    await run_scenario("等待窗口满 + FIFO 逐出", WINDOW_FULL_PAYLOAD, 2, 16)


if __name__ == "__main__":
    asyncio.run(main())
