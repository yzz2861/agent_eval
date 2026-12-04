# 园区设备声明/测点流式关联

设备校准信息（声明）和测点值混在同一个 JSON 流的 `records` 数组中，测点
允许先于设备声明到达。本示例用 `ijson.items_async` 逐条取出记录，按
设备号关联，并给未匹配项明确的容量与逐出语义。

## 语义

- 未匹配测点进入 FIFO 等待窗口，容量由 `max_pending` 显式指定。
- 窗口已满时，新到的未匹配测点把最老的测点逐出；被逐出者永久离开可
  继续等待的范围，之后到达的同设备声明也不会再合并它。
- 声明到达时排空该设备在窗口中的测点，逐条产出 `Merged` 事件。
- 重复声明以第一次为准，后续声明产出 `DuplicateDeclaration` 且不覆盖。
- 流结束时窗口中剩余测点产出 `MissingDeclaration`，汇总为 `StreamComplete`。

## 文件

- `correlator.py`：纯关联逻辑，不依赖 ijson，可独立单测。
- `streaming.py`：`ijson.from_iter` + `items_async` 的异步分段解析与分发。
- `report.py`：事件与结束报告的中文渲染。
- `demo.py`：声明迟到、窗口满两个场景的可运行演示。

## 运行

```sh
PYTHONPATH=src .venv/bin/python examples/device_stream/demo.py
```

输出中 `[已合并]` 指出哪个测点已被合并到哪台设备，`[超出等待范围]`
指出哪个测点因窗口容量被逐出，结束区块分别统计缺失声明、重复声明、
逐出与完成数量。
