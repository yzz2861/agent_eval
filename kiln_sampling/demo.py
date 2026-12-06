"""命令行演示：运行三笔周期场景并打印“三笔各用什么读数”。

用法：

.. code-block:: bash

    .venv/bin/python -m kiln_sampling.demo
"""

from __future__ import annotations

import json
import logging

from kiln_sampling.scenario import build_scenario
from kiln_sampling.scenario import run_timeline


def main() -> int:
    logging.basicConfig(level=logging.WARNING)
    scenario = build_scenario()
    status = run_timeline(scenario)

    print("陶瓷炉采样计划 × Huey：超窗补办规则与状态查询演示")
    print("=" * 78)
    print(status.render_reading_table())
    print()

    k02 = scenario.service.get_item("K-02")
    print("K-02（错过期限的一笔）Huey/规则事件链：")
    for event in k02.events:
        print(f"  {event.at:%H:%M:%S}  {event.kind:<18} {event.detail}")
    print()

    print("周期计数：", json.dumps(status.counts, ensure_ascii=False))
    print("Huey 队列/调度：", json.dumps(status.huey, ensure_ascii=False, indent=2))
    print()
    print("结论：K-01 用炉内读数设备主读数 1286.4℃；"
          "K-02 普通任务过期并自动重试后，按规则补用库存温度 1196.2℃；"
          "K-03 未到 10:10 计划时刻，Huey 调度中、暂无读数。")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
