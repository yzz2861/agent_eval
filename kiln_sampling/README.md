# 陶瓷炉采样 × Huey：超窗补办规则与状态查询

本包在 Huey 任务队列之上实现题目场景：陶瓷炉把一个采样周期的三笔采样计划
写入 Huey 等待投递；读数设备短暂停电导致 K-02 错过正常期限，但仍可在显式
补办窗口内补取库存温度，作为第二种测量。普通任务过期、Huey 自动重试、
超窗补办三条路径在同一个 Huey 实例与同一个周期内同时存在。

## 时间线与三笔读数

虚拟时钟固定在 2026-12-07，查询时刻为 10:00：

| 笔号 | 采样点 | 计划时刻 | 正常期限 | 补办截止 | 最终读数 |
| --- | --- | --- | --- | --- | --- |
| K-01 | 窑头一号 | 09:30 | 09:40 | 10:00 | 炉内读数设备 kiln_probe = 1286.4℃（主测量，按期完成） |
| K-02 | 窑中二号 | 09:45 | 09:55 | 10:15 | 库存温度计 inventory_temperature = 1196.2℃（超窗补办） |
| K-03 | 窑尾三号 | 10:10 | 10:20 | 10:40 | 未到期，Huey 调度中，暂无读数 |

K-02 的完整路径：09:45 首次投递遇停电（DeviceOfflineError）→ Huey 自动
重试；09:47 第二次投递仍失败 → 再次重试；09:56 重试投递越过 09:55 期限，
Huey 发出 expired 信号且不执行任务体；09:58 补办规则判定仍在
(09:55, 10:15] 区间，独立补办任务读取库存温度并记为 backfill 测量。

## 显式超窗补办规则

规则是纯函数，见 kiln_sampling/policy.py 的 SamplingWindowPolicy：

- now < scheduled_at：NOT_DUE，任务保持 Huey eta 调度，不采集；
- scheduled_at <= now <= deadline：WITHIN_WINDOW，只允许 kiln_probe 主测量，
  Huey 普通任务以 expires=deadline 投递，超期由 Huey 拦截；
- deadline < now <= backfill_deadline：BACKFILL_OPEN，普通任务禁止再执行，
  只允许补办任务读取 inventory_temperature，测量类型记为 backfill；
- now > backfill_deadline：BACKFILL_CLOSED，补办也被拒绝（状态 rejected）。

规则在两处强制执行：服务入口 request_backfill 先判定再入队；补办任务体
执行时用当时时钟再判定一次，防止时间推进后绕过规则。

## 状态查询

KilnSamplingService.query(now) 返回 CycleStatus：

- 每笔的生命周期状态（pending / collecting / retrying / completed /
  expired / backfilled / rejected）；
- 当前窗口判定 phase 与中文理由；
- 两个 Huey 任务 id、尝试次数、重试信号数、在队列/调度中的位置；
- 权威读数 reading（来源 source、类型 kind、温度、观测时刻）与全部测量；
- Huey 侧 pending_count / scheduled_count / result_count 与调度 eta；
- reading_rows() 给出结构化的「三笔各用什么读数」，
  render_reading_table() 渲染对照表，to_dict() 可 JSON 序列化。

Huey 生命周期信号（enqueued / executing / error / retrying / scheduled /
expired / complete）被统一转入台账事件流，可审计每笔的重试与过期过程。

## 目录

- clock.py：Clock 协议与 FakeClock 确定性时钟；
- model.py：ReadingSource / MeasurementKind / ItemState / PlanItem /
  Measurement / CycleStatus 等模型与对照表渲染；
- policy.py：WindowRule / WindowDecision / SamplingWindowPolicy 显式规则；
- devices.py：KilnProbeDevice（可模拟停电）与 InventoryThermometer；
- ledger.py：SampleLedger 台账与周期状态快照；
- runner.py：VirtualConsumer（按受控时间戳复刻 Consumer 的
  read_schedule→enqueue 与 dequeue→execute）和 VirtualClockHuey；
- service.py：KilnSamplingService，组装 MemoryHuey、注册两类任务、
  连接信号、发布计划、发起补办与查询；
- scenario.py：三笔周期的固定时间线与编排；
- demo.py：命令行演示；
- tests/：policy 边界测试与周期验收测试（unittest）。

## 运行

在仓库根目录使用自带虚拟环境：

    .venv/bin/python -m kiln_sampling.demo

运行本包测试（14 个用例）：

    .venv/bin/python -m unittest discover -s kiln_sampling/tests -p 'test_*.py' -v

也可以通过 Huey 自带运行器运行接入用例：

    .venv/bin/python runtests.py kiln_sampling -v

## 设计说明

测试不启动真实 Consumer 线程、不依赖网络与睡眠：VirtualConsumer 用
显式 timestamp 调用 huey.execute，与 Huey 自身测试
（huey/tests/base.py 的 execute_next(timestamp=...)）同一测试手法；
VirtualClockHuey 让重试 eta 也使用 FakeClock，保证整条时间线确定可复现。
生产部署时把 MemoryHuey 换成 RedisHuey / SqliteHuey 等持久后端、
把 FakeClock 换成 SystemClock 即可，领域规则与状态查询代码无需改动。
