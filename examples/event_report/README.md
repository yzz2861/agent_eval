# Huey 课程导出事件装配与报告工具

课程导出故障时，值班拿到的是 api 节点和多个消费者（worker）导出的**文本信号事件**。huey.event_report 把这些来自多个来源、可能部分乱序的记录装配成按任务聚合的执行时间线，并输出一张 triage 表，直接回答两个高频问题：

- 哪条任务**还能自动重试**（状态 retry_pending）；
- 哪条任务**已经没后续**（已完成、重试耗尽、撤销、过期、取消、中断）。

工具还会标出每条任务**欠了哪项起始/终止信号**（enqueued、executing、complete 等）。对于“某条信号故意不记录、业务照常完成”的任务，报告判为 completed_gap（业务结果 success 并点名欠的信号），**不会**把它判成失败。

纯 Python 标准库实现，不依赖 redis/peewee，Python 3.8+。

## 快速使用

    # 对随附夹具目录（api-node + 3 个消费者，共 4 个文本文件）出完整报告
    .venv/bin/python -m huey.event_report examples/event_report/events

    # 只要对齐表格 / JSON / CSV
    .venv/bin/python -m huey.event_report examples/event_report/events -f table
    .venv/bin/python -m huey.event_report examples/event_report/events -f json -o report.json
    .venv/bin/python -m huey.event_report examples/event_report/events -f csv

    # 单个文件，或从标准输入读取
    .venv/bin/python -m huey.event_report examples/event_report/events/consumer-a.log
    cat events.log | .venv/bin/python -m huey.event_report

    # 加 -v 输出每个任务的重排后时间线；--sort time|id 改变排序
    .venv/bin/python -m huey.event_report examples/event_report/events -v --sort time

以可编辑方式安装 huey 后，还会注册命令 huey-event-report。

## 事件行格式

规范格式为一行一个 key=value 记录（含空格的值用双引号包裹），时间戳放在行首：

    2026-12-03T09:00:00.123456+00:00 consumer=consumer-a queue=course_export
        task_id=export-course-physics-002 task=course_export.jobs.export_physics
        signal=executing attempt=2 retries=1

识别的字段别名包括：ts/timestamp/time、consumer/source/worker/node、queue/queue_name/channel、task_id/id/tid/job_id、task/task_name、signal/event/type、attempt/try、retries/retry、error/exception/reason。

解析器同时兼容：

- JSON Lines（每行一个 JSON 对象，键名同上）；
- key: value 形式；
- ISO-8601（Z 或时区偏移）、YYYY-MM-DD HH:MM:SS（含逗号毫秒）、epoch 秒/毫秒；
- Huey 原生日志行，例如 course_export.jobs.export_art: export-course-art-007 executed in 0.041s（推断为 complete 佐证）。

空行、# 注释和无法识别的噪声行计入“未识别行”，不会中断装配。

## 判定口径

表格列为：任务ID / 队列来源 / 消费者 / 尝试 / 末次信号 / 判定 / 自动重试 / 欠记录信号 / 说明。

| status | 中文判定 | 可自动重试 | 已无后续 | 说明 |
| --- | --- | --- | --- | --- |
| completed | 已完成 | 否 | 是 | 观察到显式 complete，业务成功 |
| completed_gap | 已完成·欠信号 | 否 | 是 | 业务成功但缺起始/终止/重试记录，表中点名欠项；不是失败 |
| retry_pending | 待自动重试 | 是 | 否 | 末次失败后出现 retrying，或重试已 enqueued/scheduled 等待执行 |
| failed_exhausted | 失败终态·无后续 | 否 | 是 | 末次 error/timeout 后没有 retrying（Huey 语义即重试额度用尽） |
| terminated | 已终止·无后续 | 否 | 是 | revoked/expired/canceled/interrupted/locked/不重试的 rate-limited |
| terminal_missing | 缺终止信号·待确认 | 否 | 否 | 有 executing 但没有本次尝试结束记录；可能仍在跑或信号丢失，不判失败 |
| queued | 排队待执行 | 否 | 否 | 只有 enqueued/初始 scheduled，尚未观察到执行 |
| unknown | 无法判定 | 否 | 否 | 无法关联任务 ID 或末次信号未知 |

装配按时间戳排序（同时间戳按解析序号），并用状态机重建 executing → 结束信号 → retrying → 重新 enqueued 的重试链；因此文件内行序被打乱也能恢复。检测到逆序时会在“装配提示”中给出任务和逆序对数。

## 随附夹具与场景矩阵

events/ 下的 4 个文件由 build_fixtures.py 驱动真实的 huey.api.MemoryHuey 信号生成（确定性时钟 + 固定随机种子洗牌，可重复生成）：

    .venv/bin/python examples/event_report/build_fixtures.py
    bash examples/event_report/run_demo.sh

| 任务 ID | 构造的真实信号场景 | 尝试次数 | 报告判定 | 标出的欠项 |
| --- | --- | --- | --- | --- |
| export-course-math-001 | 一次导出成功 | 1 | 已完成 | — |
| export-course-physics-002 | 两次 503 后第三次成功，重试落在 consumer-a/b/c | 3 | 已完成（乱序已重排） | — |
| export-course-chemistry-003 | retries=2，三次执行全部失败，末次 retries=0 无 retrying | 3 | 失败终态·无后续 | — |
| export-course-biology-004 | 首次失败后按 300s 延迟调度重试，快照停在 scheduled | 1 | 待自动重试 | — |
| export-course-history-005 | 运行前 revoke_once，只发 revoked | 0 | 已终止·无后续 | — |
| export-course-geography-006 | 业务成功；api 节点的 enqueued 行故意不记录 | 1 | 已完成·欠信号 | enqueued[起始] |
| export-course-art-007 | 业务成功；结构化 complete 故意不记录，只剩消费者 executed in 0.041s 日志 | 1 | 已完成·欠信号 | complete[终止]（日志佐证完成） |
| export-course-music-008 | 只有 enqueued + executing，终止信号缺失 | 1 | 缺终止信号·待确认 | complete/error[终止] |
| export-course-english-009 | 一次失败后成功，所属文件被洗牌 | 2 | 已完成（乱序已重排） | — |

对 events/ 出报告的汇总为：任务 9 个；待自动重试 1；缺终止待确认 1；失败终态 1；已终止 1；已完成 3；已完成·欠信号 2；可自动重试 1、已无后续 7、欠信号 3 项、4 个任务存在乱序重排。

## 从真实 Huey 信号录制文本事件

TextEventRecorder 直接挂到 Huey 的信号总线上，按上面的规范格式逐行落盘：

    from huey.event_report import TextEventRecorder

    recorder = TextEventRecorder(path="course-export-events.log",
                                 consumer="consumer-a", queue="course_export")
    recorder.connect(huey)   # 等价于 huey.signal()(recorder.handle)
    # 之后正常 enqueue / 启动 huey_consumer；信号会被写成文本行
    recorder.close()

多个消费者/进程各写各的日志（每行自带 consumer= 与 queue=），值班时把多个文件或整个目录传给工具即可合并关联。examples/event_report/build_fixtures.py 就是用真实信号 + 该格式产出夹具的完整示例。

## Python API

    from huey.event_report import load_paths, render_text, render_json, render_csv

    report = load_paths(["examples/event_report/events"])  # 文件或目录均可
    print(render_text(report))                             # 中文完整报告

    retryable = [t for t in report.tasks if t.will_auto_retry]
    dead = [t for t in report.tasks if t.no_followup
            and t.status in ("failed_exhausted", "terminated")]
    gap = report.get("export-course-geography-006")
    print(gap.status, gap.business_outcome, gap.missing_tokens())

    open("report.json", "w", encoding="utf-8").write(render_json(report))
    open("report.csv", "w", encoding="utf-8").write(render_csv(report))

huey.contrib.event_report 提供同样的再导出命名空间。

## 测试

    .venv/bin/python runtests.py event_report

覆盖解析器各格式、乱序重排、全部判定状态、两条“故意不记录信号”的特殊任务、真实 Huey 信号录制往返以及 CLI（text/table/json/csv/stdin/错误路径）。
