# specimen_pipeline — 标本批次三阶段的阶段文件记录与复用

在 Huey 之上实现的标本批次管道，包含三步：

1. transcode（原图转码）：读取 raw/ 原图，写出转码产物 .tx1 与
   artifacts/transcode/original_index.json（原图索引）。
2. sample_recognize（抽样识别）：按抽样配置（sample_rate / seed）
   确定性抽样并识别，写出 selected.json 与 recognitions.json。
3. color_index（按颜色索引）：按颜色桶聚合识别结果并关联原图索引，
   写出 color_index.json。

## 解决的问题

管道在第二步后被机器重启，整条重跑会重新执行第一步并覆盖第一步生成的
原图索引。本包为每个阶段增加**可选的阶段文件记录**：记录把该阶段的
执行绑定到（a）输入摘要和（b）输出有效性；重新投递时编排器只选择
“输入摘要仍一致且输出校验通过”的合格阶段直接复用，其余阶段才重算。

## 阶段记录如何绑定

每条 StageRecord（JSON 文件）包含：

- run_id：本次投递的业务执行 ID；task_id：真正执行该阶段的 Huey
  任务 UUID（由 Huey 的 context 任务注入）；delivery_task_id：投递
  编排对应的 Huey 任务 ID。
- 谱系链：parent_run_id / parent_delivery_task_id（投递级），以及
  重算时新记录上的 previous_run_id / previous_task_id（阶段级）。
- input_summary：对 input_detail 的 SHA-256。input_detail 含批次、
  阶段名、全部输入文件的 path/size/sha256 指纹、上游阶段输出摘要、
  以及该阶段生效配置的规范化 JSON。
- output_digest 与 output_files：输出文件清单（相对批次目录的路径、
  大小、SHA-256）；output_valid 与 validation：提交时的清单校验和
  阶段语义校验结果。

重新投递时对每个阶段依次判定（evaluate_stage_decision）：

- 无记录 → compute / no_record；
- input_summary 不一致 → compute / input_changed，并给出组件级差异
  （配置项、上游摘要、输入文件增删改）；
- 输出文件缺失/大小或 SHA-256 不符 → compute / output_invalid；
- 阶段语义校验（如抽样结果与配置一致、颜色桶可由识别结果复算）失败
  → compute / output_invalid；
- 全部通过 → reuse / qualified，直接沿用记录里的 run/task ID，不再
  入队该阶段任务，因此不会重写其产物（包括原图索引）。

关键边界：抽样配置只进入 sample_recognize 的输入摘要，不进入
transcode 的摘要；而 color_index 的摘要包含前两阶段输出摘要。因此
修改一次抽样配置后：第一步仍真实复用，第二步真实重算，第三步因上游
输出摘要变化而连带重算。

## 文件布局

~~~
<workdir>/
  batch/                         # 批次工作目录（输入与产物）
    raw/IMG-0001.raw ...
    artifacts/transcode/*.tx1 + original_index.json
    artifacts/sample/selected.json + recognitions.json
    artifacts/color/color_index.json
  state/                         # StageRecordStore（阶段文件记录，可选）
    runs/<run_id>.json           # 每次投递的 RunRecord 与各阶段决策/ID
    compute_events.jsonl         # 真实重算审计（每次实际执行阶段追加）
    batches/<batch_id>/
      records/<stage>.json       # 每个阶段最新合格记录（选择依据）
      history/<run_id>__<stage>.json  # 每次计算的不可变历史副本
      decisions.jsonl            # 每次投递每阶段 reuse/compute 决策
~~~

记录写入使用临时文件 + os.replace + fsync 的原子替换；JSONL 审计为
append + flush/fsync，可跨进程（模拟重启后的新进程）读取。

## 运行端到端验证（推荐）

在仓库根目录执行：

~~~
.venv/bin/python scripts/verify_stage_reuse.py
~~~

脚本会在 TMPDIR 下新建工作目录，并用三个**独立子进程**完成：

1. run-001：默认抽样配置，执行转码+抽样识别后以退出码 137 模拟机器
   重启（记录已落盘，第三步未执行）；
2. run-002：重启后同配置重新投递，断言转码/抽样识别复用、颜色索引
   重算，且原图索引三次哈希一致；
3. run-003：仅把 sample_rate 从 0.5 改为 0.25 再投递，断言转码仍
   复用、抽样识别因配置变化重算（抽样数 6→3）、颜色索引因上游摘要
   变化重算。

脚本末尾打印中文决策表、ID 谱系与 22 项断言结果，并写出
verification_report.json；全部通过时退出码为 0。可用 --workdir DIR
指定保留目录、--count N 调整标本数。

## 查询上一任务与新执行 ID

~~~
python -m specimen_pipeline.cli query --state-root <state> --batch-id BATCH-019
python -m specimen_pipeline.cli query --state-root <state> --batch-id BATCH-019 --json
python -m specimen_pipeline.cli query --state-root <state> --batch-id BATCH-019 --run run-001
python -m specimen_pipeline.cli query --state-root <state> --batch-id BATCH-019 --stage sample_recognize --json
~~~

query 文本输出列出每个 Run 的 run_id、状态、投递 Huey 任务 UUID、父
执行链接，以及每个阶段的决策、所用 Huey 任务 ID、记录所属 run；
--json 返回完整谱系（runs / latest records / history / events /
decisions）。

## 单元测试

~~~
.venv/bin/python -m unittest discover -s tests -v
~~~

覆盖：首次全量与同配置重投全复用、第二步后崩溃恢复、改抽样配置的
失效传播、输出篡改/缺失触发单阶段重算、原始输入变更触发全链重算、
无记录可选模式、CLI 查询与崩溃退出码、Huey 任务 UUID 绑定。

## 作为库使用

~~~python
from specimen_pipeline import SpecimenPipeline, DeliveryRequest
from specimen_pipeline.demo import create_specimen_batch

create_specimen_batch("work/batch", count=12)
pipeline = SpecimenPipeline(state_root="work/state")  # Huey immediate
report = pipeline.deliver(DeliveryRequest(
    batch_dir="work/batch", batch_id="BATCH-019", run_id="run-001",
    state_root="work/state", sample_rate=0.5,
))
print(report.computed_stages, report.reused_stages)

# 重启/重新投递：新建实例指向同一 state_root 即可
report2 = SpecimenPipeline("work/state").deliver(DeliveryRequest(
    batch_dir="work/batch", batch_id="BATCH-019", run_id="run-002",
    state_root="work/state", sample_rate=0.5,
    parent_run_id=report.run.run_id,
    parent_delivery_task_id=report.delivery_task_id,
))
~~~

SpecimenPipeline 内部注册了三个带 context=True 的 Huey 阶段任务
（specimen_pipeline.transcode 等），任务对象的 UUID 即记录中的
task_id；编排通过 huey.execute(task_obj) 走与消费者相同的任务执行
路径。生产环境可把 Huey 换成带 SqliteStorage / RedisStorage 的实例
并用 huey_consumer 运行同一组任务；阶段记录目录是跨进程、跨重启的
复用依据。

## 依赖

仅使用 Python 标准库与仓库内的 Huey（3.5.4），无新增第三方依赖。
三个阶段的图像编解码/识别为确定性的离线参考实现（TX1 容器 + zlib、
哈希派生标签与颜色特征），替换为真实编码器/模型时保持
run_transcode / run_sample_recognize / run_color_index 的函数签名与
输出清单约定即可，记录与复用机制无需改动。
