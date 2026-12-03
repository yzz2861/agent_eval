# replication — 可重开的 SQLite 批量对账复制（aiosqlite）

基于 `aiosqlite` 的一批批源库变更复制接口。调用方提供单调递增的源序号
（`SourceChange.seq`）和每个序号对应的目标操作（`TargetOperation`）；
接口保证「目标修改 + 逐序号确认台账 + 进度水位」在同一个事务里一起
提交，并在写入前校验源端观察到的行顺序。

## 要解决的问题

对账副本按批次从源 SQLite 拉取修改。常见的脆弱写法把两件事分开：

1. 在目标库执行并提交一批数据修改；
2. 再更新应用记录的进度水位（例如 `last_seq`）。

如果进程在两步之间崩溃、或提交后连接立即断开，就会出现「目标库已经
写完，但水位没有前进」。重开后仅凭水位恢复，要么把已写批次再拷一遍
（依赖操作幂等），要么在更糟的实现里漏掉真正缺失的修改。

本接口把数据修改、确认台账和水位放进同一个 `BEGIN IMMEDIATE` 事务，
由一次 `COMMIT` 一起确认：

- 提交成功 → 数据、台账、水位同时持久化；断开或重启后，水位就是精确
  的恢复前沿；
- 提交前失败 → `ROLLBACK`，整批修改、台账、水位全部回滚，水位停在上
  一个已确认批次，重开后原样重放这一批。

## 目标库状态表

`Replicator.setup()` 在目标库幂等创建：

```sql
CREATE TABLE IF NOT EXISTS repl_watermark (
    key        TEXT PRIMARY KEY,
    last_seq   INTEGER NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS repl_applied (
    seq        INTEGER PRIMARY KEY,
    batch_id   TEXT NOT NULL,
    applied_at TEXT NOT NULL
);
```

- `repl_watermark`：应用记录的进度，`last_seq` 是已一起确认的最大源
  序号；恢复时只拉 `seq > last_seq`。
- `repl_applied`：逐序号确认台账，与业务修改、水位同事务写入；若进度
  行被外部回滚或丢失，可用 `Replicator.reconcile_watermark()` 从台账
  恢复前沿，无需重拷。

建议目标业务表把源序号作为主键或唯一键，目标操作写成幂等 UPSERT，
作为重放场景的额外防线（模拟与测试均采用 UPSERT）。

## 顺序校验

源序号必须沿复制流严格单调：

- `check_stream_order()` 在每批写入前校验：首批首序号严格大于当前持久
  化水位，批内序号严格递增；拒绝反转、重复、非整数序号和落后水位的
  批次。
- `audit_source_order()` 对源表做两次观察：无 `ORDER BY` 的自然扫描
  （SQLite 物理/插入顺序）与 `ORDER BY seq ASC` 规范流，返回相邻逆序
  对；`assert_source_order()` 在不一致时抛出 `SourceOrderViolation`。

顺序违例发生在任何目标写入之前，目标数据与水位保持不变。

## 快速使用

```python
import asyncio

import aiosqlite

from replication import Replicator, SourceChange


async def fetch_batch(source, after_seq, limit):
    rows = await source.execute_fetchall(
        "SELECT seq, entity_id, op, payload FROM source_changes "
        "WHERE seq > ? ORDER BY seq ASC LIMIT ?",
        (after_seq, limit),
    )
    return [SourceChange(seq=int(row["seq"]), row=dict(row)) for row in rows]


async def apply_change(target, change):
    await target.execute(
        "INSERT INTO events_copy(seq, entity_id, op, payload, copied_at) "
        "VALUES (?, ?, ?, ?, ?) "
        "ON CONFLICT(seq) DO UPDATE SET "
        "entity_id = excluded.entity_id, op = excluded.op, "
        "payload = excluded.payload, copied_at = excluded.copied_at",
        (
            change.seq,
            change.row["entity_id"],
            change.row["op"],
            change.row["payload"],
            "2026-12-04T00:00:00Z",
        ),
    )


async def main():
    async with aiosqlite.connect("source.db", isolation_level=None) as source, \
            aiosqlite.connect("target.db", isolation_level=None) as target:
        replicator = Replicator(source, target)
        await replicator.setup()
        stats = await replicator.copy_from(
            lambda after, limit: fetch_batch(source, after, limit),
            apply_change,
            batch_size=7,
        )
        print(stats.as_dict())


asyncio.run(main())
```

推荐连接时传入 `isolation_level=None`，由复制器显式控制
`BEGIN IMMEDIATE / COMMIT / ROLLBACK`。连接生命周期由调用方管理；
「重开目标」就是新建 aiosqlite 连接与新的 `Replicator` 后再次调用
`copy_from`，水位会从目标库重新读取。

## 故障模拟与验证

`replication/simulate.py` 自动构造 40 条源变更、每批 7 条，在
`$TMPDIR/repl-sim-*` 临时目录中演练五个阶段：

1. 源端行顺序审计；
2. 第 2 批（seq 8..14）执行到 seq 10 时注入中途失败：整批回滚，
   目标只剩 seq 1..7，水位保持 7；
3. 重开目标并重放 8..14；批次 15..21 提交成功后，提交后钩子立即
   关闭目标连接并抛出 `SimulatedDisconnect`；用新连接核验数据与水位
   均停在 21；
4. 再次重开，只复制真正缺失的 22..40，最终源/目标逐行一致；
5. 把水位手动回退到 14 模拟进度记录丢失，`reconcile_watermark()` 从
   台账恢复到 40，随后复制零操作；另喂入乱序/重复/落后批次与物理
   逆序源表，验证顺序校验全部拒绝。

运行命令（仓库根目录、使用自带 `.venv`）：

```bash
.venv/bin/python -m replication.simulate
.venv/bin/python -m replication            # 等价入口
.venv/bin/python tests/test_replication.py  # 无 pytest 也可运行
.venv/bin/python -m pytest tests/          # 若环境安装了 pytest
```

最近一次实测：模拟脚本 `32/32 checks passed`、退出码 0；测试套件
`7/7 tests passed`、进程干净退出。关键证据：

- 中途失败后：水位为 7，目标仅含 seq 1..7；操作尝试日志为
  `[1..7, 8, 9, 10]`，其中 seq 8、9 的未提交修改随回滚消失。
- 提交后立即断开后：新连接读到水位 21，目标恰为 seq 1..21；重开运行
  的操作日志恰为 `[8..21]`（失败批被重放，已提交批不重复）。
- 最终重开：恢复操作日志恰为 `[22..40]`；源与目标 40 行
  `(seq, entity_id, op, payload)` 完全相等，台账为 `1..40` 各一次。

## 模块一览

- `replication/model.py`：`SourceChange`、`BatchResult`、`CopyStats` 与
  `TargetOperation` / `FetchBatch` 协议类型；
- `replication/order.py`：`check_stream_order`、`audit_source_order`、
  `assert_source_order`、标识符引用；
- `replication/replicator.py`：`Replicator`，含 `setup`、`get_watermark`、
  `apply_batch`、`copy_from`、`reconcile_watermark`；
- `replication/faults.py`：`MidBatchFault`、`InjectedMidBatchError`、
  `SimulatedDisconnect`、`disconnect_after_commit`；
- `replication/simulate.py`：可运行的五阶段故障模拟脚本；
- `tests/test_replication.py`：7 个无第三方依赖的回归检查。

## 失败语义速查

| 场景 | 事务结局 | 水位 | 重开后行为 |
| --- | --- | --- | --- |
| 批次中目标操作抛错 | `ROLLBACK`，整批无痕 | 不变 | 从原水位重新拉取并应用该批 |
| `COMMIT` 后立即断开 | 已持久化 | 已前进到批末 seq | 从新水位继续，不重拷已提交批 |
| 进度行丢失或被回滚 | 台账仍在 | 可由台账修复 | `reconcile_watermark()` 后零重拷 |
| 源行顺序违例 | 不开启写入事务 | 不变 | 抛 `SourceOrderViolation`，修正源端观察 |
