# 分片统计快照计数表（可手算核对）

- 生成时间: 2026-12-07 02:08:14 +0800
- 缓存目录: /Users/bill/.local/share/domain-feedback/codex/workers/W12/tmp/shard-snapshot-demo-jv1tfo20
- 复现命令: .venv/bin/python scripts/shard_snapshot_demo.py
- 参数: shards=4, 目标分片=3, 单值=40960 字节, 容量 CAPACITY=4, cull_limit=1, 填充写入=10, 手算淘汰=6
- 路由规则（与 diskcache.Disk.hash 对 str 键一致）: shard = (adler32(key.encode("utf-8")) & 0xffffffff) mod 4

## 1. 键到分片的路由

| key | shard | role |
|---|---|---|
| tile:hot:02 | 0 | hot object pre-warmed |
| tile:hot:03 | 1 | hot object pre-warmed |
| tile:hot:00 | 2 | hot object pre-warmed |
| tile:hot:04 | 2 | hot object pre-warmed |
| tile:miss:a | 0 | missing-key probe |
| tile:miss:b | 1 | missing-key probe |
| tile:miss:c | 2 | missing-key probe |
| fill:window:003 | 3 | overflow fill -> target shard |
| fill:window:007 | 3 | overflow fill -> target shard |
| fill:window:012 | 3 | overflow fill -> target shard |
| fill:window:016 | 3 | overflow fill -> target shard |
| fill:window:021 | 3 | overflow fill -> target shard |
| fill:window:025 | 3 | overflow fill -> target shard |
| fill:window:029 | 3 | overflow fill -> target shard |
| fill:window:030 | 3 | overflow fill -> target shard |
| fill:window:034 | 3 | overflow fill -> target shard |
| fill:window:038 | 3 | overflow fill -> target shard |

## 2. 模拟脚本（两个进程交替命中 + 写爆一片 + 归零）

| 阶段 | 进程 | 操作 |
|---|---|---|
| 窗口① 开始 | controller | start_shard_snapshot()：记录基线、打开采样段 0 |
| 窗口① 命中 | 进程 P1 | 4 轮 x 4 热键 = 16 次命中，外加 1 次缺失 tile:miss:a |
| 窗口① 命中 | 进程 P2 | 3 轮 x 4 热键 = 12 次命中，外加 1 次缺失 tile:miss:b |
| 窗口① 写爆 | 进程 fill-writer | 向 shard 3 顺序写入 10 个 40960 字节键（FIFO，容量 4） |
| 归零 | controller | reset_shard_snapshot()：封闭段 0 并把全部计数清零，打开零基线段 1 |
| 窗口② 命中 | 进程 P1-B | 2 轮 x 4 热键 = 8 次命中 |
| 窗口② 命中 | 进程 P2-B | 1 轮 x 4 热键 = 4 次命中，外加 1 次缺失 tile:miss:c |
| 停止/陈旧 | controller | stop_shard_snapshot() 冻结段 1；之后读取均为 stale 冻结快照 |

## 3.1 计数表：窗口① 采样开始（start -> reset (归零)）

| shard | hits 期望 | hits 实测 | 核对 | misses 期望 | misses 实测 | 核对 | writes 期望 | writes 实测 | 核对 | evictions 期望 | evictions 实测 | 核对 | expirations 期望 | expirations 实测 | 核对 |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 0 | 7 | 7 | OK | 1 | 1 | OK | 0 | 0 | OK | 0 | 0 | OK | 0 | 0 | OK |
| 1 | 7 | 7 | OK | 1 | 1 | OK | 0 | 0 | OK | 0 | 0 | OK | 0 | 0 | OK |
| 2 | 14 | 14 | OK | 0 | 0 | OK | 0 | 0 | OK | 0 | 0 | OK | 0 | 0 | OK |
| 3 | 0 | 0 | OK | 0 | 0 | OK | 10 | 10 | OK | 6 | 6 | OK | 0 | 0 | OK |

合计（跨分片）: hits=28, misses=2, writes=10, evictions=6, expirations=0；全部 20 项核对: 一致

## 3.2 计数表：窗口② 归零后（reset (归零) -> stop (停止/陈旧)）

| shard | hits 期望 | hits 实测 | 核对 | misses 期望 | misses 实测 | 核对 | writes 期望 | writes 实测 | 核对 | evictions 期望 | evictions 实测 | 核对 | expirations 期望 | expirations 实测 | 核对 |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 0 | 3 | 3 | OK | 0 | 0 | OK | 0 | 0 | OK | 0 | 0 | OK | 0 | 0 | OK |
| 1 | 3 | 3 | OK | 0 | 0 | OK | 0 | 0 | OK | 0 | 0 | OK | 0 | 0 | OK |
| 2 | 6 | 6 | OK | 1 | 1 | OK | 0 | 0 | OK | 0 | 0 | OK | 0 | 0 | OK |
| 3 | 0 | 0 | OK | 0 | 0 | OK | 0 | 0 | OK | 0 | 0 | OK | 0 | 0 | OK |

合计（跨分片）: hits=12, misses=1, writes=0, evictions=0, expirations=0；全部 20 项核对: 一致

## 4. 归零边界与 SQLite 原始累计核对

reset() 在封闭段 0 后把每分片 Settings 计数器写 0，因此 stop 后 DB 原始计数应等于零基线段 1 的增量；段 0 的计数由快照段保留。

| shard | metric | 段1(归零后)手算 | stop 后 DB 原始值 | 核对 |
|---|---|---|---|---|
| 0 | hits | 3 | 3 | OK |
| 1 | hits | 3 | 3 | OK |
| 2 | hits | 6 | 6 | OK |
| 3 | hits | 0 | 0 | OK |
| 0 | misses | 0 | 0 | OK |
| 1 | misses | 0 | 0 | OK |
| 2 | misses | 1 | 1 | OK |
| 3 | misses | 0 | 0 | OK |
| 0 | writes | 0 | 0 | OK |
| 1 | writes | 0 | 0 | OK |
| 2 | writes | 0 | 0 | OK |
| 3 | writes | 0 | 0 | OK |
| 0 | evictions | 0 | 0 | OK |
| 1 | evictions | 0 | 0 | OK |
| 2 | evictions | 0 | 0 | OK |
| 3 | evictions | 0 | 0 | OK |
| 0 | expirations | 0 | 0 | OK |
| 1 | expirations | 0 | 0 | OK |
| 2 | expirations | 0 | 0 | OK |
| 3 | expirations | 0 | 0 | OK |

整个采样会话（段0 + 段1，跨越归零边界）的合计核对：

| shard | metric | 手算合计 | 快照两段实测合计 | 核对 |
|---|---|---|---|---|
| 0 | hits | 10 | 10 | OK |
| 1 | hits | 10 | 10 | OK |
| 2 | hits | 20 | 20 | OK |
| 3 | hits | 0 | 0 | OK |
| 0 | misses | 1 | 1 | OK |
| 1 | misses | 1 | 1 | OK |
| 2 | misses | 1 | 1 | OK |
| 3 | misses | 0 | 0 | OK |
| 0 | writes | 0 | 0 | OK |
| 1 | writes | 0 | 0 | OK |
| 2 | writes | 0 | 0 | OK |
| 3 | writes | 10 | 10 | OK |
| 0 | evictions | 0 | 0 | OK |
| 1 | evictions | 0 | 0 | OK |
| 2 | evictions | 0 | 0 | OK |
| 3 | evictions | 6 | 6 | OK |
| 0 | expirations | 0 | 0 | OK |
| 1 | expirations | 0 | 0 | OK |
| 2 | expirations | 0 | 0 | OK |
| 3 | expirations | 0 | 0 | OK |

## 5. shard 3 的 FIFO 淘汰手算队列

| 写入序号 | 写入键 | 写入后分片内队列（最旧在前） | 本次淘汰键 |
|---|---|---|---|
| 1 | fill:window:003 | fill:window:003 | - |
| 2 | fill:window:007 | fill:window:003, fill:window:007 | - |
| 3 | fill:window:012 | fill:window:003, fill:window:007, fill:window:012 | - |
| 4 | fill:window:016 | fill:window:003, fill:window:007, fill:window:012, fill:window:016 | - |
| 5 | fill:window:021 | fill:window:007, fill:window:012, fill:window:016, fill:window:021 | fill:window:003 |
| 6 | fill:window:025 | fill:window:012, fill:window:016, fill:window:021, fill:window:025 | fill:window:007 |
| 7 | fill:window:029 | fill:window:016, fill:window:021, fill:window:025, fill:window:029 | fill:window:012 |
| 8 | fill:window:030 | fill:window:021, fill:window:025, fill:window:029, fill:window:030 | fill:window:016 |
| 9 | fill:window:034 | fill:window:025, fill:window:029, fill:window:030, fill:window:034 | fill:window:021 |
| 10 | fill:window:038 | fill:window:029, fill:window:030, fill:window:034, fill:window:038 | fill:window:025 |

手算: 前 4 次写入不淘汰；第 5 至第 10 次每次淘汰最旧 1 键，共淘汰 6 键（fill:window:003 ... fill:window:025），保留最后 4 键（fill:window:029, fill:window:030, fill:window:034, fill:window:038）。

## 6. 陈旧窗口与普通访问语义验证

- 活跃窗口内读取快照不改变 hits 计数（纯 SELECT）: OK
- 写爆分片 3 后 FIFO 仅保留最后 4 键，淘汰 6 键: OK
- reset(归零) 后各分片 SQLite 原始计数全部为 0: OK
- stop 后重复快照读取返回同一冻结陈旧窗口（stale=True）: OK
- 陈旧快照读取不改变原始 evictions 计数: OK
- 停止采样后普通 get 仍返回正确值（访问语义保留）: OK
- stop 后所有分片 statistics 开关归 0: OK
- 四个工作进程回执与脚本计划完全一致: OK

| 进程 | pid | 回执 hits | 回执 misses | 回执 writes | 错误 |
|---|---|---|---|---|---|
| P2-first | 25073 | 12 | 1 | - | - |
| P1-first | 25072 | 16 | 1 | - | - |
| fill-writer | 25074 | - | - | 10 | - |
| P2-after-reset | 25077 | 4 | 1 | - | - |
| P1-after-reset | 25076 | 8 | 0 | - | - |

## 7. 结论

RECONCILED：两个进程的交替命中、目标分片写爆产生的 6 次淘汰、归零前后两个窗口的全部分片计数均与独立手算台账一致；停止后的快照为可重复读取的陈旧冻结窗口，快照读取不改变任何缓存计数与访问语义。
