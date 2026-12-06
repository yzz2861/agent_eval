# 台账 SQLite 自然键切换代理键：兼容迁移与三状态见证

这个目录是一个可直接运行的 Alembic + SQLite 演练包，用来验证发布窗口中的
Expand/Contract 迁移：先让旧自然键入口和新代理键入口同时可写，再把会破坏
旧契约的表结构切换留到显式收尾。

一键运行完整验收：

    .venv/bin/python ledger_surrogate_migration/scripts/run_verification.py

验收器会在 TMPDIR 下创建全新 SQLite 库，依次执行迁移、调用两套查询脚本、
轮流修改同一条业务记录、检查迁移记录和回滚路径，并生成：

- ledger_surrogate_migration/reports/verification-report.json
- ledger_surrogate_migration/reports/verification-report.md

最近一次完整运行结果为 passed：33 项断言全部通过，11 组新旧入口比对全部一致。

## 目录约定

- alembic.ini：演练包专用 Alembic 配置，script_location 指向本目录的 alembic。
- alembic/env.py：支持通过 -x db_path=... 或 LEDGER_DEMO_DB_PATH 指定数据库。
- alembic/versions/0001_natural_ledger.py：旧台账基线，ledger_no 是 TEXT 主键。
- alembic/versions/0002_compatible_surrogate.py：兼容扩展修订，新增代理键表和双向同步触发器。
- alembic/versions/0003_finalize_surrogate.py：显式收尾修订，重建为 id 主键的 canonical 表。
- ledger_demo/entries.py：NaturalEntry 与 SurrogateEntry 两个入口适配器。
- ledger_demo/cli.py：两套查询/写入脚本共用的 JSON CLI。
- ledger_demo/migration_sql.py：兼容阶段六个 SQLite 同步触发器的共享 DDL。
- scripts/query_natural_entry.py：旧自然键入口的 read/write 探针。
- scripts/query_surrogate_entry.py：新代理键入口的 read/create/write 探针。
- scripts/migration_records.py：查看 Alembic 版本、表、触发器和迁移能力记录。
- scripts/finalize.py：必须带 --confirm 才执行 0003 收尾。
- scripts/rollback_migration.py：必须带 --confirm 才从 0003 回退到 0002。
- scripts/run_verification.py：三状态、轮流写入和逐步比对的主验收器。
- tests/test_workflow.py：可直接用 python 执行的 unittest 回归入口。

## 迁移设计

### 状态 0：自然键基线

修订 0001 创建旧表 ledger_entries：

- ledger_no TEXT PRIMARY KEY
- title TEXT NOT NULL
- amount_cents INTEGER NOT NULL，且必须非负
- status TEXT，默认 OPEN，限定 OPEN/POSTED/CLOSED
- updated_at TEXT

同时创建 ledger_migration_records，记录每个已应用修订的阶段、是否提供兼容
写入、是否允许回退和说明。0001 的记录为 compatible_writes=0、
rollback_allowed=1，表示它是旧入口基线，而不是新代理键兼容层。

### 状态 1：兼容扩展，先不停旧进程

修订 0002 不修改、不重命名旧 ledger_entries，因此仍在运行的旧进程可以继续按
ledger_no 写原表。它新增 ledger_surrogate_entries：

- id INTEGER PRIMARY KEY AUTOINCREMENT
- ledger_no TEXT NOT NULL UNIQUE
- 其余业务字段与旧表一致

迁移先把旧数据复制到代理键表并保留首次生成的 id，然后创建六个触发器：

- 旧表 INSERT/UPDATE/DELETE 传播到代理键表。
- 代理键表 INSERT/UPDATE/DELETE 传播回旧表。
- 插入传播使用 INSERT OR IGNORE，避免双向触发器在已存在行上互相重复插入。
- 更新传播带目标值差异条件，避免同步触发器把同一值反复回写形成循环。

0002 的迁移记录明确写为 compatible_writes=1、rollback_allowed=1。其 downgrade
会删除触发器和代理键表，并删除自己的能力记录；旧 ledger_entries 始终未被该
修订改变，所以回退后旧入口立即恢复为唯一权威表。

### 状态 2：显式收尾，破坏旧主键契约

修订 0003 是 Contract 步骤，不能把它当作兼容发布的自动 head。发布流程应先把
所有旧进程停掉，再由 scripts/finalize.py --confirm 显式应用：

- 删除六个同步触发器。
- 创建 ledger_entries_final，以 id 为 INTEGER PRIMARY KEY，ledger_no 为 UNIQUE。
- 按原 id 复制代理键表中的全部数据。
- 插入 0003 的迁移记录：compatible_writes=0、rollback_allowed=1。
- 删除旧自然主键表和临时代理键影子表。
- 将 ledger_entries_final 改名为 ledger_entries。

收尾后，业务自然编号 ledger_no 仍唯一且可查询，但表的主键契约已经变成 id。
旧自然键进程若仍按“ledger_no 必须是 PRIMARY KEY”的元数据契约写入，
query_natural_entry.py 的严格写路径会返回：

- exit code 4
- error.code = legacy_primary_key_contract_retired

这证明可破坏旧入口的步骤确实只在显式收尾后生效。旧脚本的只读查询仍可按
ledger_no 读取 canonical 表，因此可以和新代理键脚本继续核对同一行。

0003 的 downgrade 会把当前 canonical 表改名回 ledger_surrogate_entries，
重建自然主键 ledger_entries，复制数据并恢复六个触发器，然后重新写入 0002
兼容记录。验收器还会在独立库上执行 upgrade 0003 后 downgrade base，确认三个
修订都能完整回退。

## 三状态见证顺序

主验收器使用固定业务记录 LEDGER-2026-001，并在每个动作后同时调用两套脚本：

1. 状态 0 / 0001：旧脚本创建并读取记录，金额 12500；新脚本报告
   surrogate_schema_absent。
2. 升级到 0002：历史记录回填为代理 id=1，两套脚本首次看到相同业务值。
3. 旧入口把金额改为 12800、状态 POSTED；新入口按 id=1 读到相同值。
4. 新入口把金额改为 13250；旧入口按 ledger_no 读到相同值。
5. 旧入口再次改为 13999、CLOSED；新入口核对一致。
6. 新入口再次改为 14000，作为兼容阶段最终收敛值。
7. 旧入口新增 LEDGER-2026-002，触发器分配 id=2 并传播到代理键表。
8. 新入口新增 LEDGER-2026-003，分配 id=3 并传播回自然键表。
9. 不带 --confirm 调用 finalize.py，确认收尾被拒绝且版本仍在 0002。
10. 带 --confirm 应用 0003；确认 id=1 和 14000 的收敛数据完整保留。
11. 新入口在收尾表上把记录改为 15000；旧自然键查询仍看到同一值。
12. 旧严格写路径尝试改成 15100，被主键契约检查拒绝；两边仍为 15000。
13. 显式回滚到 0002，确认触发器和兼容写入恢复；旧写 16000、新写 16100
    均双向可见。
14. 再次显式收尾，确认回滚后重新应用不丢数据，最终金额为 16100。
15. 另建隔离库执行 0003 -> base，验证完整回退。

Markdown 报告中的 Side-by-Side Value Comparisons 表保留每一步两套入口看到的
自然键、标题、金额、状态、时间戳和代理 id；JSON 报告还包含完整断言、检查点、
错误响应和数据库快照。

## 手动复现

在仓库根目录执行一键验收：

    .venv/bin/python ledger_surrogate_migration/scripts/run_verification.py

运行 unittest 形式的同一场景：

    .venv/bin/python ledger_surrogate_migration/tests/test_workflow.py

也可以使用封装脚本逐步操作。示例把 SQLite 数据库放在当前 TMPDIR 下；
一键验收器也会自动创建临时库并在报告中记录路径：

    export LEDGER_DB="$TMPDIR/ledger_surrogate.sqlite"
    export LEDGER_DEMO_DB="$LEDGER_DB"

    ledger_surrogate_migration/scripts/alembic.sh upgrade 0001_natural_ledger

    .venv/bin/python ledger_surrogate_migration/scripts/query_natural_entry.py --db "$LEDGER_DB" write --key LEDGER-2026-001 --title 手动台账 --amount-cents 12500 --status OPEN --updated-at 2026-12-07T00:00:00Z

    ledger_surrogate_migration/scripts/alembic.sh upgrade 0002_compatible_surrogate

    .venv/bin/python ledger_surrogate_migration/scripts/query_surrogate_entry.py --db "$LEDGER_DB" read --key LEDGER-2026-001

    .venv/bin/python ledger_surrogate_migration/scripts/migration_records.py --db "$LEDGER_DB"

确认旧进程已停止后执行破坏性收尾：

    .venv/bin/python ledger_surrogate_migration/scripts/finalize.py --db "$LEDGER_DB" --confirm

如需演示回退：

    .venv/bin/python ledger_surrogate_migration/scripts/rollback_migration.py --db "$LEDGER_DB" --confirm

所有探针都向 stdout 输出 JSON。预期错误也使用 JSON，并通过退出码区分：

- 0：成功。
- 2：参数、记录不存在或确认缺失。
- 3：代理键 schema 尚不存在。
- 4：旧自然键主键契约在收尾后已退役。

## 发布建议

- 发版期间把迁移目标固定在 0002_compatible_surrogate，不要让自动化直接
  upgrade head；本演练中的 head 是包含破坏步骤的 0003。
- 0002 上线后同时观察旧自然键入口和新代理键入口，至少完成一轮更新和新增核对。
- 确认旧进程全部退出、连接池和定时任务也已切换后，再运行 finalize.py。
- 0003 后如需紧急回退，可运行 rollback_migration.py；该回退会恢复 0002 的
  双表和触发器，而不是回到没有代理键的 0001。
- 本演练使用 SQLite 触发器实现旧进程直写自然键表后的自动同步；迁移到
  PostgreSQL/MySQL 时应把触发器替换为对应方言的事件触发器或应用层双写，并
  保留同样的 Expand/Contract 修订边界和能力记录。
