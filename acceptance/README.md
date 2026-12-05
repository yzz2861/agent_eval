# 气象读数发布：影响范围申报验收材料

本目录交付 Alembic operation 扩展 alembic.ext.impact_scope 的可验收场景。
任务背景：设备后台只批准本次发布修改气象读数相关的几张业务表，要求在升级前
把“承诺范围”留成可核对的材料；验收脚本先故意漏掉一张业务表，补齐声明后重跑。

## 运行

在仓库根目录使用工作区虚拟环境（已含 SQLAlchemy）：

    .venv/bin/python acceptance/weather_impact_scope_acceptance.py

也可以使用根目录便捷入口：

    .venv/bin/python acceptance.py

不需要 pytest、网络或外部数据库；脚本会在 TMPDIR 下创建一次性目录，
保存两次核验的中文报告、第二次的 JSON 清单、离线 SQL 以及一个真实的
Alembic/SQLite 工程与数据库。退出码 0 表示 27 项断言全部通过。

## 验收叙事与断言

1. 第一次运行的迁移通过 op.declare_impact_scope(tables=[...]) 申报了
   weather_readings 与 weather_stations，故意漏掉
   weather_telemetry（其上有新建索引）。库内 API 与 CLI 都必须失败，
   且报告/清单明确点名遗漏表 weather_telemetry 并给出操作与源码位置证据。
2. 把 weather_telemetry 补齐进声明后重跑：CLI 退出码 0，JSON 清单
   verdict=approved、missing_tables 为空。
   - 新建索引 ix_weather_readings_station_time、
     ix_weather_telemetry_device_ts 分别追溯到真实表
     weather_readings、weather_telemetry。
   - op.batch_alter_table("weather_readings", ...) 的批量重建产生内部表
     _alembic_tmp_weather_readings，审计把它映射回
     weather_readings，内部表不进入受影响业务表集合，不要求再次审批。
   - op.rename_table("weather_station", "weather_stations") 经 rename
     lineage 归并，申报新名即可覆盖旧名。
3. 不可判断的文本 SQL：裸 op.execute 的触发器语句在没有显式说明时被
   拦截（退出码 2，提示使用 sql_notes 或 op.execute_declared）；
   通过声明中的 sql_notes（SQL 文本归一化匹配 + tables + reason）后放行；
   op.execute_declared 的 reason 为空白时在回放期即报错。
4. 用真实 Alembic 跑同一套基线+发布迁移：
   - alembic upgrade head --sql 的离线输出中确实出现
     CREATE TABLE _alembic_tmp_weather_readings ...，证明内部表来自
     Alembic 批量重建而非审计器臆造；
   - 在线 alembic upgrade head 成功后，SQLite 中
     weather_station 已更名为 weather_stations、
     weather_readings 新增 ingested_at 列、两个新索引存在、
     无 _alembic_tmp_* 残留，alembic_version 指向发布修订。

## 被验收的库接口

- 扩展模块：alembic/ext/impact_scope.py（opt-in；导入即注册
  op.declare_impact_scope 与 op.execute_declared）。
- 库入口：verify_migration(path)、verify_report(report, ...)、
  collect_impact(path)、render_human_report(result)。
- CLI：python -m alembic.ext.impact_scope <migration.py> [--json]
  [--output manifest.json] [--declare-table T] [--declaration-file f.json]
  [--direction upgrade|downgrade]；退出码 0 通过、2 范围不合规、
  1 无法加载/回放。
- 单元测试：tests/test_impact_scope.py（pytest 可收集；也可直接
  .venv/bin/python tests/test_impact_scope.py，12 项全过）。

## 复现第一次失败的手工命令

验收脚本自动生成两份迁移；也可以对任意迁移直接运行 CLI 查看中文报告：

    .venv/bin/python -m alembic.ext.impact_scope path/to/0002_weather.py

报告“五、问题清单”会以“遗漏表 <name>”形式列出所有未申报业务表，
补齐 op.declare_impact_scope 的 tables 后重跑即可得到 APPROVED。
