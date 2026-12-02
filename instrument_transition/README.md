# 仪器读数“量纲列”过渡迁移（Peewee 自定义字段 + 迁移入口）

面向同一段 SQLite 升级窗口：旧固件把量纲拼进文本列（例如 23.45 V），
新固件直接发 Decimal 数值和独立单位列；升级期间旧版本进程仍在运行并
读写旧文本列。本包用 Peewee 的自定义字段与 playhouse.migrate 迁移入口
实现一个可重复执行、可核对的过渡阶段。

## 场景与验收对应

- 半升级库：instrument_reading 表已有旧列 reading_text（文本+量纲），
  以及早期加上的新列 value（精确 Decimal 文本，TEXT 亲和）与 unit；
  部分行来自新固件（value+unit），部分行只有旧文本，另有若干非法文本。
  用以下命令生成这份起点库：

    .venv/bin/python -m instrument_transition seed --db data/instrument_readings_halfup.db

  仓库内已附带一份生成好的起点库：data/instrument_readings_halfup.db
  （21 行：8 行已结构化、8 行可由旧文本回填、5 行非法；旧索引
  idx_instrument_reading_text 保留）。

- 按字段定义判断已转换/待转换：迁移器读取模型上的 UnitDecimalField
  定义（自身物理列 value、单位列 unit、旧文本列 reading_text），逐行分类：
  value 非空 => already_converted；value 为空且 reading_text 可解析 =>
  回填 converted_from_legacy；不可解析 => 进入 invalid 清单；旧列为 NULL
  且无值 => empty。列名全部来自字段定义，不写死在迁移逻辑里。

- 确切精度：旧字符串直接用 decimal.Decimal(数字子串) 解析，绝不经过
  float；value 以 TEXT 存储原始十进制文本（SQLite 的 DECIMAL 亲和会把
  高精度串转成 REAL 丢精度，所以自定义字段 field_type 刻意为 TEXT）。
  规范化等值键由 Decimal 元组直接生成（不调用受 28 位上下文限制的
  normalize），1.20 与 1.2 同键，0.12345678901234567890123456789
  逐位保留。

- 新程序等值查询同时命中两类有效值：InstrumentReading.value ==
  Decimal('23.45') 会生成
  (pw_inst_canon_decimal("value") = ? OR pw_inst_legacy_value("reading_text") = ?)
  两支；带单位用 InstrumentReading.value.match(Decimal('23.45'), unit='V')，
  两支都额外约束单位（旧侧用 pw_inst_legacy_unit UDF 取单位）。
  实测 23.45 无单位命中 id 1（旧 23.45 V）、8（旧 23.45 A）、
  9（新 23.45 V）；限定 V 后只命中 1、9；高精度命中 2、10；
  100 ℃ 命中 4、12；1.2e-3 A 与 0.0012 A 命中 3、11。

- 非法值可列出但不掩盖索引失效：5 条非法旧文本
  （CALIBRATION_FAILED、--、12.34.56 V、空白、NaN V）进入
  MigrationReport.invalid 并写入 instrument_transition_issue 表，
  迁移继续完成；索引校验是独立阶段：创建/核对四个索引
  （旧文本索引、instrument 索引、value 规范化表达式索引、旧文本解析
  表达式索引），逐个 REINDEX 并跑 PRAGMA integrity_check。
  若预期索引缺失/定义不符/重建失败/完整性检查异常，记入
  report.index_errors 并抛出 TransitionIndexError（CLI 退出码 3），
  非法值清单与问题记录在抛出前已生成并落库——两类问题互不吞掉。

- 旧进程仍读原文：LegacyInstrumentReading 只映射 id/instrument_id/
  reading_text；迁移全程不 UPDATE、不 DROP、不 RENAME reading_text，
  旧索引保留。演示会在迁移前后比对全部 reading_text 完全一致，并用旧
  模型精确查找 '  100.00 ℃ '。迁移后旧进程新写入的 '7.77 V' 行
  （value/unit 仍为 NULL）也能被新查询经 UDF 实时命中；自定义访问器
  还会在读取 row.value / row.unit 时回退解析旧文本。

## 模块

- instrument_transition/parsing.py：旧文本解析、精确/规范化键、SQLite UDF。
- instrument_transition/fields.py：UnitDecimalField（自定义 Peewee 字段、
  双布局等值表达式、UDF 注册、读写访问器）与 LegacyUnitField。
- instrument_transition/models.py：新模型 InstrumentReading、旧进程模型
  LegacyInstrumentReading、迁移台账 TransitionRun / TransitionIssue。
- instrument_transition/migration.py：TransitionMigrator 与 run_transition，
  schema 收敛走 playhouse.migrate 的 SchemaMigrator/migrate。
- instrument_transition/seed.py：半升级库夹具数据与建库逻辑。
- instrument_transition/cli.py、__main__.py：seed / migrate / issues / demo。
- instrument_transition/tests.py：15 个 unittest 用例。
- tests/test_instrument_transition.py：仓库 runtests/pytest 收集垫片。

## 运行

从仓库根目录使用自带虚拟环境：

  .venv/bin/python -m unittest instrument_transition.tests -v
  .venv/bin/python runtests.py test_instrument_transition
  .venv/bin/python -m instrument_transition demo
  .venv/bin/python -m instrument_transition seed --db /path/halfup.db
  .venv/bin/python -m instrument_transition migrate --db /path/halfup.db --json
  .venv/bin/python -m instrument_transition issues --db /path/halfup.db

demo 子命令会重建临时/指定库、跑迁移、执行全部等值断言、比对旧原文、
模拟旧进程迟写、打印 EXPLAIN QUERY PLAN（两支表达式索引均被
MULTI-INDEX OR 使用），并在临时库中注入一个同名但定义错误的索引，
验证“非法值清单 + 索引失效上抛”的契约，最后打印 DEMO PASSED。

说明：本评估沙箱中 uv 版 Python 的 sqlite 对含中文的工作区路径建库
会被 seatbelt 拦截（系统 sqlite3 CLI 与 TMPDIR 正常），因此测试与
demo 的库默认落在 tempfile/TMPDIR；在常规环境中 data/ 下的默认路径
可直接使用。
