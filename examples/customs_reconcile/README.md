# 海关对账 JSON 事件层投影示例

面向“海关对账”流式 JSON 数组的字段投影与多条件筛选。实现位于
src/ijson/event_projection.py，领域命令行入口为仓库根目录的
customs_reconcile.py，基于 ijson 的底层事件流，而不是会物化整票的
ijson.items 或 json.load。

## 数据形态与难点

customs_reconcile.json 是一个 JSON 数组，每个元素是一票报关/对账记录：

- 每票开头是票号、关区、金额等小字段；
- 体积最大的 details 明细数组排在前面，包含大量明细行；
- 票级 status（对账状态）在明细之后；
- 决定性的 voided（该票是否作废）是每票对象的最后一个字段；
- 数据中故意混入同名嵌套字段：票级 status / amount 与
  details[].status / details[].amount 同名，第 4 票还在
  details[].review 里放了嵌套的 status / voided。

因为作废标志迟到，若先用 ijson.items(f, "item") 或 json.load 取得整票，
巨大的明细数组会在判断之前就进入内存。

## 事件层投影如何保证有限内存

- 直接消费 ijson.basic_parse 的 (event, value) 事件，自行维护路径栈
  （map 键与数组元素标记），路径相对“当前票根”计算。
- 只登记配置中 projection 与 conditions 引用到的路径；未被引用的大子树
  （例如 details）只做结构进出跟踪，标量值流过即弃，不构建、不保存。
- 每条记录在其 end_map 事件到达时才统一评估全部条件；此时排在最后的
  voided 已经读过，无需提前缓冲整票。
- 命中后只输出投影项对应的业务对象，输出顺序与输入一致；结果按条流式写入
  JSONL 或 JSON 数组，不累积结果列表。
- 数字在投影边界归一化为 JSON 原生类型（纯 Python 后端的 Decimal 转为
  int/float），在 python 与 yajl 系后端下行为一致。

路径是分段精确匹配，因此 status 只匹配票级字段，不会误匹配
details[].status 等同名嵌套字段。

## 文件清单

- reconcile_config.json：一份配置文件；投影项 projection 写在前面，
  多字段条件 conditions 写在后面。
- customs_reconcile.json：8 票样例数据（含同名嵌套陷阱与尾置作废标志）。
- expected_output.json：期望结果，仅第 1、5、7 票适用。
- output/customs_reconcile.jsonl：用该配置实际跑出的 JSONL 产物。

筛选条件为三个 AND：voided == false、status == "reconciled"、
amount >= 10000。8 票中第 2 票金额不足、第 3/8 票票级状态不符、
第 4/6 票已作废，最终只输出第 1、5、7 票。

## 运行方式

在仓库根目录使用随仓库的虚拟环境即可，根脚本会自动把 src/ 加入
sys.path，无需安装 ijson 或设置 PYTHONPATH：

~~~sh
.venv/bin/python customs_reconcile.py \
  --config examples/customs_reconcile/reconcile_config.json --stats
~~~

也可以用模块方式运行（源码布局）：

~~~sh
PYTHONPATH=src .venv/bin/python -m ijson.event_projection \
  --config examples/customs_reconcile/reconcile_config.json \
  --input examples/customs_reconcile/customs_reconcile.json \
  --output /tmp/customs_result.jsonl --format jsonl --stats
~~~

示例配置自带 source 与 output（相对于配置文件所在目录解析），因此第一条
命令会把结果写到 examples/customs_reconcile/output/customs_reconcile.jsonl，
并在 stderr 打印 records_seen=8 records_matched=3。

## 配置格式

配置是一个 JSON 对象，键的书写顺序即“先投影项、后条件”：

~~~json
{
  "projection": [
    {"path": "declaration_no", "as": "ticket_no"},
    {"path": "amount", "as": "total_amount"}
  ],
  "conditions": [
    {"path": "voided", "op": "eq", "value": false},
    {"path": "status", "op": "eq", "value": "reconciled"},
    {"path": "amount", "op": "gte", "value": 10000}
  ],
  "source": "customs_reconcile.json",
  "output": "output/customs_reconcile.jsonl",
  "format": "jsonl"
}
~~~

- 投影项可以是路径字符串，或 {"path": "...", "as": "输出键名"}；
  as 也支持 output/key/label 别名，缺省取路径最后一段。
- 条件项为 {"path": "...", "op": "...", "value": ...}，多个条件按 AND 组合。
- 支持的操作符：eq/==/=/is、ne/!=、gt/>、gte/>=、lt/<、lte/<=、
  in、not_in、contains、not_contains、regex、exists/missing、truthy/falsy。
- 路径语法：点分映射键；[]、[*] 或裸 * 表示数组元素通配，例如
  details[].line_no、items.*.amount；不支持数字下标。
- 可选键：record_path（记录数组不在根时指定，如 tickets）、
  format（jsonl 或 json 数组）、backend（指定 ijson 后端名）。

## 编程接口

~~~python
from ijson.event_projection import load_config, collect_records, run_file

config = load_config("examples/customs_reconcile/reconcile_config.json")
records = collect_records("examples/customs_reconcile/customs_reconcile.json", config)

stats = run_file(
    "examples/customs_reconcile/customs_reconcile.json",
    config,
    output="/tmp/customs_result.jsonl",
)
print(stats.records_seen, stats.records_matched)  # 8 3
~~~

也可以直接把 ijson 原始事件流交给 project_events(events, config) 或
StreamingProjector(config)，接入自定义数据源。

## 测试与内存验证

tests/test_event_projection.py 覆盖：配置布局与键顺序、样例结果与
expected_output.json 一致、同名嵌套字段路径隔离、尾置作废标志的记录末判定
与输出顺序、操作符、CLI 的 JSONL/JSON 输出、根脚本在无 PYTHONPATH 下可运行，
以及大字段流式内存边界。

直接运行（不依赖 pytest 夹具）：

~~~sh
PYTHONPATH=src .venv/bin/python tests/test_event_projection.py
~~~

或用 pytest：

~~~sh
PYTHONPATH=src .venv/bin/pytest tests/test_event_projection.py -q
~~~

内存用例生成约 10 MB、含 3.6 万行被跳过明细的文件，并用 tracemalloc 断言
投影期间 Python 堆峰值远小于文件体积（阈值 96 MiB），证明被跳过的大字段只
流过事件层、已读的小前缀保持有限内存。
