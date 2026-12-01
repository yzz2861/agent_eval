# Jinja 调用级取值追踪演示（fill_code 邮件谜题）

## 背景

邮件模板里引用了 `email.fill_code`，但业务数据中没有这个字段，邮件却正常发了出去。需要回答两个问题：

1. 这一次取值到底有没有发生（那行模板是否被执行）？
2. 如果发生了，是被 `default` 过滤器兜底，还是字段不存在却在 `StrictUndefined` 下直接报错？

本目录配合 Jinja2 新增的**调用级可选追踪**（`jinja2.tracing`）给出可复现的答案。追踪是渲染调用的可选参数，事件走独立侧信道，**不会进入模板输出**，也**不会改变异常**。

## 运行

```shell
# 在仓库根目录（演示脚本会自动把 ../../src 加入 sys.path）
python examples/tracing_email/run_trace_demo.py
# 或使用仓库虚拟环境
PYTHONPATH=src .venv/bin/python examples/tracing_email/run_trace_demo.py
```

脚本退出码为 0 表示全部断言通过。运行环境统一使用 `StrictUndefined`：正确模板靠 `default` 兜底，报错模板保持原始异常。

## 文件

- `templates/email_broken.html`：场景一。先输出邮件前半部分（收件人、验证码、include 片段、两个渠道循环），第 9 行 `推荐码：{{ email.fill_code }}` 在 `StrictUndefined` 下抛 `UndefinedError`。
- `templates/email_ok.html`：场景二。同一封邮件的正确写法，包含 `default` 兜底、同模板宏、`{% import %}` 跨模板宏、`{% include %}`、循环变量和 `and/or` 短路。
- `templates/email_part.html`：被 include 的片段。
- `templates/email_macros.html`：被 import 的跨模板宏。
- `run_trace_demo.py`：执行两个场景、打印部分输出/异常/完整事件报告并做断言。

## API

```python
from jinja2 import Environment, FileSystemLoader, StrictUndefined
from jinja2.tracing import TraceCollector

env = Environment(loader=FileSystemLoader("templates"), undefined=StrictUndefined)
collector = TraceCollector()
output = env.get_template("email_ok.html").render(email=data, tracer=collector)

for event in collector.events:
    print(event.lineno, event.template, event.path, event.status)
print(collector.format_report())
```

`tracer=` 接受 `TraceCollector`、带 `record(event)` 方法的对象或普通回调；`render` / `render_async` / `generate` / `generate_async` / `stream` 均支持。事件字段见 `docs/tracing.rst`。

## 场景一：渲染一半再抛错

脚本用 `template.generate(tracer=collector)` 逐块消费，捕获异常前已经产出的输出停在：

```text
【邮件通知】
收件人：zhang@example.com <zhang@example.com>
验证码：482913
-- 登录安全通知 --

渠道：短信通道（SMS-01）

渠道：邮件通道（MAIL-02）

推荐码：
```

异常与定位（Jinja 把生成代码帧重写回模板行）：

```text
UndefinedError: 'dict object' has no attribute 'fill_code'
重写后的模板定位: .../templates/email_broken.html, 9, 'top-level template code'
```

追踪的最后一个事件就是失败的那次取值：

```text
#20  attr  email_broken.html:9  email.fill_code  undefined  'dict object' has no attribute 'fill_code'
最后一次取值: attr 'email.fill_code' @ email_broken.html:9 status=undefined
```

结论：第 9 行**确实走到了**，`email.fill_code` 访问返回了 `StrictUndefined`（访问本身不抛），随后输出阶段 `str()` 触发原始 `UndefinedError`。追踪完整保留了 include（`email_part.html:1`）和两轮循环（`item.name`/`item.code`）的事件。

## 场景二：正确模板

渲染成功，输出包含 `推荐码：未提供（default 兜底）`。关键事件链：

```text
#39  attr    email_ok.html:14  email.fill_code  undefined  'dict object' has no attribute 'fill_code'
#40  default email_ok.html:14  email.fill_code  applied    default filter returned '未提供（default 兜底）'
...
#46  attr    email_ok.html:18  email.fill_code  undefined  'dict object' has no attribute 'fill_code'
#47  default email_ok.html:18  email.fill_code  applied    default filter returned '默认推荐码'
```

短路与分支证据：

```text
第 15 行 notify=False 的 if 条件中，email.fill_code 取值次数 = 0（短路，未走到）
第 18 行 or 右侧 email.fill_code 取值次数 = 1（announce 为空串，继续求值并由 default 兜底）
跨模板导入宏事件: [('channel', 'email_macros.html', 1), ('channel.name', 'email_macros.html', 1),
                  ('channel', 'email_macros.html', 1), ('channel.code', 'email_macros.html', 1)]
同模板内联宏事件: [('channel.name', 19), ('channel.code', 19)]
```

循环中 `{% if item.enabled and item.fill_code %}` 也体现了短路：第一个渠道 `enabled=False`，条件中的 `item.fill_code` 不产生事件；第二个渠道 `enabled=True` 才记录该取值，并在函数体第 11 行再次取值输出 `FC-MAIL-9`。

脚本末尾的 15 项断言全部 PASS，包括：带追踪与不带追踪输出完全一致、输出不含追踪数据、StrictUndefined 异常类型/消息不变、跨调用 collector 互不串扰。

## 测试

```shell
PYTHONPATH=src .venv/bin/python -m pytest tests/test_tracing.py -q
```

`tests/test_tracing.py` 覆盖路径/模板/行号、include、同模板与跨模板宏、循环、default 关联事件、布尔短路、StrictUndefined 原异常与最后事件、调用级隔离、回调式 tracer、stream/generate 与 async。

