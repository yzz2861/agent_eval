# 档案传输：迟到业务编号的对象身份延后附着

## 场景

档案传输的 JSON 数组里，每个大对象都带有大段正文与扫描页清单，而业务编号
archive_no 按传输约定写在对象的最后一个字段。读取工具基于 ijson 的流式
事件工作，因此处理早期事件（start_map、传输单号、payload 正文……）时，
业务编号还没有到场。

本示例在不改动 ijson 既有 API 的前提下，新增一个**可选的对象身份延后附着层**：

- 目标对象在 start_map 时就拿到稳定的关联句柄，前段事件保留有限的关联能力；
- 末尾的业务编号到场后绑定身份，并核验它在输入中的结构位置；
- 关联预算超限时返回**可识别的缺失标记**，而不是静默的 None；
- 录下两个同形对象的完整输出序列；迟到编号到场后，前段事件仍能回溯到各自的
  来源对象，同形结构不会串号。

## 实现位置

核心模块是 src/ijson/deferred_identity.py（纯新增，后端无关，建立在
ijson.parse 的 (prefix, event, value) 位置事件之上，python/yajl 各后端
行为一致；不物化大对象载荷，每个目标对象只保留少量关联元数据）。

关键类型与函数：

- DeferredIdentityBinder：事件状态机。process(triple) 把每个解析事件注解为
  CorrelatedEvent(prefix, event, value, object_seq, ref, identity)。
- CorrelationRef(object_seq)：目标对象的稳定关联句柄，object_seq 按
  start_map 顺序单调分配。
- IdentityPosition：记录身份成员的结构位置（prefix、path、member_index、
  event_index、value_event_index、member_count、is_last_member、verified）。
  verify_trailing=True 可核验业务编号是否压尾；on_violation='raise' 时抛出
  IdentityPositionError。
- IdentityMissing：可识别缺失标记，带 reason（budget_exceeded /
  identity_absent / missing）、object_seq、limit；实例为假值，可用
  is_identity_missing() 显式判定，并序列化为
  {"type": "identity_missing", ...}。
- record_correlation(source 或 events, ...)：录制完整 CorrelationTrace，
  其中每条 RecordedEvent 都在流结束后按 ref 回溯到该对象的**最终身份**；
  另有流式的 correlate_events / correlated_parse 与模块 CLI
  python -m ijson.deferred_identity。

## 文件清单

- archive_transfer.json：两个**同形对象**。两者字段顺序与嵌套结构完全一致
  （transfer_no、source_system、department、submitted_at、payload、manifest、
  summary、archive_no），仅取值不同；archive_no 都是第 8 个、也是最后一个
  成员。整份输入产生 172 个解析事件。
- recorded_sequence.json：两个同形对象的 golden 输出序列（含 stats、objects
  身份与位置、全部 172 条带最终归属的事件）。每个对象在编号值到达之前有 83
  个前段事件，全部回溯到 DA-2026-0001 / DA-2026-0002。
- budget_case.json：预算压力场景。外层父对象 item 与嵌套子对象 item.child
  同时打开，而 budget=1。
- budget_sequence.json：上述场景的录制结果。子对象被判定 budget_exceeded，
  其 30 个事件（含迟到的 archive_no 值事件）全部携带可识别缺失标记；子对象
  迟到编号 DA-CHILD-1 仍记入 observed_identity 供诊断；父对象 DA-PARENT-1
  正常绑定，第一个父对象闭合释放槽位后，第二个顺序父对象 DA-PARENT-2 正常
  绑定。
- 仓库根目录 archive_identity.py：领域入口，自动把 src/ 加入 sys.path，
  免安装、免 PYTHONPATH 即可运行。

## 运行方式

领域入口（在仓库根目录）：

~~~sh
.venv/bin/python archive_identity.py record
.venv/bin/python archive_identity.py budget-demo
.venv/bin/python archive_identity.py check
~~~

check 会用当前实现重新录制两份 golden 序列并与提交的 JSON 逐字段比对，用于
确认录下的输出序列没有漂移。

模块 CLI：

~~~sh
PYTHONPATH=src .venv/bin/python -m ijson.deferred_identity \
  --input examples/archive_identity/archive_transfer.json \
  --identity-key archive_no \
  --object-prefix item \
  --verify-trailing \
  --out examples/archive_identity/recorded_sequence.json \
  --stats
~~~

测试（pytest 或直接运行均可，测试文件自带 src 路径引导）：

~~~sh
PYTHONPATH=src .venv/bin/python -m pytest tests/test_deferred_identity.py -q
.venv/bin/python tests/test_deferred_identity.py
~~~

## API 速览

~~~python
from io import BytesIO
from ijson.deferred_identity import record_correlation, is_identity_missing

data = open("examples/archive_identity/archive_transfer.json", "rb").read()
trace = record_correlation(
    BytesIO(data),
    identity_key="archive_no",   # 末尾业务编号的成员名
    object_prefix="item",        # 根数组元素对象的 ijson prefix
    budget=64,                   # 并发真实关联槽位上限
    verify_trailing=True,         # 核验编号是否为对象末字段
)
print(trace.identities())        # ["DA-2026-0001", "DA-2026-0002"]

# 早期事件在录制结果里已经可以对应到来源对象的最终编号
for event in trace.events:
    if event.event == "start_map" and event.prefix == "item":
        print(event.seq, event.identity)

trace.write_json("sequence.json")

# 预算超限：拿到可识别的缺失标记
budget_trace = record_correlation(
    data,
    identity_key="archive_no",
    object_prefix=lambda prefix: prefix in ("item", "item.child"),
    budget=1,
)
missing = budget_trace.objects[1].identity
assert is_identity_missing(missing)
assert missing.reason == "budget_exceeded"
~~~

## 语义约定

- **同形不串号**：object_seq 按目标对象 start_map 的出现顺序分配；事件按最近
  的、带关联记录的对象帧归属。两个同形对象的 (prefix, event) 骨架完全相同，
  但身份分别绑定，录制序列中每条事件的最终 identity 互不混淆。
- **有限关联 + 预算**：预算限制同时打开的真实关联槽位数；超出预算的新对象不
  占用槽位，其全部事件改为携带 IdentityMissing 标记。顺序排列的对象在
  end_map 时释放槽位，因此两个尾置编号对象即使设置 budget=1 也能完整关联
  （测试覆盖这一点）；预算压力主要出现在嵌套/交错对象场景。
- **缺失可识别**：IdentityMissing 是专用类型而非 None 或空字符串，携带原因
  与序号，可被程序显式识别并走降级路径。
- **流式与分块无关**：关联层消费 ijson 位置事件，JSON 分块边界不影响结果；
  测试用逐字节切分的 ijson.from_iter 输入验证了整段与分块录制完全一致。
