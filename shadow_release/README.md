# shadow_release — 本地影子发布比较

安全组调整 Bandit 规则（严重度、匹配范围）时，历史人工复核结论不能
一律照抄。本脚手架在新配置真正发布前，于本地跑一次"影子发布"：

1. 用**基线 profile**（当前规则）扫描目标代码；
2. 用**影子 profile**（拟发布规则）扫描同一代码；
3. 将影子结果与**复核台账**（ledger）按证据指纹比对，判断原人工
   结论是否仍然适用。

## 判定规则

对每条影子告警：

- `carried`：指纹（test_id + 归一化代码）一致且严重度/置信度未变，
  原结论直接沿用；仅位置漂移（行号变化）不影响沿用。
- `reconfirm`：证据等价但严重度/置信度因规则调整发生变化，原结论
  **不自动沿用**，需人工确认。
- `evidence_changed`：同文件同规则附近位置匹配但代码证据已变，
  需人工复核。
- `new`：台账中无对应记录（通常是规则扩面引入），需人工分诊。

同时输出基线 vs 影子的差异归因：新增（introduced）、消失
（dropped）、严重度变化（severity_changed），以及台账中不再复现的
条目（resolved）。

## Profile 格式

```json
{
  "include": ["B102", "B301", "B602"],
  "exclude": [],
  "severity_overrides": {"B301": "HIGH"}
}
```

## 用法

```bash
# 1. 分别扫描（profile 为上述 JSON）
python -m shadow_release scan --target src/ --profile baseline.json --out /tmp/base.json
python -m shadow_release scan --target src/ --profile shadow.json  --out /tmp/shadow.json

# 2. 与复核台账比对
python -m shadow_release compare \
    --ledger ledger.json --baseline /tmp/base.json --shadow /tmp/shadow.json \
    --out /tmp/report.json
```

台账条目即 `scan` 输出的 finding 加上 `verdict` / `reviewer` /
`note` 字段。

## Demo

```bash
python -m shadow_release.demo.run_demo
```

演示场景：影子 profile 扩大匹配范围（纳入 B602）并把 B301 从 MEDIUM
提到 HIGH。输出展示一条新增真告警（B602，需分诊）、一条位置变了但
证据等价的旧告警（B102，沿用 false_positive 结论）、以及一条严重度
漂移需重新确认的旧告警（B301，不照抄原结论）。

