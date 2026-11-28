# PE 离线发布前核销服务

两个地区共同发行同一个 Windows 驱动包：一个地区按**长期保障级别**验收，
另一个地区**仅允许短期试用**。本服务在 WinPE 离线环境下做发布前核销，
依据三类证据推断各地区的哪些发版可以**独立成交**：

1. **可信制品身份** — 签名者须在离线信任库内、证书链锚定可信根、
   制品摘要与信任库登记值一致。
2. **文件版本声明** — 只证明“发的是哪个版本”。它属于文件属性，
   即使版本串自称长期保障（如 `long_term_servicing`），**也不构成保障证明**。
3. **可使用许可** — 必须覆盖该地区、类型匹配（长期保障地区要 `guarantee`，
   试用地区要 `trial`）、在有效期内、由可信机构签发。

长期保障地区还须出示**独立的保障凭证**（维保/保障证据），且保障覆盖期
不短于地区要求的最短天数（自发版日起算）。

## 判定结果

- `settle_ok`：证据齐备，该地区可独立成交。
- `settle_blocked`：仍欠证明，报告逐项列出 `missing_proofs`。
- `expired`：关键凭证已到期，按 `expiry_handling.on_expiry` 执行。

## 到期处理

- 短期试用地区：`revoke_and_block_settlement`，许可到期即吊销并禁止成交。
- 长期保障地区：`suspend_settlement_until_renewed`，保障或许可到期即暂停，
  续期凭证核销通过后恢复。

## 用法

```bash
python3 -m pe_release_clearance examples/manifest.json --as-of 2026-11-29
python3 -m unittest discover -s tests -v
```

清单格式见 `examples/manifest.json`：一次发版（制品身份、文件版本声明、
许可、保障凭证）+ 两个地区的验收策略 + 离线信任库。
