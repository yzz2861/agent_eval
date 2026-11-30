# 规则退役预演（离线）

## 结论

本次预演结论为 **HOLD，不建议直接删除三条规则**。

预演采用以下假设，必须在执行前由规则负责人确认：

- 待退役集合是 `tests/data/imports/import_ruleset_pe.yar` 中的 `pe_001`、`pe_002`、`pe_003`。这是当前离线树中唯一明确的“三条规则、同一文件类别”的规则组。
- 交接合同要求覆盖、但当前样本中不出现的类别按 **PE** 处理。仓库里没有合同正文或样本清单，无法从文件本身独立确认这一点。

如果实际待删规则不是这三条，或合同要求的是其他类别，本报告的 ID 和结论不能直接复用。

删除这三条后，PE 的通用格式门仍有结构层面的残余依据，但 PE 的“单节”“`CPlApplet` 导出”“DLL 标志”三个具体维度没有等价替代；合同要求的 PE 类别在无样本情况下也无法被证实。过去零命中不构成无责任或可删除的证据。

## 证据边界

- 仓库只有 YARA 测试夹具：52 个 `.yar` 文件，438 条可解析规则，另有 5 个故意无效的解析夹具。
- 仓库没有 PE/PDF/ELF 等二进制样本，没有扫描命中日志，没有部署清单，也没有交接合同文本或人工覆盖证据。
- 以下事实来自 `plyara.Plyara().parse_string()` 的离线解析结果：规则名、导入、标签、条件项和字符串结构。
- 未运行 YARA、YARA-X 或其他扫描引擎；结构正确不等于运行时检测有效。

## 待退役规则

| 规则 | 文件与行号 | 离线结构中覆盖的判据 | 删除后的直接残余 |
| --- | --- | --- | --- |
| `pe_001` | `tests/data/imports/import_ruleset_pe.yar:5-9` | `pe.number_of_sections == 1`，PE 单节 | 无等价判据 |
| `pe_002` | `tests/data/imports/import_ruleset_pe.yar:11-15` | `pe.exports("CPlApplet")`，特定导出名 | 无等价判据 |
| `pe_003` | `tests/data/imports/import_ruleset_pe.yar:17-21` | `pe.characteristics & pe.DLL`，DLL 标志 | 无等价判据 |

三条规则共享第 3 行的 `import "pe"`，因此它们的模块依赖在结构上是完整的；这不代表 PE 样本覆盖或检测效果已被验证。

## 分类别残余依据

### PE 文件类别门

**已确认的结构依据：**

- `minimal_test2`：`tests/data/issues/issue141.yar:8-10`，条件为 `True and pe.is_pe`，文件第 1 行有 `import "pe"`。它能表达“PE 格式门”，但没有任何检测字符串，不能证明对 PE 威胁的检测覆盖。
- `math_001`：`tests/data/imports/import_ruleset_math.yar:5-8`，先要求 `uint16(0) == 0x5A4D`，再要求熵大于 `7.0`。这是“MZ 头 + 高熵”的窄条件，不是通用 PE 覆盖。
- `SndVol_ANOMALY`：`tests/data/utils/detect_dependencies_ruleset.yar:158-165`，要求文件名 `sndvol.exe`、MZ 头和特定字符串不出现。它是具体样本规则，不是 PE 类别覆盖。

**不能计入已确认依据：**

- `comments1` / `comments2`（`tests/data/core/comments_ruleset.yar:12-15`、`37-41`）虽然出现 MZ、`pe.is_pe` 和 PE 头签名，但该文件没有 `import "pe"`，离线依赖不完整，不能当作可部署的 PE 证据。
- `SIGNATURE_BASE_WEBSHELL_ASP_Encoded_Aspcoding`（`tests/data/issues/issue144.yar:4`）只有 `FILE` 标签；标签不是 PE 格式判断，也没有 PE 模块条件。

**无法证实：**

- 任何 PE 样本上的命中率、漏报率、误报率。当前没有 PE 样本。
- `pe` 模块在目标扫描环境中的版本和行为。
- 这些测试夹具是否被部署、是否属于交接合同范围、是否仍有负责人。
- 零命中是否意味着没有暴露、没有责任或没有合同义务。上述任一结论都不能由零命中推出。

### PE 单节判据

**已确认的剩余依据：** 无。`pe_001` 是唯一直接表达 `pe.number_of_sections == 1` 的规则。

**无法证实：** 合同是否把“单节 PE”作为独立覆盖维度；删除后是否有其他系统在规则库之外承担该判据。

### PE 导出 `CPlApplet`

**已确认的剩余依据：** 无。`meta_test` / `meta_test2`（`tests/data/core/metakv_test.yar:12`、`25`）只检查导出名 `initTest`，不能替代 `CPlApplet`。

**无法证实：** 该导出判据是否仍是合同要求；是否存在规则库外的检测或人工审查流程。

### PE DLL 标志

**已确认的剩余依据：** 无。删除 `pe_003` 后没有其他规则继续检查 `pe.characteristics & pe.DLL`。

**无法证实：** 该判据是否仍被合同、客户或下游流程引用。

### 其他文件类别（本次未退役）

| 类别 | 剩余的结构性依据 | 仍不能证实的部分 |
| --- | --- | --- |
| PDF | `magic_001`（`magic.type()` 包含 `PDF`）和 `magic_002`（`magic.mime_type() == "application/pdf"`），见 `tests/data/imports/import_ruleset_magic.yar:5-15` | `magic`/libmagic 的目标环境行为；当前无 PDF 样本；类型字符串是否足以满足合同 |
| ELF | `elf_001`（单节）和 `elf_002`（`elf.EM_X86_64`），见 `tests/data/imports/import_ruleset_elf.yar:5-15` | `is__elf` 在 `tests/data/utils/detect_dependencies_ruleset.yar` 中被引用但没有定义，相关规则不能算作已确认 ELF 依据；也没有 ELF 样本 |
| Mach-O | `is__osx` 的六个魔数判断，见 `tests/data/utils/detect_dependencies_ruleset.yar:7-16` | 仅有头部魔数，不能证明完整格式覆盖或运行时有效 |
| PNG/JPEG/GIF | `image_filetype` 的三个魔数判断，见 `tests/data/core/condition_ruleset.yar:1-18` | 规则还引用 `$eval`、`$key*`、`@a`、`!a`，本文件未定义这些字符串/变量，属于不自包含的测试夹具 |
| .NET | `dotnet_001` / `dotnet_002`，见 `tests/data/imports/import_ruleset_dotnet.yar:5-16` | 只有模块条件，没有 `.NET` 样本或运行时验证 |
| Android | `androguard_001` / `androguard_002`，见 `tests/data/imports/import_ruleset_androguard.yar:5-16` | 只有模块条件，没有 APK/Android 样本或运行时验证 |
| ASP/WebShell | `issue144` 的 `FILE` 标签和内容字符串，见 `tests/data/issues/issue144.yar:4-54` | `FILE` 标签不是格式门；不能据此证明 PE、PDF 或其他二进制类别覆盖 |

## 为什么不能把零命中当作退役依据

1. 没有命中日志、样本分母、扫描覆盖时间窗或部署状态，零命中没有可解释的分母。
2. 当前样本中不存在目标类别时，规则本来就不会有机会命中；这只能说明样本缺失。
3. 规则可能因导入失败、模块版本不符、扫描器未加载或规则被禁用而零命中，这些都不是“无责任”。
4. 交接合同是覆盖义务，不是命中频率承诺；休眠规则仍可能承担合同要求的兜底覆盖。

## 退役条件

在以下证据到齐前，不应执行批量删除：

- 确认三条规则的准确 ID、部署位置、负责人和合同引用条款。
- 提供人工覆盖证据：目标类别清单、样本或经批准的合成样本、预期命中/不命中结果、扫描器与模块版本。
- 对 PE 类别明确合同要求的是“格式门”还是“检测规则”。若只是格式门，`minimal_test2` 在结构上可作为候选，但它是测试夹具且没有检测逻辑，必须由合同负责人确认。
- 若交接要求 PE 检测覆盖，先增加或保留一个经过样本验证的 PE 规则，再按单条规则灰度退役；不要一次删除三条。
- 在变更记录中明确写出“零命中不等于零责任”，并保留证据来源和日期。

## 复现方式

本次只做了离线解析，没有执行扫描：

```bash
.venv/bin/python - <<'PY'
from pathlib import Path
import plyara

parser = plyara.Plyara()
rules = parser.parse_string(Path('tests/data/imports/import_ruleset_pe.yar').read_text())
for rule in rules:
    print(rule['rule_name'], rule.get('imports', []), rule['condition_terms'])
PY
```
