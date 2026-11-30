# 同名工件证据错配：in-toto 本地 link 核对演示

## 场景

供应链里有两个"碰巧同名"的工件，都叫 app.bin：

- dist-test/app.bin —— 测试孪生件，跑过完整测试，有 tester 签名的 test link 作证；
- dist-release/app.bin —— 正式发布件，内容不同（哈希不同），从未被测过。

有人把"已验证的测试产物"的证据（test link）拿去给发布工件做验收。本演示用
in-toto 的本地 link 核对（in-toto-verify，全程离线、不依赖外部密钥信息）展示：

1. 每类下游动作各有一份签名布局（policy/*.layout），把允许的材料身份和
   前置产物绑定到具体工件路径与哈希；
2. 两份"签好的假 link"——签名有效、步骤名正确——但证据不覆盖新产物，验收被拒；
3. 只有显式的跨批复用规则（approve-reuse 步骤 + 专用布局）才放行跨工件复用。

## 运行

    ./run_demo.sh

脚本流程：生成密钥与三份签名布局，用 in-toto-run 执行真实供应链并逐步签 link，
构造两份假 link，然后跑 5 个验证场景。全部符合预期时退出码为 0。
依赖仓库自带 .venv 里的 in-toto 3.0（in-toto-run / in-toto-verify）。

## 角色与密钥（keys/）

- owner：布局签发者，其公钥是验收方的信任根（--verification-keys）
- builder：构建测试件与发布件（build-test / build-release 步骤）
- tester：执行测试并签 test link
- releasemgr：签发跨批复用审批（approve-reuse 步骤）

## 三份布局（每类下游动作一份策略）

- policy/accept-test.layout（验收测试件）
  关键规则：MATCH dist-test/app.bin WITH MATERIALS FROM test
  —— 测试证据必须覆盖被验收的这个测试件本身。
- policy/accept-release.layout（验收发布件）
  关键规则：MATCH dist-release/app.bin WITH MATERIALS FROM test
  —— 只测过同名测试件的证据不予放行。
- policy/accept-release-with-approved-reuse.layout（显式跨批复用）
  要求 approve-reuse 步骤的签名证据同时绑定两个哈希：
  MATCH dist-test/app.bin WITH MATERIALS FROM approve-reuse、
  MATCH dist-release/app.bin WITH MATERIALS FROM approve-reuse、
  MATCH approvals/reuse-approval.json WITH PRODUCTS FROM approve-reuse。

## 两份假 link（签名和步骤名都对，证据不覆盖新产物）

- 假 link ①（evidence/fake-replay/）：把真实的 test link 原样复制到发布验收的
  证据目录。它是对测试件的真实证据，签名有效、步骤名 test 正确——但材料里只有
  dist-test/app.bin，从未覆盖 dist-release/app.bin。
- 假 link ②（evidence/fake-squat/）：在发布路径上还残留测试件时，用 tester 密钥
  对 dist-release/app.bin 签出的 test link。签名有效、步骤名正确、材料路径名也
  对——但记录的哈希是旧测试件的，与真正的发布件不符。

check_fake_links.py 独立核验两者的"表面信息"（签名 + 步骤名），全部通过；
拦截发生在 in-toto-verify 的工件规则核对阶段。

## 五个场景

- S0 基线：测试件 + 真实证据 -> 通过
- S1 攻击：假 link ① 给发布件验收 -> 拒绝（证据未覆盖 dist-release/app.bin）
- S1c 对照：同一份 link 在其本来上下文 -> 通过（证明"签名和步骤名都对"）
- S2 攻击：假 link ② -> 拒绝（哈希不符）
- S3 合法：approve-reuse 证据齐全 -> 通过（唯一的跨批复用通道）

失败时的典型报错：

    RuleVerificationError: 'DISALLOW *' matched the following artifacts: ['dist-release/app.bin']

含义：发布件没有被任何证据规则"认领"——测试证据不覆盖它。

## 实现要点：in-toto 规则的消费语义

in-toto 的工件规则是防火墙式消费语义：每个队列（materials / products）里，
同一路径只会被第一条匹配的 MATCH 消费；只有 DISALLOW（发现未被消费的工件）
和 REQUIRE（找不到要求的工件）会报错。因此本演示的策略：

- "证据绑定"（MATCH <工件> WITH MATERIALS FROM test）放在 inspection 的
  expected_materials；
- "来源绑定"（MATCH <工件> WITH PRODUCTS FROM build-*）放在 expected_products；
- 验收目录的文件会被 inspection 同时记为 materials 和 products，两个队列各自
  独立核对，同一路径由此获得双重约束；
- 每条规则列表末尾的 DISALLOW * 把"证据没覆盖到的工件"变成硬失败。

若把两条 MATCH 写进同一队列，第一条消费掉路径后第二条形同虚设——这是设计
此类策略时最容易踩的坑。

## 目录

- setup_policy.py —— 生成密钥与三份签名布局
- check_fake_links.py —— 核验假 link 的签名与步骤名
- run_demo.sh —— 编排完整演示（可重复运行，先清理再重建）
- scripts/ —— 供应链各步骤实际执行的命令
- keys/ policy/ chain/ links/ evidence/ verify/ —— 运行生成物
