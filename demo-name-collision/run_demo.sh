#!/bin/bash
# 演示：两个"碰巧同名"的工件（dist-test/app.bin 与 dist-release/app.bin），
# 有人把已验证的测试证据拿去给发布件验收。in-toto 的本地 link 核对按
# 下游动作类别绑定材料身份与前置产物，只有显式跨批复用规则才放行。
set -u

DEMO="$(cd "$(dirname "$0")" && pwd)"
BIN="$DEMO/../.venv/bin"
PY="$BIN/python"
IRUN="$BIN/in-toto-run"
IVERIFY="$BIN/in-toto-verify"
KEYS="$DEMO/keys"
POLICY="$DEMO/policy"

say() { echo; echo "== $* =="; }

cd "$DEMO"
rm -rf keys policy chain staging evidence links verify
mkdir -p evidence/fake-replay evidence/fake-squat links

say "0. 生成密钥与三份签名布局（每类下游验收动作一份策略）"
"$PY" setup_policy.py || exit 1

say "1. 执行真实供应链：build-test -> test -> build-release -> approve-reuse"
mkdir -p chain/scripts
cp scripts/*.sh chain/scripts/
(
  set -e
  cd chain
  "$IRUN" -n build-test --signing-key "$KEYS/builder" -p dist-test/app.bin -- sh scripts/build_test.sh
  "$IRUN" -n test --signing-key "$KEYS/tester" -m dist-test/app.bin -p reports/test-report.txt -- sh scripts/run_tests.sh
  "$IRUN" -n build-release --signing-key "$KEYS/builder" -p dist-release/app.bin -- sh scripts/build_release.sh
  "$IRUN" -n approve-reuse --signing-key "$KEYS/releasemgr" -m dist-test/app.bin dist-release/app.bin -p approvals/reuse-approval.json -- sh scripts/approve_reuse.sh
) || exit 1
cp chain/*.link links/
echo "两个同名工件 app.bin 的实际 sha256（同名不同物）："
shasum -a 256 chain/dist-test/app.bin chain/dist-release/app.bin

say "2. 准备两份'签好的假 link'（签名者都是被授权的 tester）"
# 假 link ① 重放：把真实的 test link 原样拿给发布验收当证据
cp links/test.*.link evidence/fake-replay/
cp links/build-test.*.link links/build-release.*.link evidence/fake-replay/
# 假 link ② 同名占位：发布路径上还残留测试件时签出的 test link
mkdir -p staging/dist-test staging/dist-release staging/scripts
cp chain/dist-test/app.bin staging/dist-test/app.bin
cp chain/dist-test/app.bin staging/dist-release/app.bin
cp scripts/run_tests.sh staging/scripts/
(
  set -e
  cd staging
  "$IRUN" -n test --signing-key "$KEYS/tester" -m dist-test/app.bin dist-release/app.bin -p reports/test-report.txt -- sh scripts/run_tests.sh
) || exit 1
cp staging/test.*.link evidence/fake-squat/
cp links/build-test.*.link links/build-release.*.link evidence/fake-squat/
echo "evidence/fake-replay/ : 假 link ①（真实 test link 的跨上下文重放）"
echo "evidence/fake-squat/  : 假 link ②（步骤名/材料名都对，哈希是旧测试件的）"

say "3. 表面核验：两份假 link 的签名与步骤名都正确"
"$PY" check_fake_links.py || exit 1

RESULTS_OK=0
RESULTS_BAD=0
RC=0

run_verify() { # $1=layout $2=verifydir $3=linkdir $4=logfile
  ( cd "$2" && "$IVERIFY" -l "$1" --verification-keys "$KEYS/owner.pub" --link-dir "$3" ) > "$4" 2>&1
  return $?
}

expect() { # $1=expected_rc $2=logfile
  if [ "$RC" -eq "$1" ]; then
    RESULTS_OK=$((RESULTS_OK+1))
    if [ "$1" -eq 0 ]; then
      echo "  => 验证通过（符合预期）"
    else
      echo "  => 被拒绝（符合预期）"
      grep -E "in-toto-verify" "$2" | head -2 | sed 's/^/     /'
    fi
  else
    RESULTS_BAD=$((RESULTS_BAD+1))
    echo "  => 意外结果：退出码 ${RC}（预期 $1），完整日志见 $2"
  fi
}

say "4. 场景 S0（基线）：测试件验收 + 真实证据 -> 应通过"
mkdir -p verify/s0
cp -r chain/dist-test chain/reports verify/s0/
run_verify "$POLICY/accept-test.layout" "$DEMO/verify/s0" "$DEMO/links" "$DEMO/verify/s0.log"
RC=$?
expect 0 "$DEMO/verify/s0.log"

say "5. 场景 S1（攻击）：假 link ① 重放给发布件验收 -> 应拒绝"
mkdir -p verify/s1
cp -r chain/dist-release chain/reports verify/s1/
run_verify "$POLICY/accept-release.layout" "$DEMO/verify/s1" "$DEMO/evidence/fake-replay" "$DEMO/verify/s1.log"
RC=$?
expect 1 "$DEMO/verify/s1.log"

say "6. 场景 S1c（对照）：同一份假 link ① 在其本来上下文（测试件验收）-> 应通过"
mkdir -p verify/s1c
cp -r chain/dist-test chain/reports verify/s1c/
run_verify "$POLICY/accept-test.layout" "$DEMO/verify/s1c" "$DEMO/evidence/fake-replay" "$DEMO/verify/s1c.log"
RC=$?
expect 0 "$DEMO/verify/s1c.log"

say "7. 场景 S2（攻击）：假 link ② 同名占位 -> 应拒绝"
mkdir -p verify/s2
cp -r chain/dist-release chain/reports verify/s2/
run_verify "$POLICY/accept-release.layout" "$DEMO/verify/s2" "$DEMO/evidence/fake-squat" "$DEMO/verify/s2.log"
RC=$?
expect 1 "$DEMO/verify/s2.log"

say "8. 场景 S3（合法）：显式跨批复用（approve-reuse 证据齐全）-> 应通过"
mkdir -p verify/s3
cp -r chain/dist-test chain/dist-release chain/reports chain/approvals verify/s3/
run_verify "$POLICY/accept-release-with-approved-reuse.layout" "$DEMO/verify/s3" "$DEMO/links" "$DEMO/verify/s3.log"
RC=$?
expect 0 "$DEMO/verify/s3.log"

say "总结"
echo "符合预期: $RESULTS_OK / $((RESULTS_OK+RESULTS_BAD))"
if [ "$RESULTS_BAD" -ne 0 ]; then
  echo "有意外的验证结果，请检查 verify/*.log"
  exit 1
fi
echo "全部场景符合预期。"
