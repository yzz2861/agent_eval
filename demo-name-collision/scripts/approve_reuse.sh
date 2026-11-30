#!/bin/sh
# release manager 的显式跨批审批：把"被测件哈希 -> 发布件哈希"的等价决定
# 写进审批单，由 approve-reuse 步骤的 link 签名固定下来
set -eu
mkdir -p approvals
T=$(shasum -a 256 dist-test/app.bin | awk '{print $1}')
R=$(shasum -a 256 dist-release/app.bin | awk '{print $1}')
cat > approvals/reuse-approval.json <<EOF
{
  "statement": "explicit cross-approval: test evidence for the tested twin is accepted for the release artifact",
  "tested_sha256": "$T",
  "released_sha256": "$R",
  "approved_by": "release-manager"
}
EOF
