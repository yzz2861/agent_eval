#!/usr/bin/env python3
"""独立核验两份"假 link"的表面信息：签名有效、步骤名正确。

这一步只检查密码学与命名——它们全部通过；真正的拦截发生在
in-toto-verify 对工件规则（材料身份/哈希绑定）的本地核对上。
"""

import glob
import os
import sys

from in_toto.models._signer import load_public_key_from_file
from in_toto.models.metadata import Metablock

HERE = os.path.dirname(os.path.abspath(__file__))


def main():
    tester_key = load_public_key_from_file(os.path.join(HERE, "keys", "tester.pub"))

    cases = [
        ("假 link ①（重放真实 test link）", "evidence/fake-replay/test.*.link"),
        ("假 link ②（同名占位 test link）", "evidence/fake-squat/test.*.link"),
    ]
    ok = True
    for label, pattern in cases:
        paths = glob.glob(os.path.join(HERE, pattern))
        if not paths:
            print(f"{label}: 找不到 link 文件（先运行 run_demo.sh）")
            ok = False
            continue
        link = Metablock.load(paths[0])
        try:
            link.verify_signature(tester_key)
            sig_status = "签名有效"
        except Exception as e:  # noqa: BLE001
            sig_status = f"签名无效: {e}"
            ok = False
        name = link.signed.name
        materials = sorted(link.signed.materials.keys())
        if name != "test":
            ok = False
        print(f"{label}")
        print(f"  签名核验: {sig_status}")
        print(f"  步骤名:   {name!r}（布局要求 'test'）")
        print(f"  记录的材料: {materials}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
