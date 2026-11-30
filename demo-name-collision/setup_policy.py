#!/usr/bin/env python3
"""生成演示用密钥与三份签名布局（每类下游验收动作一份策略）。

策略要点：每类下游动作（验收测试件 / 验收发布件 / 经审批的跨批复用）
各有一份独立 layout，把"允许的材料身份"和"必须的前置产物"绑定到
具体的工件路径与哈希上。跨批复用只有在存在显式 approve-reuse 步骤
证据时才被第三份 layout 放行。
"""

import os

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)
from securesystemslib.signer import CryptoSigner

from in_toto.models.layout import Inspection, Layout, Step
from in_toto.models.metadata import Metablock

HERE = os.path.dirname(os.path.abspath(__file__))
KEYS_DIR = os.path.join(HERE, "keys")
POLICY_DIR = os.path.join(HERE, "policy")


def gen_functionary(name):
    """生成 ed25519 密钥对：PKCS8/PEM 私钥 + SPKI/PEM 公钥。"""
    priv = Ed25519PrivateKey.generate()
    priv_path = os.path.join(KEYS_DIR, name)
    with open(priv_path, "wb") as f:
        f.write(
            priv.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())
        )
    os.chmod(priv_path, 0o600)
    with open(priv_path + ".pub", "wb") as f:
        f.write(
            priv.public_key().public_bytes(
                Encoding.PEM, PublicFormat.SubjectPublicKeyInfo
            )
        )
    return CryptoSigner(priv)


def as_key_dict(signer):
    d = signer.public_key.to_dict()
    d["keyid"] = signer.public_key.keyid
    return d


def step_build_test(builder_id):
    s = Step(
        name="build-test",
        pubkeys=[builder_id],
        threshold=1,
        expected_command=["sh", "scripts/build_test.sh"],
    )
    s.add_material_rule_from_string("DISALLOW *")
    s.add_product_rule_from_string("CREATE dist-test/app.bin")
    s.add_product_rule_from_string("DISALLOW *")
    return s


def step_test(tester_id):
    s = Step(
        name="test",
        pubkeys=[tester_id],
        threshold=1,
        expected_command=["sh", "scripts/run_tests.sh"],
    )
    s.add_material_rule_from_string(
        "MATCH dist-test/app.bin WITH PRODUCTS FROM build-test"
    )
    # 测试步骤被允许"看到"发布路径（例如对暂存的 RC 做测试），
    # 但步骤级规则不做任何跨工件等价承诺——那只能由验收 inspection 判定。
    s.add_material_rule_from_string("ALLOW dist-release/app.bin")
    s.add_material_rule_from_string("DISALLOW *")
    s.add_product_rule_from_string("CREATE reports/test-report.txt")
    s.add_product_rule_from_string("DISALLOW *")
    return s


def step_build_release(builder_id):
    s = Step(
        name="build-release",
        pubkeys=[builder_id],
        threshold=1,
        expected_command=["sh", "scripts/build_release.sh"],
    )
    s.add_material_rule_from_string("DISALLOW *")
    s.add_product_rule_from_string("CREATE dist-release/app.bin")
    s.add_product_rule_from_string("DISALLOW *")
    return s


def step_approve_reuse(releasemgr_id):
    s = Step(
        name="approve-reuse",
        pubkeys=[releasemgr_id],
        threshold=1,
        expected_command=["sh", "scripts/approve_reuse.sh"],
    )
    s.add_material_rule_from_string(
        "MATCH dist-test/app.bin WITH PRODUCTS FROM build-test"
    )
    s.add_material_rule_from_string(
        "MATCH dist-release/app.bin WITH PRODUCTS FROM build-release"
    )
    s.add_material_rule_from_string("DISALLOW *")
    s.add_product_rule_from_string("CREATE approvals/reuse-approval.json")
    s.add_product_rule_from_string("DISALLOW *")
    return s


def inspection_accept_test():
    i = Inspection(
        name="accept-test-build",
        run=["sh", "-c", "echo '[accept-test] local acceptance checks'"],
    )
    # 验收测试件：测试证据必须覆盖被验收的这个测试件本身。
    # 注意 in-toto 的规则是"消费"语义：同一路径在同一队列里只会被第一条
    # MATCH 消费，因此"证据绑定"放在 materials 队列、"来源绑定"放在
    # products 队列（inspection 会把验收目录的文件同时记为 materials 和
    # products，两个队列各自独立核对）。凡是没被任何 MATCH 消费的工件，
    # 都会被末尾的 DISALLOW * 拦下。
    i.add_material_rule_from_string(
        "MATCH dist-test/app.bin WITH MATERIALS FROM test"
    )
    i.add_material_rule_from_string(
        "MATCH reports/test-report.txt WITH PRODUCTS FROM test"
    )
    i.add_material_rule_from_string("DISALLOW *")
    i.add_product_rule_from_string(
        "MATCH dist-test/app.bin WITH PRODUCTS FROM build-test"
    )
    i.add_product_rule_from_string(
        "MATCH reports/test-report.txt WITH PRODUCTS FROM test"
    )
    i.add_product_rule_from_string("DISALLOW *")
    return i


def inspection_accept_release():
    i = Inspection(
        name="accept-release",
        run=["sh", "-c", "echo '[accept-release] local acceptance checks'"],
    )
    # 验收发布件：测试证据必须按哈希覆盖发布件本身（materials 队列），
    # 只测过同名测试件的证据在这里不被接受。
    i.add_material_rule_from_string(
        "MATCH dist-release/app.bin WITH MATERIALS FROM test"
    )
    i.add_material_rule_from_string(
        "MATCH reports/test-report.txt WITH PRODUCTS FROM test"
    )
    i.add_material_rule_from_string("DISALLOW *")
    i.add_product_rule_from_string(
        "MATCH dist-release/app.bin WITH PRODUCTS FROM build-release"
    )
    i.add_product_rule_from_string(
        "MATCH reports/test-report.txt WITH PRODUCTS FROM test"
    )
    i.add_product_rule_from_string("DISALLOW *")
    return i


def inspection_accept_release_with_reuse():
    i = Inspection(
        name="accept-release-with-approved-reuse",
        run=["sh", "-c", "echo '[accept-release] approved-reuse checks'"],
    )
    # 明确的跨批复用规则：只有在 release manager 签出 approve-reuse
    # 证据（同时绑定被测件与发布件的哈希）时，才允许用测试件的
    # 测试证据给发布件验收。
    i.add_material_rule_from_string(
        "MATCH dist-test/app.bin WITH MATERIALS FROM test"
    )
    i.add_material_rule_from_string(
        "MATCH reports/test-report.txt WITH PRODUCTS FROM test"
    )
    i.add_material_rule_from_string(
        "MATCH dist-test/app.bin WITH MATERIALS FROM approve-reuse"
    )
    i.add_material_rule_from_string(
        "MATCH dist-release/app.bin WITH MATERIALS FROM approve-reuse"
    )
    i.add_material_rule_from_string(
        "MATCH approvals/reuse-approval.json WITH PRODUCTS FROM approve-reuse"
    )
    i.add_material_rule_from_string("DISALLOW *")
    i.add_product_rule_from_string(
        "MATCH dist-test/app.bin WITH PRODUCTS FROM build-test"
    )
    i.add_product_rule_from_string(
        "MATCH dist-release/app.bin WITH PRODUCTS FROM build-release"
    )
    i.add_product_rule_from_string(
        "MATCH reports/test-report.txt WITH PRODUCTS FROM test"
    )
    i.add_product_rule_from_string(
        "MATCH approvals/reuse-approval.json WITH PRODUCTS FROM approve-reuse"
    )
    i.add_product_rule_from_string("DISALLOW *")
    return i


def make_layout(filename, readme, steps, inspections, func_keys, owner):
    layout = Layout(steps=steps, inspect=inspections, readme=readme)
    for kd in func_keys:
        layout.add_functionary_key(kd)
    mb = Metablock(signed=layout)
    mb.create_signature(owner)
    mb.dump(os.path.join(POLICY_DIR, filename))
    print(f"  written: policy/{filename}")


def main():
    os.makedirs(KEYS_DIR, exist_ok=True)
    os.makedirs(POLICY_DIR, exist_ok=True)

    owner = gen_functionary("owner")
    builder = gen_functionary("builder")
    tester = gen_functionary("tester")
    releasemgr = gen_functionary("releasemgr")

    builder_id = builder.public_key.keyid
    tester_id = tester.public_key.keyid
    releasemgr_id = releasemgr.public_key.keyid

    func_keys = [
        as_key_dict(builder),
        as_key_dict(tester),
        as_key_dict(releasemgr),
    ]

    base_steps = [
        step_build_test(builder_id),
        step_test(tester_id),
        step_build_release(builder_id),
    ]

    make_layout(
        "accept-test.layout",
        "下游动作：验收测试孪生件。测试证据必须覆盖 dist-test/app.bin 本身。",
        [base_steps[0], base_steps[1]],
        [inspection_accept_test()],
        func_keys,
        owner,
    )
    make_layout(
        "accept-release.layout",
        "下游动作：验收正式发布件。测试证据必须按哈希覆盖 dist-release/app.bin 本身；"
        "同名测试件的证据不予放行。",
        base_steps,
        [inspection_accept_release()],
        func_keys,
        owner,
    )
    make_layout(
        "accept-release-with-approved-reuse.layout",
        "下游动作：验收正式发布件（显式跨批复用）。仅当存在 release manager 签发的 "
        "approve-reuse 证据、且其同时绑定被测件与发布件哈希时，才允许复用测试证据。",
        base_steps + [step_approve_reuse(releasemgr_id)],
        [inspection_accept_release_with_reuse()],
        func_keys,
        owner,
    )

    print("keys written to keys/ (owner, builder, tester, releasemgr)")


if __name__ == "__main__":
    main()
