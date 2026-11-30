"""Acceptance rehearsal: two constructions the handoff must satisfy.

Scenario A - three modern receivers share capabilities but rank them
differently: the rehearsal must produce ONE approved package whose
algorithm picks follow the caller soft ordering.

Scenario B - the same two modern receivers plus carol, who only
accepts legacy options: no common cipher exists, so the rehearsal
must split into TWO approved packages, and must instead refuse carol
outright when the caller turns "no SHA-1" into a hard limit.

Run with: .venv/bin/python -m presend_rehearsal.acceptance_check
"""

import os

from pgpy.constants import CompressionAlgorithm, HashAlgorithm, SymmetricKeyAlgorithm

from presend_rehearsal import make_fixtures
from presend_rehearsal.rehearsal import (
    Dimension,
    Policy,
    RecipientCaps,
    plan_packages,
    render_report,
)

SYM = SymmetricKeyAlgorithm
HASH = HashAlgorithm
COMP = CompressionAlgorithm


def load_caps(*names):
    caps = []
    for name in names:
        path = os.path.join(make_fixtures.FIXTURES_DIR, "%s.pub.asc" % name)
        with open(path) as fh:
            caps.append(RecipientCaps.from_blob(name, fh.read()))
    return caps


CALLER_SOFT_ORDER = Policy(
    prefer_ciphers=(SYM.AES256, SYM.AES192, SYM.AES128, SYM.CAST5, SYM.TripleDES),
    prefer_hashes=(HASH.SHA512, HASH.SHA384, HASH.SHA256, HASH.SHA1),
    prefer_compression=(COMP.ZLIB, COMP.ZIP, COMP.Uncompressed),
)


def scenario_a():
    result = plan_packages(load_caps("alice", "bob", "dave"), CALLER_SOFT_ORDER)
    assert not result.rejections, result.rejections
    assert len(result.packages) == 1, "shared capability must stay one package"
    package = result.packages[0]
    assert {m.name for m in package.members} == {"alice", "bob", "dave"}
    assert package.chosen[Dimension.CIPHER] is SYM.AES256
    assert package.chosen[Dimension.HASH] is HASH.SHA512
    assert package.chosen[Dimension.COMPRESSION] is COMP.Uncompressed
    print("== Scenario A: shared capability, different priorities ==")
    print(render_report(result))
    print()


def scenario_b():
    result = plan_packages(load_caps("alice", "bob", "carol"), CALLER_SOFT_ORDER)
    assert not result.rejections, result.rejections
    assert len(result.packages) == 2, "legacy-only receiver forces a split"
    by_member = {
        tuple(sorted(m.name for m in p.members)): p for p in result.packages
    }
    modern = by_member[("alice", "bob")]
    legacy = by_member[("carol",)]
    assert modern.chosen[Dimension.CIPHER] is SYM.AES256
    assert modern.chosen[Dimension.HASH] is HASH.SHA512
    assert modern.chosen[Dimension.COMPRESSION] is COMP.ZIP
    assert legacy.chosen[Dimension.CIPHER] is SYM.CAST5
    assert legacy.chosen[Dimension.HASH] is HASH.SHA1
    assert legacy.chosen[Dimension.COMPRESSION] is COMP.ZIP
    print("== Scenario B: legacy-only receiver, split into two packages ==")
    print(render_report(result))
    print()


def scenario_b_hard_limit():
    policy = Policy(
        hard_hashes=frozenset({HASH.SHA256, HASH.SHA384, HASH.SHA512}),
        prefer_ciphers=CALLER_SOFT_ORDER.prefer_ciphers,
        prefer_hashes=CALLER_SOFT_ORDER.prefer_hashes,
        prefer_compression=CALLER_SOFT_ORDER.prefer_compression,
    )
    result = plan_packages(load_caps("alice", "bob", "carol"), policy)
    assert len(result.packages) == 1
    assert {m.name for m in result.packages[0].members} == {"alice", "bob"}
    assert [r.recipient.name for r in result.rejections] == ["carol"]
    assert any("hash" in reason for reason in result.rejections[0].reasons)
    print("== Scenario B with hard limit: SHA-1 banned, carol not approvable ==")
    print(render_report(result))
    print()


if __name__ == "__main__":
    make_fixtures.main()
    scenario_a()
    scenario_b()
    scenario_b_hard_limit()
    print("all acceptance checks passed")
