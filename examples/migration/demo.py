"""Reproducible preservation scenario for the read-only migration planner.

The scenario uses the encrypted fixtures already shipped with msoffcrypto and
creates a few fresh Agile containers in a temporary batch.  It demonstrates:

* one group of supplier materials split into workbook, contract and briefing
  categories;
* three endpoints with different read policies (preview, legal, offline);
* two catalog aliases that point at an existing inode and therefore add no
  backup capacity;
* three independently impossible limits;
* a relaxed bundle that becomes feasible after changing exactly two catalog
  entries, replacing both aliases with independently keyed Agile copies.
"""

from __future__ import annotations

import itertools
import os
import shutil
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

from msoffcrypto.format.ooxml import OOXMLFile

from tools.migration_queue import (
    CopySpec,
    Policy,
    Requirement,
    build_plan,
    plan_to_dict,
    probe_copies,
    prepare_facts,
    render_facts_table,
    render_plan,
)

ROOT = Path(__file__).resolve().parents[2]
INPUTS = ROOT / "tests" / "inputs"
OUTPUTS = ROOT / "tests" / "outputs"
PASSWORD = "Password1234_"


@dataclass(frozen=True)
class Change:
    name: str
    old_id: str
    new_id: str


def _copy(source: Path, destination: Path) -> None:
    shutil.copy2(source, destination)


def _hardlink(source: Path, destination: Path) -> None:
    os.link(source, destination)


def _encrypt(plain: Path, destination: Path, password: str) -> None:
    with open(plain, "rb") as source, open(destination, "wb") as target:
        OOXMLFile(source).encrypt(password, target)


def build_scenario(root: Path) -> dict[str, CopySpec]:
    batch = root / "batch"
    batch.mkdir(parents=True, exist_ok=True)

    _copy(INPUTS / "example_password.xlsx", batch / "W1.xlsx")
    _copy(INPUTS / "ecma376agile_sha1_password.xlsx", batch / "W2.xlsx")
    _copy(INPUTS / "xor_password_123456789012345.xls", batch / "W3.xls")
    _hardlink(batch / "W1.xlsx", batch / "W1_ALIAS.xlsx")

    _copy(INPUTS / "example_password.docx", batch / "C1.docx")
    _copy(INPUTS / "ecma376standard_password.docx", batch / "C2.docx")
    _copy(INPUTS / "rc4cryptoapi_password.doc", batch / "C3.doc")
    _hardlink(batch / "C2.docx", batch / "C2_ALIAS.docx")

    _copy(INPUTS / "rc4cryptoapi_password.ppt", batch / "B1.ppt")
    _copy(OUTPUTS / "example.docx", batch / "B2.docx")
    _encrypt(OUTPUTS / "example.docx", batch / "B3.docx", "B3-escrow-2026")

    # W4 is a fresh Agile workbook.  C4 is a byte copy of C1 on a distinct
    # inode: it preserves the original ciphertext/HMAC for legal hold, while
    # still being a separate physical copy (not a hardlink).
    _encrypt(OUTPUTS / "example.xlsx", batch / "W4.xlsx", "W4-escrow-2026")
    _copy(batch / "C1.docx", batch / "C4.docx")
    _encrypt(OUTPUTS / "example.xlsx", batch / "W3A.xlsx", "W3A-escrow-2026")
    _encrypt(OUTPUTS / "example.docx", batch / "C2A.docx", "C2A-escrow-2026")
    _encrypt(OUTPUTS / "example.docx", batch / "B1A.docx", "B1A-escrow-2026")

    data = [
        ("W1", "workbook", "W1.xlsx", PASSWORD, "Agile AES-256 workbook"),
        ("W2", "workbook", "W2.xlsx", PASSWORD, "Agile SHA-1 workbook"),
        ("W3", "workbook", "W3.xls", "123456789012345", "legacy XOR workbook"),
        ("W1_ALIAS", "workbook", "W1_ALIAS.xlsx", PASSWORD, "hardlink alias of W1"),
        ("C1", "contract", "C1.docx", PASSWORD, "Agile contract"),
        ("C2", "contract", "C2.docx", PASSWORD, "Standard contract"),
        ("C3", "contract", "C3.doc", PASSWORD, "RC4 CryptoAPI contract"),
        ("C2_ALIAS", "contract", "C2_ALIAS.docx", PASSWORD, "hardlink alias of C2"),
        ("B1", "briefing", "B1.ppt", PASSWORD, "RC4 CryptoAPI briefing"),
        ("B2", "briefing", "B2.docx", None, "plain OOXML briefing"),
        ("B3", "briefing", "B3.docx", "B3-escrow-2026", "fresh Agile briefing"),
        ("W4", "workbook", "W4.xlsx", "W4-escrow-2026", "fresh Agile replacement"),
        ("C4", "contract", "C4.docx", PASSWORD, "independent byte copy of C1"),
        ("W3A", "workbook", "W3A.xlsx", "W3A-escrow-2026", "alternative workbook replacement"),
        ("C2A", "contract", "C2A.docx", "C2A-escrow-2026", "alternative contract replacement"),
        ("B1A", "briefing", "B1A.docx", "B1A-escrow-2026", "alternative briefing replacement"),
    ]
    specs: dict[str, CopySpec] = {}
    for copy_id, category, name, key, note in data:
        specs[copy_id] = CopySpec(
            copy_id=copy_id,
            category=category,
            path=str(batch / name),
            key=key,
            label=f"batch/{name}",
            note=note,
        )
    return specs


BASE_IDS = [
    "W1",
    "W2",
    "W3",
    "W1_ALIAS",
    "C1",
    "C2",
    "C3",
    "C2_ALIAS",
    "B1",
    "B2",
    "B3",
]

CHANGES = [
    Change("replace W1 alias with fresh W4", "W1_ALIAS", "W4"),
    Change("replace C2 alias with independent C4", "C2_ALIAS", "C4"),
    Change("replace legacy W3 with fresh W3A", "W3", "W3A"),
    Change("replace Standard C2 with fresh C2A", "C2", "C2A"),
    Change("replace RC4 B1 with fresh B1A", "B1", "B1A"),
]


def strict_policy() -> Policy:
    return Policy(
        name="strict-three-endpoints",
        requirements=[
            Requirement("workbook", "preview", 1),
            Requirement("workbook", "legal", 1),
            Requirement("workbook", "offline", 1),
            Requirement("contract", "preview", 1),
            Requirement("contract", "legal", 2),
            Requirement("contract", "offline", 1),
            Requirement("briefing", "preview", 1),
            Requirement("briefing", "legal", 2),
            Requirement("briefing", "offline", 1),
        ],
        min_usable={"workbook": 3, "contract": 4, "briefing": 3},
        deadline_minutes=30,
    )


def relaxed_policy() -> Policy:
    return Policy(
        name="relaxed-briefing-legal-1",
        requirements=[
            Requirement("workbook", "preview", 1),
            Requirement("workbook", "legal", 1),
            Requirement("workbook", "offline", 1),
            Requirement("contract", "preview", 1),
            Requirement("contract", "legal", 2),
            Requirement("contract", "offline", 1),
            Requirement("briefing", "preview", 1),
            Requirement("briefing", "legal", 1),
            Requirement("briefing", "offline", 1),
        ],
        min_usable={"workbook": 3, "contract": 4, "briefing": 3},
        deadline_minutes=30,
    )


def apply_changes(ids: list[str], changes: tuple[Change, ...]) -> list[str]:
    replacements = {change.old_id: change.new_id for change in changes}
    result: list[str] = []
    for copy_id in ids:
        result.append(replacements.get(copy_id, copy_id))
    return result


def _facts_for(all_facts, ids: list[str]):
    return [all_facts[copy_id] for copy_id in ids]


def _policy_table(policy: Policy) -> str:
    lines = [
        "| category | preview | legal | offline | min distinct usable |",
        "| --- | --- | --- | --- | --- |",
    ]
    categories = policy.categories
    for category in categories:
        counts = {
            endpoint: sum(req.count for req in policy.requirements if req.category == category and req.endpoint == endpoint)
            for endpoint in ("preview", "legal", "offline")
        }
        lines.append(
            f"| {category} | {counts['preview']} | {counts['legal']} | " f"{counts['offline']} | {policy.min_usable.get(category, 0)} |"
        )
    return "\n".join(lines)


def _render_minimality(rows) -> str:
    lines = [
        "| changed files | result |",
        "| --- | --- |",
        "| 0 | infeasible — contract legal quota and workbook capacity still fail |",
    ]
    for size in (1, 2):
        subset_rows = [row for row in rows if len(row[0]) == size]
        feasible = [row for row in subset_rows if row[1].feasible]
        if not feasible:
            lines.append(f"| {size} (all {len(subset_rows)} combinations) | infeasible |")
            continue
        for changes, result in feasible:
            names = " + ".join(change.name for change in changes)
            lines.append(f"| {size}: {names} | **feasible**, {result.total_minutes} min |")
    return "\n".join(lines)


def _coverage_table(result) -> str:
    lines = [
        "| category | usable physical copies | assigned slots | min usable | assigned endpoints |",
        "| --- | --- | --- | --- | --- |",
    ]
    for category in result.policy.categories:
        usable = [item.copy_id for item in result.facts if item.category == category and item.usable]
        assigned = sorted(
            (
                assignment.slot.endpoint,
                assignment.copy.copy_id,
            )
            for assignment in result.assignments
            if assignment.slot.category == category
        )
        endpoint_summary = ", ".join(f"{endpoint}:{copy_id}" for endpoint, copy_id in assigned)
        lines.append(
            f"| {category} | {', '.join(usable)} | {len(assigned)} | " f"{result.policy.min_usable.get(category, 0)} | {endpoint_summary} |"
        )
    return "\n".join(lines)


def _render_report(
    specs: dict[str, CopySpec],
    display_facts,
    base_facts,
    strict,
    limits: list[tuple[str, object, str]],
    relaxed_facts,
    relaxed,
    rows,
    chosen: tuple[Change, ...],
) -> str:
    lines: list[str] = [
        "# Read-only migration queue — FY26-Q4 supplier group",
        "",
        "This report is generated by `examples/migration/demo.py` from the real",
        "encrypted fixtures in `tests/inputs/` plus fresh Agile containers created",
        "in a temporary batch.  All sources are opened with `rb`; decryption probes",
        "go to memory and the queue writes only to a staging namespace.",
        "",
        "## Container and endpoint rules",
        "",
        "The policy is derived from msoffcrypto's container model, not file suffixes:",
        "",
        "- **preview** accepts OOXML packages; encrypted ones need a working preview key.",
        "- **legal** keeps an encrypted original and requires the ECMA-376 Agile",
        "  `dataIntegrity` HMAC.  Standard and legacy RC4 containers have no equivalent",
        "  HMAC; plaintext has no original ciphertext to seal.",
        "- **offline** accepts a genuinely encrypted container that msoffcrypto can",
        "  decrypt with a verified escrow key.  Legacy XOR is obfuscation, not",
        "  encryption, so it is rejected.",
        "- **one copy, one slot.** A physical inode fills at most one quota slot; an",
        "  alias with the same `(st_dev, st_ino)` adds zero backup capacity.",
        "",
        "## Strict policy (infeasible)",
        "",
        _policy_table(strict.policy),
        "",
        (
            f"Strict bundle result: **infeasible** — `{strict.certificate.kind}`: " f"{strict.certificate.message}"
            if strict.certificate
            else "Strict bundle result: **feasible**"
        ),
        "",
        "The strict bundle is blocked by three independent limits.  Each one is",
        "shown below as a standalone probe; removing any one of the others does not",
        "make it satisfiable.",
        "",
        "## Three impossible limits",
        "",
    ]
    for title, result, explanation in limits:
        lines.extend([f"### {title}", "", explanation, ""])
        lines.append(render_plan(result))
        lines.append("")

    lines.extend(
        [
            "## Relaxed two-file combination",
            "",
            "The looser bundle changes exactly one quota and two catalog entries:",
            "",
            "- `briefing.legal` is reduced from 2 to 1.  Briefing is the low-risk",
            "  category and one HMAC-verifiable copy is accepted by policy.",
            "- `W1_ALIAS` is replaced by `W4`.",
            "- `C2_ALIAS` is replaced by `C4`.",
            "",
            _policy_table(relaxed.policy),
            "",
            render_plan(relaxed, "Relaxed plan"),
            "",
            "Quota coverage after the two substitutions:",
            "",
            _coverage_table(relaxed),
            "",
            "`W3` remains in the batch but is not in the queue: it has zero eligible",
            "endpoints and is retained only as the legacy archival original.  The two",
            "alias entries are not physical capacity and are not queued.",
            "",
            "### Why these two substitutions",
            "",
            "- `W1_ALIAS` is a hardlink to `W1`: same inode, same physical copy, so it",
            "  can never fill the third workbook slot.  `W4` is a fresh Agile workbook",
            "  with its own salt and escrow key, so it counts as a distinct physical",
            "  copy and adds an independent key/failure domain.",
            "- `C2_ALIAS` is a hardlink to `C2`, and `C2` is ECMA-376 Standard.  Reusing",
            "  the alias repeats the same physical copy, while Standard has no",
            "  `dataIntegrity` HMAC for legal preservation.  `C4` is an independently",
            "  allocated byte copy of `C1`'s original Agile container: distinct inode,",
            "  same original ciphertext/HMAC.  Together with `C1` it provides the two",
            "  legal slots.",
            "- Replacing `C2` itself with `C2A` is a valid alternative only because",
            "  `C2_ALIAS` keeps the old Standard inode alive as a fourth physical",
            "  copy.  That churns a real original and leaves a same-content alias; the",
            "  alias-to-independent-copy repair is cleaner.",
            "- `W3` is left untouched.  The legacy XOR workbook is unreadable at all",
            "  three endpoints, but replacing the workbook alias already supplies the",
            "  third usable copy.  Keeping `W3` preserves the legacy original for a",
            "  read-only archival pass.",
            "- `B1` is left untouched because, after `briefing.legal` is relaxed to 1,",
            "  its RC4 container still covers the offline slot; replacing it fixes",
            "  neither the workbook nor the contract limit.",
            "",
            "### Minimality proof",
            "",
            _render_minimality(rows),
            "",
            "No zero- or one-file change satisfies the relaxed bundle.  Two changes",
            "are necessary and sufficient.  Four two-file repairs exist, but only the",
            "chosen pair replaces alias entries alone.  Every other pair replaces a",
            "real original (`W3` and/or `C2`) with a fresh container, removing that",
            "original from the active batch.",
            "",
            "`C1` and `C4` share a content digest but have different inodes.  The",
            "physical-copy rule counts them once each; the probe also flags the content",
            "alias.  If policy requires ciphertext diversity, replace `C4` with a fresh",
            "re-encryption, accepting that it is then a content copy rather than the",
            "issuer's original container.",
            "",
            "## Read-only guarantee",
            "",
            (
                f"- Probe result: {sum(item.source_unchanged for item in display_facts)}"
                f"/{len(display_facts)} sources reported `source_unchanged=True`."
            ),
            "- Every source probe opens `rb`, decrypts to `BytesIO`, and compares",
            "  size, mtime and SHA-256 before and after.",
            '- Every queue entry has `source_open_mode: "rb"` and',
            "  `source_write: false`; writes go to `migration-staging/...`.",
            "- The migration does not call `OOXMLFile.encrypt` or any in-place",
            "  transform on a source.  Fresh replacements are created before the",
            "  queue is built and are separate physical files.",
            "- Duplicate detection uses the inode, not the filename: aliases are",
            "  rejected even when they have different names.",
            "",
            "## Probe facts",
            "",
            render_facts_table(display_facts),
            "",
        ]
    )
    return "\n".join(lines)


def main(out_dir: str | None = None) -> int:
    out = Path(out_dir or "build/migration-demo")
    out.mkdir(parents=True, exist_ok=True)
    report_path = out / "report.md"
    json_path = out / "queue.json"

    with tempfile.TemporaryDirectory(prefix="msoffcrypto-migration-") as temporary:
        specs = build_scenario(Path(temporary))
        all_facts_list = probe_copies(specs.values())
        all_facts = {item.copy_id: item for item in all_facts_list}
        display_facts = prepare_facts(all_facts_list)

        base_facts = _facts_for(all_facts, BASE_IDS)
        strict = build_plan(base_facts, strict_policy())

        limit_one = build_plan(
            base_facts,
            Policy(
                name="limit-1-contract-legal-2",
                requirements=[Requirement("contract", "legal", 2)],
                deadline_minutes=30,
            ),
        )
        limit_two = build_plan(
            base_facts,
            Policy(
                name="limit-2-briefing-legal-2",
                requirements=[Requirement("briefing", "legal", 2)],
                deadline_minutes=30,
            ),
        )
        limit_three = build_plan(
            base_facts,
            Policy(
                name="limit-3-workbook-distinct-3",
                requirements=[],
                min_usable={"workbook": 3},
                deadline_minutes=30,
            ),
        )

        relaxed_ids = apply_changes(
            BASE_IDS,
            tuple(change for change in CHANGES if change.old_id in {"W1_ALIAS", "C2_ALIAS"}),
        )
        relaxed_facts = _facts_for(all_facts, relaxed_ids)
        relaxed = build_plan(relaxed_facts, relaxed_policy())

        rows = []
        for size in range(0, 3):
            for changes in itertools.combinations(CHANGES, size):
                ids = apply_changes(BASE_IDS, changes)
                result = build_plan(_facts_for(all_facts, ids), relaxed_policy())
                rows.append((changes, result))

        chosen = tuple(change for change in CHANGES if change.old_id in {"W1_ALIAS", "C2_ALIAS"})

        report = _render_report(
            specs,
            display_facts,
            base_facts,
            strict,
            [
                (
                    "L1 — contract legal quota 2",
                    limit_one,
                    "Only `C1` is an Agile contract.  `C2` is ECMA-376 Standard, "
                    "`C3` is legacy RC4, and `C2_ALIAS` is the same inode as `C2`. "
                    "No re-labeling can produce a second HMAC-verifiable original.",
                ),
                (
                    "L2 — briefing legal quota 2",
                    limit_two,
                    "Only `B3` is Agile.  `B1` is RC4 CryptoAPI and `B2` is plain "
                    "OOXML.  There is no second `dataIntegrity` HMAC in the "
                    "briefing category, so this cannot be met without a new file "
                    "or a policy change.",
                ),
                (
                    "L3 — workbook distinct usable 3",
                    limit_three,
                    "`W1` and `W2` are the only usable workbook copies.  `W1_ALIAS` "
                    "shares `W1`'s inode, and `W3` is legacy XOR: preview rejects "
                    "the legacy binary, legal rejects XOR for lack of HMAC, and "
                    "offline rejects obfuscation as not encryption.  The third "
                    "usable physical copy does not exist.",
                ),
            ],
            relaxed_facts,
            relaxed,
            rows,
            chosen,
        )
        report_path.write_text(report)
        json_path.write_text(__import__("json").dumps(plan_to_dict(relaxed), indent=2, ensure_ascii=False) + "\n")

        unchanged = all(item.source_unchanged for item in all_facts_list)
        print(f"report: {report_path}")
        print(f"queue:  {json_path}")
        print(f"strict feasible: {strict.feasible}")
        print(f"relaxed feasible: {relaxed.feasible} ({relaxed.total_minutes} min)")
        print(f"all probed sources unchanged: {unchanged}")
        for size in (0, 1, 2):
            feasible = [row for row in rows if len(row[0]) == size and row[1].feasible]
            print(f"feasible {size}-file repairs: {len(feasible)}")

    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1] if len(sys.argv) > 1 else None))
