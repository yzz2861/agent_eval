"""Build a read-only Office-document migration queue.

The planner deliberately treats a *physical copy* as the unit of backup
capacity.  Two catalog entries that resolve to the same ``(st_dev, st_ino)``
are one copy, even when they have different names or paths.  A byte-identical
file on a different inode is a separate physical copy and is reported as a
content alias so that the operator can decide whether that correlation is
acceptable.

The endpoint policy is derived from msoffcrypto's container model rather than
from file extensions:

* encrypted OOXML is an OLE2 container with ``EncryptionInfo`` and
  ``EncryptedPackage`` streams, handled by ``OOXMLFile``;
* ECMA-376 Agile carries a ``dataIntegrity`` HMAC and is the only supported
  method for which ``OOXMLFile.decrypt(..., verify_integrity=True)`` is
  meaningful;
* ECMA-376 Standard and the legacy RC4 containers have no equivalent HMAC;
* legacy XOR (``wEncryptionType == 0x0000`` in XLS) is obfuscation, not
  encryption, and is not accepted as an offline-recovery container.

No function in this module writes to a source document.  Sources are opened
with ``"rb"``; decryption probes go to ``BytesIO``; queue entries only name a
staging target outside the source tree.
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import io
import json
import sys
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Sequence

import msoffcrypto
import olefile

ENDPOINTS = ("legal", "offline", "preview")
ENDPOINT_LABELS = {
    "preview": "workbook preview",
    "legal": "legal preservation",
    "offline": "offline recovery",
}
DEFAULT_COSTS = {"legal": 1, "offline": 3, "preview": 2}
READ_ONLY_CHECKS = ["sha256-pre", "sha256-post", "stat-unchanged"]


@dataclass(frozen=True)
class CopySpec:
    copy_id: str
    category: str
    path: str
    key: str | None = field(default=None, repr=False)
    label: str | None = None
    note: str = ""

    @property
    def display(self) -> str:
        return self.label or Path(self.path).name


@dataclass
class CopyFacts:
    copy_id: str
    category: str
    path: str
    label: str
    note: str = ""
    physical_id: str = ""
    content_sha256: str = ""
    size: int = 0
    mtime_ns: int = 0
    container: str = "unknown"
    kind: str = "unknown"
    encryption: str = "unknown"
    encrypted: bool = False
    key_types: tuple[str, ...] = ()
    key_verified: bool = False
    decrypt_ok: bool = False
    integrity_verified: bool = False
    source_unchanged: bool = False
    probe_error: str | None = None
    shadowed_by: str | None = None
    content_alias_of: str | None = None
    eligible: dict[str, bool] = field(default_factory=dict)
    reasons: dict[str, str] = field(default_factory=dict)

    def eligible_for(self, endpoint: str) -> bool:
        return bool(self.eligible.get(endpoint))

    @property
    def usable(self) -> bool:
        return self.shadowed_by is None and any(self.eligible.values())


@dataclass(frozen=True)
class Requirement:
    category: str
    endpoint: str
    count: int


@dataclass
class Policy:
    name: str
    requirements: list[Requirement]
    min_usable: dict[str, int] = field(default_factory=dict)
    deadline_minutes: int = 30
    costs: dict[str, int] = field(default_factory=lambda: dict(DEFAULT_COSTS))
    staging_root: str = "migration-staging"

    @property
    def categories(self) -> list[str]:
        seen: list[str] = []
        for req in self.requirements:
            if req.category not in seen:
                seen.append(req.category)
        for category in self.min_usable:
            if category not in seen:
                seen.append(category)
        return seen

    def slots(self) -> list["Slot"]:
        slots: list[Slot] = []
        for req in self.requirements:
            for index in range(req.count):
                slots.append(Slot(req.category, req.endpoint, index))
        return slots


@dataclass(frozen=True)
class Slot:
    category: str
    endpoint: str
    index: int

    @property
    def name(self) -> str:
        return f"{self.category}/{self.endpoint}#{self.index + 1}"


@dataclass
class Assignment:
    slot: Slot
    copy: CopyFacts
    cost: int


@dataclass
class Certificate:
    kind: str
    message: str
    category: str | None = None
    endpoint: str | None = None
    requirements: list[str] = field(default_factory=list)
    eligible: list[str] = field(default_factory=list)
    rejected: dict[str, str] = field(default_factory=dict)
    usable: list[str] = field(default_factory=list)
    slots: list[str] = field(default_factory=list)


@dataclass
class PlanResult:
    policy: Policy
    facts: list[CopyFacts]
    feasible: bool
    assignments: list[Assignment] = field(default_factory=list)
    certificate: Certificate | None = None
    total_minutes: int = 0

    @property
    def queue(self) -> list[dict]:
        return build_queue(self)


def sha256_file(path: str | Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _open_read_only(path: str | Path):
    return open(path, "rb")


def probe_copy(spec: CopySpec, verify: bool = True) -> CopyFacts:
    """Inspect one source without writing to it.

    When ``verify`` is true and a key is present, the candidate is decrypted to
    memory.  Agile candidates also run the data-integrity HMAC check.  The
    source's size, mtime and SHA-256 are compared before and after the probe.
    """

    path = Path(spec.path)
    if not path.is_file():
        raise FileNotFoundError(path)

    before = path.stat()
    digest_before = sha256_file(path)
    facts = CopyFacts(
        copy_id=spec.copy_id,
        category=spec.category,
        path=str(path),
        label=spec.display,
        note=spec.note,
        physical_id=f"{before.st_dev}:{before.st_ino}",
        content_sha256=digest_before,
        size=before.st_size,
        mtime_ns=before.st_mtime_ns,
    )

    try:
        with _open_read_only(path) as stream:
            if olefile.isOleFile(stream):
                facts.container = "ole2"
            elif zipfile.is_zipfile(stream):
                facts.container = "zip"

            stream.seek(0)
            office = msoffcrypto.OfficeFile(stream)
            facts.kind = getattr(office, "format", "unknown")
            facts.encrypted = bool(office.is_encrypted())
            facts.key_types = tuple(getattr(office, "keyTypes", ()) or ())

            if facts.kind == "ooxml":
                facts.encryption = getattr(office, "type", "unknown")
            elif not facts.encrypted:
                facts.encryption = "plain"

            if verify and facts.encrypted and spec.key:
                decrypted = io.BytesIO()
                if facts.kind == "ooxml":
                    office.load_key(
                        password=spec.key,
                        verify_password=facts.encryption in {"agile", "standard"},
                    )
                    office.decrypt(decrypted, verify_integrity=facts.encryption == "agile")
                    facts.integrity_verified = facts.encryption == "agile"
                else:
                    office.load_key(password=spec.key)
                    facts.encryption = getattr(office, "type", "unknown")
                    office.decrypt(decrypted)
                facts.key_verified = True
                facts.decrypt_ok = bool(decrypted.getvalue())
            elif not facts.encrypted:
                facts.decrypt_ok = True
    except Exception as exc:  # pragma: no cover - exercised by bad-input tests
        facts.probe_error = f"{type(exc).__name__}: {exc}"

    after = path.stat()
    digest_after = sha256_file(path)
    facts.source_unchanged = before.st_size == after.st_size and before.st_mtime_ns == after.st_mtime_ns and digest_before == digest_after
    return facts


def probe_copies(specs: Iterable[CopySpec], verify: bool = True) -> list[CopyFacts]:
    return [probe_copy(spec, verify=verify) for spec in specs]


def _detect_aliases(facts: Sequence[CopyFacts]) -> None:
    first_physical: dict[str, CopyFacts] = {}
    first_content: dict[str, CopyFacts] = {}
    for item in facts:
        item.shadowed_by = None
        item.content_alias_of = None

    for item in facts:
        owner = first_physical.get(item.physical_id)
        if owner is None:
            first_physical[item.physical_id] = item
        else:
            item.shadowed_by = owner.copy_id

    for item in facts:
        if item.shadowed_by:
            continue
        owner = first_content.get(item.content_sha256)
        if owner is None:
            first_content[item.content_sha256] = item
        else:
            item.content_alias_of = owner.copy_id


def _apply_eligibility(item: CopyFacts) -> None:
    item.eligible = {}
    item.reasons = {}

    if item.shadowed_by:
        reason = f"same physical copy as {item.shadowed_by}; " "duplicate backup is not counted"
        for endpoint in ENDPOINTS:
            item.eligible[endpoint] = False
            item.reasons[endpoint] = reason
        return

    if item.probe_error and item.kind == "unknown":
        for endpoint in ENDPOINTS:
            item.eligible[endpoint] = False
            item.reasons[endpoint] = f"container probe failed: {item.probe_error}"
        return

    # Preview: an OOXML renderer.  Encrypted files need a working preview key.
    if item.kind != "ooxml":
        item.eligible["preview"] = False
        item.reasons["preview"] = "legacy OLE2 binary; the preview endpoint accepts OOXML packages only"
    elif item.encrypted and not item.key_verified:
        item.eligible["preview"] = False
        item.reasons["preview"] = "preview key missing or failed verification"
    else:
        item.eligible["preview"] = True
        item.reasons["preview"] = "OOXML package is readable"

    # Legal preservation: keep the original encrypted container and require a
    # verifiable payload HMAC.  Only ECMA-376 Agile provides one.
    if not item.encrypted:
        item.eligible["legal"] = False
        item.reasons["legal"] = "plaintext container is not an encrypted original"
    elif item.encryption != "agile":
        item.eligible["legal"] = False
        item.reasons["legal"] = f"{item.encryption} has no dataIntegrity HMAC; msoffcrypto can only " "verify integrity for ECMA-376 Agile"
    elif not item.integrity_verified:
        item.eligible["legal"] = False
        item.reasons["legal"] = "Agile HMAC was not verified (escrow key unavailable)"
    else:
        item.eligible["legal"] = True
        item.reasons["legal"] = "Agile dataIntegrity HMAC verified"

    # Offline recovery: real encryption plus a verifiable escrow key.  XOR is
    # explicitly rejected because it is obfuscation, not encryption.
    if not item.encrypted:
        item.eligible["offline"] = False
        item.reasons["offline"] = "plaintext at rest; recovery requires an encrypted container"
    elif item.encryption == "xor":
        item.eligible["offline"] = False
        item.reasons["offline"] = "legacy XOR is obfuscation, not encryption; no HMAC or recovery-grade key check"
    elif item.encryption not in {"agile", "standard", "rc4", "rc4_cryptoapi"}:
        item.eligible["offline"] = False
        item.reasons["offline"] = f"unsupported or unidentified method: {item.encryption}"
    elif not item.key_verified:
        item.eligible["offline"] = False
        item.reasons["offline"] = "escrow key missing or failed msoffcrypto verification"
    elif not item.decrypt_ok:
        item.eligible["offline"] = False
        item.reasons["offline"] = "msoffcrypto decryption probe produced no payload"
    else:
        item.eligible["offline"] = True
        item.reasons["offline"] = "escrow key verified and payload decrypted"


def prepare_facts(facts: Iterable[CopyFacts]) -> list[CopyFacts]:
    """Copy probe facts, then recompute physical aliases and eligibility."""

    selected = [copy.deepcopy(item) for item in facts]
    _detect_aliases(selected)
    for item in selected:
        _apply_eligibility(item)
    return selected


def categorize(facts: Sequence[CopyFacts], category: str) -> list[CopyFacts]:
    return [item for item in facts if item.category == category]


def _rejected_reasons(facts: Sequence[CopyFacts], category: str, endpoint: str) -> dict[str, str]:
    result: dict[str, str] = {}
    for item in facts:
        if item.category != category:
            continue
        if not item.eligible_for(endpoint):
            result[item.copy_id] = item.reasons.get(endpoint, "ineligible")
    return result


def _requirement_candidates(facts: Sequence[CopyFacts], requirement: Requirement) -> list[CopyFacts]:
    return [item for item in facts if item.category == requirement.category and item.eligible_for(requirement.endpoint)]


def _hall_violator(facts: Sequence[CopyFacts], slots: Sequence[Slot]) -> tuple[list[Slot], list[CopyFacts]] | None:
    """Return a smallest Hall-violating slot set, if one exists."""

    candidates: dict[Slot, list[CopyFacts]] = {
        slot: [item for item in facts if item.category == slot.category and item.eligible_for(slot.endpoint)] for slot in slots
    }
    for size in range(1, len(slots) + 1):
        from itertools import combinations

        for subset in combinations(slots, size):
            union: dict[str, CopyFacts] = {}
            for slot in subset:
                for item in candidates[slot]:
                    union[item.copy_id] = item
            if len(union) < len(subset):
                return list(subset), list(union.values())
    return None


def diagnose(facts: Sequence[CopyFacts], policy: Policy) -> Certificate | None:
    """Return a structural infeasibility certificate, or ``None``."""

    for requirement in policy.requirements:
        candidates = _requirement_candidates(facts, requirement)
        if len(candidates) < requirement.count:
            return Certificate(
                kind="eligibility_shortfall",
                message=(
                    f"{requirement.category}/{ENDPOINT_LABELS[requirement.endpoint]} "
                    f"needs {requirement.count}, but only {len(candidates)} distinct "
                    "physical copies are eligible"
                ),
                category=requirement.category,
                endpoint=requirement.endpoint,
                requirements=[f"{requirement.category}.{requirement.endpoint} >= {requirement.count}"],
                eligible=[item.copy_id for item in candidates],
                rejected=_rejected_reasons(facts, requirement.category, requirement.endpoint),
            )

    for category, minimum in policy.min_usable.items():
        usable = [item for item in facts if item.category == category and item.usable]
        if len(usable) < minimum:
            rejected: dict[str, str] = {}
            for item in facts:
                if item.category != category:
                    continue
                if item.usable:
                    continue
                rejected[item.copy_id] = (
                    "; ".join(f"{endpoint}: {item.reasons.get(endpoint, 'ineligible')}" for endpoint in ENDPOINTS)
                    if not item.shadowed_by
                    else item.reasons.get("legal", "duplicate physical copy")
                )
            return Certificate(
                kind="category_capacity_shortfall",
                message=(
                    f"{category} requires {minimum} distinct usable physical copies, "
                    f"but only {len(usable)} remain after eligibility and dedupe"
                ),
                category=category,
                requirements=[f"{category}.distinct_usable >= {minimum}"],
                usable=[item.copy_id for item in usable],
                rejected=rejected,
            )

    slots = policy.slots()
    violator = _hall_violator(facts, slots)
    if violator is not None:
        subset, union = violator
        return Certificate(
            kind="hall_violation",
            message=(f"{len(subset)} quota slots share only {len(union)} eligible " "physical copies"),
            requirements=[slot.name for slot in subset],
            eligible=[item.copy_id for item in union],
            slots=[slot.name for slot in subset],
        )
    return None


def _solve(facts: Sequence[CopyFacts], policy: Policy) -> tuple[list[Assignment] | None, int, Certificate | None]:
    slots = policy.slots()
    candidates: dict[Slot, list[CopyFacts]] = {
        slot: [item for item in facts if item.category == slot.category and item.eligible_for(slot.endpoint)] for slot in slots
    }
    order = sorted(
        slots,
        key=lambda slot: (
            len(candidates[slot]),
            ENDPOINTS.index(slot.endpoint),
            slot.category,
            slot.index,
        ),
    )
    copy_index = {item.copy_id: index for index, item in enumerate(facts)}
    memo: dict[tuple[int, int], tuple[int, tuple[tuple[Slot, CopyFacts], ...]] | None] = {}

    def search(position: int, used: int) -> tuple[int, tuple[tuple[Slot, CopyFacts], ...]] | None:
        key = (position, used)
        if key in memo:
            return memo[key]
        if position == len(order):
            return 0, ()

        slot = order[position]
        best: tuple[int, tuple[tuple[Slot, CopyFacts], ...]] | None = None
        for item in sorted(
            candidates[slot],
            key=lambda candidate: (
                policy.costs.get(slot.endpoint, 0),
                candidate.copy_id,
            ),
        ):
            bit = 1 << copy_index[item.copy_id]
            if used & bit:
                continue
            tail = search(position + 1, used | bit)
            if tail is None:
                continue
            cost = policy.costs.get(slot.endpoint, 0) + tail[0]
            if cost > policy.deadline_minutes:
                continue
            candidate_result = (cost, ((slot, item),) + tail[1])
            if best is None or candidate_result[0] < best[0]:
                best = candidate_result
        memo[key] = best
        return best

    solution = search(0, 0)
    if solution is None:
        return None, 0, None
    total, pairs = solution
    assignments = [Assignment(slot=slot, copy=item, cost=policy.costs.get(slot.endpoint, 0)) for slot, item in pairs]
    return assignments, total, None


def build_plan(facts: Sequence[CopyFacts], policy: Policy) -> PlanResult:
    prepared = prepare_facts(facts)
    certificate = diagnose(prepared, policy)
    if certificate is not None:
        return PlanResult(
            policy=policy,
            facts=prepared,
            feasible=False,
            certificate=certificate,
        )

    assignments, total, _ = _solve(prepared, policy)
    if assignments is None:
        minimum = sum(policy.costs.get(req.endpoint, 0) * req.count for req in policy.requirements)
        certificate = Certificate(
            kind="deadline_exceeded" if minimum > policy.deadline_minutes else "no_matching",
            message=(
                f"minimum {minimum} minutes exceeds the {policy.deadline_minutes}-minute " "window"
                if minimum > policy.deadline_minutes
                else "no one-copy-per-slot assignment satisfies all quotas"
            ),
            requirements=[f"{req.category}.{req.endpoint} >= {req.count}" for req in policy.requirements],
        )
        return PlanResult(
            policy=policy,
            facts=prepared,
            feasible=False,
            certificate=certificate,
        )

    return PlanResult(
        policy=policy,
        facts=prepared,
        feasible=True,
        assignments=assignments,
        total_minutes=total,
    )


def _action_for(endpoint: str, item: CopyFacts) -> tuple[str, list[str], str]:
    if endpoint == "legal":
        return (
            "seal-original-container",
            READ_ONLY_CHECKS + ["agile-hmac-verified"],
            "write a WORM custody package from a read-only source",
        )
    if endpoint == "offline":
        checks = READ_ONLY_CHECKS + ["key-verified", "decrypt-to-staging"]
        if item.encryption == "agile":
            checks.append("agile-hmac-verified")
        return (
            "decrypt-verify-to-staging",
            checks,
            "produce a recovery copy in staging; the encrypted source stays intact",
        )
    if not item.encrypted:
        return (
            "render-plain-to-staging",
            READ_ONLY_CHECKS + ["payload-read"],
            "produce a preview copy in staging; the source stays intact",
        )
    return (
        "decrypt-render-to-staging",
        READ_ONLY_CHECKS + ["key-verified", "decrypt-to-staging"],
        "produce a preview copy in staging; the source stays intact",
    )


def build_queue(result: PlanResult) -> list[dict]:
    if not result.feasible:
        return []
    category_order = {name: index for index, name in enumerate(result.policy.categories)}
    assignments = sorted(
        result.assignments,
        key=lambda item: (
            ENDPOINTS.index(item.slot.endpoint),
            category_order.get(item.slot.category, 999),
            item.copy.copy_id,
        ),
    )
    queue: list[dict] = []
    cursor = 0
    for sequence, assignment in enumerate(assignments, start=1):
        endpoint = assignment.slot.endpoint
        item = assignment.copy
        action, checks, note = _action_for(endpoint, item)
        start = cursor
        finish = start + assignment.cost
        cursor = finish
        queue.append(
            {
                "seq": sequence,
                "slot": assignment.slot.name,
                "category": assignment.slot.category,
                "endpoint": endpoint,
                "endpoint_label": ENDPOINT_LABELS[endpoint],
                "copy_id": item.copy_id,
                "source_label": item.label,
                "source": item.path,
                "source_open_mode": "rb",
                "source_write": False,
                "source_sha256": item.content_sha256,
                "source_size": item.size,
                "physical_id": item.physical_id,
                "container": item.container,
                "kind": item.kind,
                "encryption": item.encryption,
                "integrity_verified": item.integrity_verified,
                "action": action,
                "checks": checks,
                "staging_target": (f"{result.policy.staging_root}/{endpoint}/{item.copy_id}"),
                "estimated_minutes": assignment.cost,
                "window_start_minute": start,
                "window_end_minute": finish,
                "note": note,
            }
        )
    return queue


def plan_to_dict(result: PlanResult) -> dict:
    facts = []
    for item in result.facts:
        facts.append(
            {
                "copy_id": item.copy_id,
                "category": item.category,
                "label": item.label,
                "path": item.path,
                "physical_id": item.physical_id,
                "content_sha256": item.content_sha256,
                "container": item.container,
                "kind": item.kind,
                "encryption": item.encryption,
                "encrypted": item.encrypted,
                "key_verified": item.key_verified,
                "integrity_verified": item.integrity_verified,
                "source_unchanged": item.source_unchanged,
                "shadowed_by": item.shadowed_by,
                "content_alias_of": item.content_alias_of,
                "eligible": item.eligible,
                "reasons": item.reasons,
            }
        )
    return {
        "schema": "msoffcrypto.readonly-migration-queue/v1",
        "policy": {
            "name": result.policy.name,
            "deadline_minutes": result.policy.deadline_minutes,
            "costs": result.policy.costs,
            "requirements": [
                {
                    "category": req.category,
                    "endpoint": req.endpoint,
                    "count": req.count,
                }
                for req in result.policy.requirements
            ],
            "min_usable": result.policy.min_usable,
        },
        "feasible": result.feasible,
        "total_minutes": result.total_minutes,
        "certificate": (
            {
                "kind": result.certificate.kind,
                "message": result.certificate.message,
                "category": result.certificate.category,
                "endpoint": result.certificate.endpoint,
                "requirements": result.certificate.requirements,
                "eligible": result.certificate.eligible,
                "rejected": result.certificate.rejected,
                "usable": result.certificate.usable,
                "slots": result.certificate.slots,
            }
            if result.certificate
            else None
        ),
        "facts": facts,
        "queue": result.queue,
    }


def _yes_no(value: bool) -> str:
    return "yes" if value else "no"


def render_facts_table(facts: Sequence[CopyFacts]) -> str:
    lines = [
        "| copy | category | container | msoffcrypto kind | method | key | HMAC | "
        "preview | legal | offline | physical id | digest | alias |",
        "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for item in facts:
        alias = ""
        if item.shadowed_by:
            alias = f"duplicate of {item.shadowed_by}"
        elif item.content_alias_of:
            alias = f"same bytes as {item.content_alias_of}"
        lines.append(
            "| {copy} | {category} | {container} | {kind} | {method} | {key} | "
            "{hmac} | {preview} | {legal} | {offline} | {physical} | "
            "`{digest}` | {alias} |".format(
                copy=item.copy_id,
                category=item.category,
                container=item.container,
                kind=item.kind,
                method=item.encryption,
                key=_yes_no(item.key_verified),
                hmac=_yes_no(item.integrity_verified),
                preview=_yes_no(item.eligible_for("preview")),
                legal=_yes_no(item.eligible_for("legal")),
                offline=_yes_no(item.eligible_for("offline")),
                physical=(f"= {item.shadowed_by}" if item.shadowed_by else "unique inode"),
                digest=item.content_sha256[:12],
                alias=alias or "-",
            )
        )
    return "\n".join(lines)


def render_queue_table(queue: Sequence[dict]) -> str:
    lines = [
        "| # | window | endpoint | category | copy | method | source mode | staging target | checks |",
        "| --- | --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for row in queue:
        lines.append(
            "| {seq} | {start}-{end} min | {endpoint} | {category} | {copy} | {method} | {mode} | `{target}` | {checks} |".format(
                seq=row["seq"],
                start=row["window_start_minute"],
                end=row["window_end_minute"],
                endpoint=row["endpoint"],
                category=row["category"],
                copy=row["copy_id"],
                method=row["encryption"],
                mode=row["source_open_mode"],
                target=row["staging_target"],
                checks=", ".join(row["checks"]),
            )
        )
    return "\n".join(lines)


def render_plan(result: PlanResult, title: str | None = None) -> str:
    lines = [f"## {title}", ""] if title else []
    lines.append(f"Policy `{result.policy.name}`; deadline {result.policy.deadline_minutes} min; " f"costs {result.policy.costs}.")
    lines.append("")
    if not result.feasible:
        certificate = result.certificate
        lines.append(f"**Infeasible: `{certificate.kind}`** — {certificate.message}")
        lines.append("")
        if certificate.requirements:
            lines.append("Blocking requirements:")
            lines.append("")
            for requirement in certificate.requirements:
                lines.append(f"- `{requirement}`")
            lines.append("")
        if certificate.eligible:
            lines.append(f"Eligible copies: {', '.join(certificate.eligible)}")
        if certificate.usable:
            lines.append(f"Usable copies: {', '.join(certificate.usable)}")
        if certificate.rejected:
            lines.append("")
            lines.append("| rejected copy | reason |")
            lines.append("| --- | --- |")
            for copy_id, reason in certificate.rejected.items():
                lines.append(f"| {copy_id} | {reason} |")
        return "\n".join(lines)

    lines.append(f"**Feasible** — {len(result.assignments)} assignments, " f"{result.total_minutes} min, all copies physically distinct.")
    lines.append("")
    lines.append(render_queue_table(result.queue))
    return "\n".join(lines)


def load_specs_from_json(path: str | Path) -> list[CopySpec]:
    data = json.loads(Path(path).read_text())
    return [CopySpec(**item) for item in data["copies"]]


def load_policy_from_json(path: str | Path) -> Policy:
    data = json.loads(Path(path).read_text())
    return Policy(
        name=data["name"],
        requirements=[Requirement(**item) for item in data["requirements"]],
        min_usable=dict(data.get("min_usable", {})),
        deadline_minutes=int(data.get("deadline_minutes", 30)),
        costs={**DEFAULT_COSTS, **data.get("costs", {})},
        staging_root=data.get("staging_root", "migration-staging"),
    )


def _cli_plan(args: argparse.Namespace) -> int:
    specs = load_specs_from_json(args.roster)
    policy = load_policy_from_json(args.policy)
    facts = probe_copies(specs, verify=not args.no_verify)
    result = build_plan(facts, policy)
    output = Path(args.out_dir)
    output.mkdir(parents=True, exist_ok=True)
    (output / "queue.json").write_text(json.dumps(plan_to_dict(result), indent=2, ensure_ascii=False) + "\n")
    report = [
        f"# Read-only migration queue: {policy.name}",
        "",
        "Sources are opened with `rb`; no queue entry writes to a source.",
        "",
        render_facts_table(facts),
        "",
        render_plan(result, "Plan"),
        "",
    ]
    (output / "report.md").write_text("\n".join(report))
    print(str(output / "queue.json"))
    return 0 if result.feasible else 2


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)

    plan_parser = subparsers.add_parser("plan", help="plan from JSON roster/policy")
    plan_parser.add_argument("--roster", required=True)
    plan_parser.add_argument("--policy", required=True)
    plan_parser.add_argument("--out-dir", required=True)
    plan_parser.add_argument("--no-verify", action="store_true")
    plan_parser.set_defaults(func=_cli_plan)

    demo_parser = subparsers.add_parser("demo", help="run the bundled preservation scenario")
    demo_parser.add_argument("--out-dir", default="build/migration-demo")
    demo_parser.set_defaults(func=lambda args: _run_demo(args.out_dir))

    args = parser.parse_args(argv)
    return args.func(args)


def _run_demo(out_dir: str) -> int:
    from examples.migration.demo import main as demo_main

    return demo_main(out_dir)


if __name__ == "__main__":
    sys.exit(main())
