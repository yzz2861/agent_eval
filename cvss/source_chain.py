"""Provenance-aware deduplication for offline CVSS score ledgers.

The module keeps the reporting question separate from the provenance question:

* A *source chain* starts at an original source and may contain relays
  (paraphrases/transcriptions) and manual corrections.  Every submission that
  points at the same chain root is one lineage and must not be counted again.
* A *claim* is a component/CVE/advisory statement.  Several independent chains
  may support the same claim.  Their vectors are used as corroborating evidence,
  not as a replacement for provenance.
* CVSS v2, v3.0, v3.1 and v4.0 are all accepted.  Native severities are kept for
  audit, while cross-version comparisons use a unified risk band.  This matters
  because CVSS v2 has no ``Critical`` label even for a 10.0 score.

The input format is documented in ``examples/README.md``.  A ledger is a list of
records (JSON, JSONL or CSV).  The canonical record fields are::

    submission_id, component, claim_id, source_id, source_type,
    derived_from, owner, agent_id, vector, summary, observed_at

``source_type`` is one of ``original``, ``relay`` or ``correction``.
"""

from __future__ import unicode_literals

import argparse
import csv
import hashlib
import io
import json
import re
import sys
from collections import OrderedDict
from datetime import datetime, timezone

from .cvss2 import CVSS2
from .cvss3 import CVSS3
from .cvss4 import CVSS4
from .exceptions import CVSSError

SCHEMA_VERSION = "1.0"

SOURCE_ORIGINAL = "original"
SOURCE_RELAY = "relay"
SOURCE_CORRECTION = "correction"
SOURCE_TYPES = (SOURCE_ORIGINAL, SOURCE_RELAY, SOURCE_CORRECTION)
SOURCE_RANK = {SOURCE_RELAY: 1, SOURCE_ORIGINAL: 2, SOURCE_CORRECTION: 3}

RISK_BANDS = ("None", "Low", "Medium", "High", "Critical")
RISK_ORDER = {
    "Unscored": -1,
    "None": 0,
    "Low": 1,
    "Medium": 2,
    "High": 3,
    "Critical": 4,
}

SOURCE_TYPE_ALIASES = {
    "original": SOURCE_ORIGINAL,
    "origin": SOURCE_ORIGINAL,
    "primary": SOURCE_ORIGINAL,
    "raw": SOURCE_ORIGINAL,
    "原始": SOURCE_ORIGINAL,
    "原始评分": SOURCE_ORIGINAL,
    "原文": SOURCE_ORIGINAL,
    "relay": SOURCE_RELAY,
    "relayed": SOURCE_RELAY,
    "paraphrase": SOURCE_RELAY,
    "paraphrased": SOURCE_RELAY,
    "transcription": SOURCE_RELAY,
    "secondary": SOURCE_RELAY,
    "转述": SOURCE_RELAY,
    "转述评分": SOURCE_RELAY,
    "复述": SOURCE_RELAY,
    "correction": SOURCE_CORRECTION,
    "corrected": SOURCE_CORRECTION,
    "manual": SOURCE_CORRECTION,
    "manual_correction": SOURCE_CORRECTION,
    "human_correction": SOURCE_CORRECTION,
    "人工更正": SOURCE_CORRECTION,
    "人工修正": SOURCE_CORRECTION,
    "更正": SOURCE_CORRECTION,
}

SUBMISSION_ID_FIELDS = ("submission_id", "record_id", "entry_id", "id")
COMPONENT_FIELDS = ("component", "product", "package", "module")
CLAIM_ID_FIELDS = ("claim_id", "claim", "advisory_id", "cve", "cve_id", "vulnerability_id")
SOURCE_ID_FIELDS = ("source_id", "source_ref", "source_key", "source")
SOURCE_TYPE_FIELDS = ("source_type", "relation", "kind", "source_kind", "type")
DERIVED_FROM_FIELDS = (
    "derived_from",
    "parent_source_id",
    "upstream_source_id",
    "parent",
)
OWNER_FIELDS = ("owner", "claimed_by", "assigned_to", "assignee")
AGENT_FIELDS = ("agent_id", "agent", "submitter", "submitted_by", "source_agent")
VECTOR_FIELDS = ("vector", "cvss_vector", "cvss", "score_vector")
SUMMARY_FIELDS = ("summary", "risk_summary", "description", "title")
OBSERVED_AT_FIELDS = ("observed_at", "submitted_at", "timestamp", "date", "entry_date")


class LedgerError(ValueError):
    """Raised when a ledger cannot be interpreted safely."""


def risk_band_for_score(score):
    """Return a version-independent risk band for a CVSS base score.

    The band follows the CVSS v3/v4 thresholds.  It is deliberately applied to
    v2 scores too, so a v2 10.0 and a v3.1 9.8 can both be compared as
    ``Critical`` without pretending that their native severity labels match.
    """
    if score is None:
        return "Unscored"
    if score == 0:
        return "None"
    if score <= 3.9:
        return "Low"
    if score <= 6.9:
        return "Medium"
    if score <= 8.9:
        return "High"
    return "Critical"


def _string_types():
    try:
        return (str, unicode)  # noqa: F821 - intentional Python 2 compatibility
    except NameError:
        return (str,)


def _text(value):
    if value is None:
        return None
    if not isinstance(value, _string_types()):
        value = str(value)
    value = value.strip()
    return value or None


def _record_map(record):
    result = {}
    for key, value in record.items():
        if key is None:
            continue
        normalized = str(key).strip().lower().replace(" ", "_").replace("-", "_")
        result[normalized] = value
    return result


def _lookup(record, names):
    for name in names:
        key = name.lower().replace("-", "_")
        if key in record:
            value = record[key]
            if value != "":
                return value
    return None


def normalize_source_type(value):
    value = _text(value)
    if value is None:
        return None
    key = value.lower().replace("-", "_").replace(" ", "_")
    return SOURCE_TYPE_ALIASES.get(key)


class VectorEvidence(object):
    """Validated, normalized view of one CVSS vector."""

    def __init__(
        self,
        raw,
        status,
        family=None,
        version=None,
        clean=None,
        base_score=None,
        native_severity=None,
        declared_score=None,
        error=None,
    ):
        self.raw = raw
        self.status = status
        self.family = family
        self.version = version
        self.clean = clean
        self.base_score = base_score
        self.native_severity = native_severity
        self.declared_score = declared_score
        self.error = error
        self.risk_band = risk_band_for_score(base_score)

    @property
    def is_valid(self):
        return self.status == "valid"

    def fingerprint(self):
        if not self.is_valid:
            return None
        return "{0}|{1}".format(self.version, self.clean)

    def as_dict(self):
        return OrderedDict(
            [
                ("input", self.raw),
                ("status", self.status),
                ("family", self.family),
                ("version", self.version),
                ("clean_vector", self.clean),
                ("base_score", self.base_score),
                ("native_severity", self.native_severity),
                ("risk_band", self.risk_band),
                ("declared_score", self.declared_score),
                ("error", self.error),
            ]
        )


def parse_vector(raw):
    """Parse a CVSS v2/v3.0/v3.1/v4.0 vector into :class:`VectorEvidence`.

    Red Hat's ``score/vector`` notation is accepted as a convenience.  A
    mismatch between the declared and computed score is reported by the caller
    as a warning rather than making the vector unusable.
    """
    text = _text(raw)
    if text is None:
        return VectorEvidence(None, "missing")

    declared_score = None
    score_prefix = re.match(r"^(\d+(?:\.\d+)?)/(.+)$", text)
    if score_prefix and ("/" in score_prefix.group(2) or "CVSS:" in score_prefix.group(2)):
        try:
            declared_score = float(score_prefix.group(1))
            text = score_prefix.group(2).strip()
        except ValueError:
            declared_score = None

    if text.startswith("CVSS:2.0/"):
        text = text[len("CVSS:2.0/") :]

    try:
        if text.startswith("CVSS:4."):
            parsed = CVSS4(text)
            family = "4"
            version = "4.0"
        elif text.startswith("CVSS:3.1/"):
            parsed = CVSS3(text)
            family = "3"
            version = "3.1"
        elif text.startswith("CVSS:3.0/"):
            parsed = CVSS3(text)
            family = "3"
            version = "3.0"
        elif text.startswith("CVSS:3."):
            parsed = CVSS3(text)
            family = "3"
            version = "3.{0}".format(parsed.minor_version)
        else:
            parsed = CVSS2(text)
            family = "2"
            version = "2.0"
    except (CVSSError, KeyError, TypeError, ValueError) as exc:
        return VectorEvidence(
            text,
            "invalid",
            declared_score=declared_score,
            error="{0}: {1}".format(type(exc).__name__, exc),
        )

    score = float(parsed.scores()[0])
    severity = parsed.severities()[0]
    return VectorEvidence(
        text,
        "valid",
        family=family,
        version=version,
        clean=parsed.clean_vector(),
        base_score=score,
        native_severity=severity,
        declared_score=declared_score,
    )


class Submission(object):
    """One row in the offline score ledger."""

    def __init__(self, record, index):
        self.record = record
        self.index = index
        self.submission_id = _text(_lookup(record, SUBMISSION_ID_FIELDS))
        self.component = _text(_lookup(record, COMPONENT_FIELDS))
        self.claim_id = _text(_lookup(record, CLAIM_ID_FIELDS))
        self.source_id = _text(_lookup(record, SOURCE_ID_FIELDS))
        self.source_type = normalize_source_type(_lookup(record, SOURCE_TYPE_FIELDS))
        self.derived_from = _text(_lookup(record, DERIVED_FROM_FIELDS))
        self.owner = _text(_lookup(record, OWNER_FIELDS))
        self.agent_id = _text(_lookup(record, AGENT_FIELDS))
        self.vector = _text(_lookup(record, VECTOR_FIELDS))
        self.summary = _text(_lookup(record, SUMMARY_FIELDS))
        self.observed_at = _text(_lookup(record, OBSERVED_AT_FIELDS))
        self.evidence = parse_vector(self.vector)
        self.claim_label = None
        self.claim_key = None
        self.chain_root = None
        self.chain_path = []
        self.chain_depth = 0

    def sort_key(self):
        return (
            SOURCE_RANK.get(self.source_type, 0),
            self.observed_at or "",
            self.submission_id or "",
        )


class SourceInfo(object):
    """Aggregated source-level metadata."""

    def __init__(self, source_id, resolved=True):
        self.source_id = source_id
        self.resolved = resolved
        self.source_type = None
        self.derived_from = None
        self.owner = None
        self.agents = OrderedDict()
        self.submissions = []
        self.components = OrderedDict()
        self.claim_labels = OrderedDict()

    def add(self, submission):
        self.submissions.append(submission)
        if submission.agent_id:
            self.agents[submission.agent_id] = True
        self.components[submission.component] = True
        if submission.claim_label:
            self.claim_labels[submission.claim_label] = True


class Claim(object):
    """A component-scoped claim and its independent source chains."""

    def __init__(self, key, component, claim_id, claim_label):
        self.key = key
        self.component = component
        self.claim_id = claim_id
        self.claim_label = claim_label
        self.submissions = []
        self.chains = OrderedDict()
        self.source_chains = []
        self.independence = None
        self.independence_detail = None
        self.highest_score = None
        self.highest_native_severity = None
        self.highest_risk_band = "Unscored"

    def add(self, submission):
        self.submissions.append(submission)
        self.chains.setdefault(submission.chain_root, []).append(submission)

    def as_dict(self):
        detail = self.independence_detail or {}
        return OrderedDict(
            [
                ("claim_id", self.claim_id),
                ("claim_label", self.claim_label),
                ("component", self.component),
                ("submissions", len(self.submissions)),
                ("chains", len(self.chains)),
                ("duplicate_submissions", len(self.submissions) - len(self.chains)),
                ("independent_sources", len(self.chains)),
                (
                    "verified_independent_sources",
                    detail.get("verified_independent_sources", len(self.chains)),
                ),
                ("independence", self.independence),
                ("highest_score", self.highest_score),
                ("highest_native_severity", self.highest_native_severity),
                ("highest_risk_band", self.highest_risk_band),
                ("vector_versions", detail.get("vector_versions", [])),
                ("same_base_score", detail.get("same_base_score")),
                ("same_risk_band", detail.get("same_risk_band")),
                ("score_spread", detail.get("score_spread")),
                ("valid_vector_chains", detail.get("valid_vector_chains", 0)),
                ("roots_without_valid_vector", detail.get("roots_without_valid_vector", 0)),
                ("duplicate_vector_groups", detail.get("duplicate_vector_groups", [])),
                ("duplicate_summary_groups", detail.get("duplicate_summary_groups", [])),
                ("source_chains", self.source_chains),
            ]
        )


class SourceChainLedger(object):
    """Analyze an offline score ledger using source-chain provenance."""

    def __init__(self, records, strict=False):
        self.strict = strict
        self.issues = []
        self.submissions = []
        self.sources = OrderedDict()
        self.claims = OrderedDict()
        self.components = OrderedDict()
        self.claim_list = []
        self.component_list = []
        self.submission_reports = []
        self.unclaimed_sources = []
        self.unresolved_parents = []
        self.summary = None
        self.quarterly = None

        self._parse_records(records)
        self._validate_sources()
        self._detect_cycles()
        self._resolve_chains()
        self._assign_claims()
        self._enrich_issue_claims()
        self._build_claims()
        self._build_submission_reports()
        self._build_components()
        self._build_unclaimed()
        self._build_summary()

        if strict:
            warnings = [issue for issue in self.issues if issue["severity"] == "warning"]
            if warnings:
                message = "; ".join(
                    "{0} ({1})".format(issue["message"], issue["code"]) for issue in warnings[:5]
                )
                if len(warnings) > 5:
                    message += "; and {0} more".format(len(warnings) - 5)
                raise LedgerError("strict mode rejected the ledger: " + message)

    def _issue(self, severity, code, message, submission=None, source_id=None):
        issue = OrderedDict(
            [
                ("severity", severity),
                ("code", code),
                ("message", message),
                ("submission_id", submission.submission_id if submission else None),
                ("source_id", source_id or (submission.source_id if submission else None)),
                ("claim_label", submission.claim_label if submission else None),
            ]
        )
        self.issues.append(issue)

    def _error(self, code, message, submission=None, source_id=None):
        self._issue("error", code, message, submission=submission, source_id=source_id)

    def _warning(self, code, message, submission=None, source_id=None):
        self._issue("warning", code, message, submission=submission, source_id=source_id)

    def _parse_records(self, records):
        if records is None:
            records = []
        if isinstance(records, dict):
            if "submissions" in records:
                records = records["submissions"]
            elif "records" in records:
                records = records["records"]
            else:
                records = [records]

        seen = set()
        for index, record in enumerate(records):
            if not isinstance(record, dict):
                self._error(
                    "invalid_record",
                    "record {0} is not an object".format(index),
                )
                continue
            record = _record_map(record)
            submission = Submission(record, index)
            missing = []
            if not submission.submission_id:
                missing.append("submission_id")
            if not submission.component:
                missing.append("component")
            if not submission.source_id:
                missing.append("source_id")
            if not submission.source_type:
                missing.append("source_type")
            if missing:
                self._error(
                    "missing_field",
                    "record {0} is missing required field(s): {1}".format(
                        index, ", ".join(missing)
                    ),
                    submission=submission,
                )
                continue
            if submission.submission_id in seen:
                self._error(
                    "duplicate_submission_id",
                    "duplicate submission_id: {0}".format(submission.submission_id),
                    submission=submission,
                )
                continue
            seen.add(submission.submission_id)

            if submission.source_type == SOURCE_ORIGINAL and submission.derived_from:
                self._error(
                    "original_with_parent",
                    "original source {0} must not declare derived_from={1}".format(
                        submission.source_id, submission.derived_from
                    ),
                    submission=submission,
                )
                continue

            if submission.source_type != SOURCE_ORIGINAL and not submission.derived_from:
                self._warning(
                    "derived_without_parent",
                    "{0} source {1} has no derived_from and is treated as a root".format(
                        submission.source_type, submission.source_id
                    ),
                    submission=submission,
                )

            if not submission.claim_id:
                self._warning(
                    "missing_claim_id",
                    "submission {0} has no claim_id; a vector/summary fallback is used".format(
                        submission.submission_id
                    ),
                    submission=submission,
                )

            if submission.evidence.status == "invalid":
                self._warning(
                    "invalid_vector",
                    "submission {0} has an invalid vector: {1}".format(
                        submission.submission_id, submission.evidence.error
                    ),
                    submission=submission,
                )
            elif submission.evidence.status == "missing":
                self._warning(
                    "missing_vector",
                    "submission {0} has no vector and cannot contribute a score".format(
                        submission.submission_id
                    ),
                    submission=submission,
                )
            elif (
                submission.evidence.declared_score is not None
                and abs(submission.evidence.declared_score - submission.evidence.base_score)
                > 0.0001
            ):
                self._warning(
                    "declared_score_mismatch",
                    "submission {0} declares {1} but the vector computes {2}".format(
                        submission.submission_id,
                        submission.evidence.declared_score,
                        submission.evidence.base_score,
                    ),
                    submission=submission,
                )

            self.submissions.append(submission)

        errors = [issue for issue in self.issues if issue["severity"] == "error"]
        if errors:
            raise LedgerError(
                "ledger has {0} error(s): {1}".format(
                    len(errors),
                    "; ".join(issue["message"] for issue in errors[:10]),
                )
            )

    def _validate_sources(self):
        for submission in self.submissions:
            source_id = submission.source_id
            info = self.sources.get(source_id)
            if info is None:
                info = SourceInfo(source_id)
                self.sources[source_id] = info

            if info.source_type is None:
                info.source_type = submission.source_type
            elif info.source_type != submission.source_type:
                self._error(
                    "source_type_conflict",
                    "source {0} is both {1} and {2}".format(
                        source_id, info.source_type, submission.source_type
                    ),
                    submission=submission,
                )

            if info.derived_from is None and submission.derived_from:
                info.derived_from = submission.derived_from
            elif submission.derived_from and info.derived_from != submission.derived_from:
                self._error(
                    "source_parent_conflict",
                    "source {0} has conflicting parents {1} and {2}".format(
                        source_id, info.derived_from, submission.derived_from
                    ),
                    submission=submission,
                )

            if info.owner is None and submission.owner:
                info.owner = submission.owner
            elif submission.owner and info.owner != submission.owner:
                self._warning(
                    "owner_conflict",
                    "source {0} has conflicting owners {1} and {2}".format(
                        source_id, info.owner, submission.owner
                    ),
                    submission=submission,
                )

            info.add(submission)

        for info in list(self.sources.values()):
            parent = info.derived_from
            if parent and parent not in self.sources:
                self.sources[parent] = SourceInfo(parent, resolved=False)
                self._warning(
                    "unresolved_parent",
                    "source {0} references missing parent {1}".format(info.source_id, parent),
                    submission=info.submissions[0] if info.submissions else None,
                    source_id=info.source_id,
                )

        errors = [issue for issue in self.issues if issue["severity"] == "error"]
        if errors:
            raise LedgerError(
                "ledger has {0} error(s): {1}".format(
                    len(errors),
                    "; ".join(issue["message"] for issue in errors[:10]),
                )
            )

    def _detect_cycles(self):
        state = {}

        def visit(source_id, stack):
            if state.get(source_id) == 1:
                cycle_start = stack.index(source_id) if source_id in stack else 0
                cycle = stack[cycle_start:] + [source_id]
                raise LedgerError("source chain cycle: " + " -> ".join(cycle))
            if state.get(source_id) == 2:
                return
            state[source_id] = 1
            info = self.sources.get(source_id)
            if info and info.derived_from:
                stack.append(source_id)
                visit(info.derived_from, stack)
                stack.pop()
            state[source_id] = 2

        for source_id in self.sources:
            visit(source_id, [])

    def _resolve_chains(self):
        memo = {}

        def resolve(source_id):
            if source_id in memo:
                return memo[source_id]
            path = []
            current = source_id
            while True:
                path.append(current)
                info = self.sources.get(current)
                if info is None or not info.derived_from:
                    break
                current = info.derived_from
            root = path[-1]
            for index, node in enumerate(path):
                if node not in memo:
                    memo[node] = (root, path[index:])
            return memo[source_id]

        for source_id in self.sources:
            resolve(source_id)

        for submission in self.submissions:
            root, path = resolve(submission.source_id)
            submission.chain_root = root
            submission.chain_path = path
            submission.chain_depth = len(path) - 1

    def _claim_identity(self, submission):
        if submission.claim_id:
            return "id:" + submission.claim_id.casefold(), submission.claim_id
        if submission.evidence.is_valid:
            label = submission.evidence.clean
            return "vector:" + submission.evidence.fingerprint(), label
        if submission.summary:
            normalized = re.sub(r"\s+", " ", submission.summary).strip().lower()
            digest = hashlib.sha1(normalized.encode("utf-8")).hexdigest()[:16]
            return "summary:" + digest, submission.summary[:100]
        return "submission:" + submission.submission_id, submission.submission_id

    def _assign_claims(self):
        for submission in self.submissions:
            identity, label = self._claim_identity(submission)
            key = (submission.component.casefold(), identity)
            submission.claim_key = key
            submission.claim_label = label

            claim = self.claims.get(key)
            if claim is None:
                claim = Claim(key, submission.component, submission.claim_id, label)
                self.claims[key] = claim
            claim.add(submission)
            info = self.sources.get(submission.source_id)
            if info is not None:
                info.claim_labels[label] = True

    def _enrich_issue_claims(self):
        labels = {
            submission.submission_id: submission.claim_label for submission in self.submissions
        }
        for issue in self.issues:
            if issue["claim_label"] is None and issue["submission_id"] in labels:
                issue["claim_label"] = labels[issue["submission_id"]]

    @staticmethod
    def _select_effective(submissions):
        valid = [item for item in submissions if item.evidence.is_valid]
        candidates = valid or submissions
        return max(candidates, key=lambda item: item.sort_key())

    def _build_claims(self):
        for claim in self.claims.values():
            for root, chain_submissions in claim.chains.items():
                selected = self._select_effective(chain_submissions)
                vectors_by_source = {}
                source_type_counts = OrderedDict()
                for item in chain_submissions:
                    source_type_counts[item.source_type] = (
                        source_type_counts.get(item.source_type, 0) + 1
                    )
                    if item.evidence.is_valid:
                        vectors_by_source.setdefault(item.source_id, {})[
                            item.evidence.fingerprint()
                        ] = True

                conflicted_sources = [
                    source_id
                    for source_id, vectors in vectors_by_source.items()
                    if len(vectors) > 1
                ]
                if conflicted_sources:
                    self._warning(
                        "intra_chain_vector_conflict",
                        (
                            "source(s) {0} in chain {1} submitted different valid vectors for {2}"
                        ).format(", ".join(sorted(conflicted_sources)), root, claim.claim_label),
                        submission=selected,
                    )

                info = self.sources.get(root)
                chain = OrderedDict(
                    [
                        ("root_source_id", root),
                        ("root_resolved", bool(info.resolved) if info else False),
                        ("root_owner", info.owner if info else None),
                        ("source_type", selected.source_type),
                        ("submissions", len(chain_submissions)),
                        ("selected_submission_id", selected.submission_id),
                        ("selected_source_type", selected.source_type),
                        ("selected_observed_at", selected.observed_at),
                        ("selected_chain_path", selected.chain_path),
                        ("chain_depth", selected.chain_depth),
                        ("summary", selected.summary),
                        ("vector", selected.evidence.clean),
                        ("vector_version", selected.evidence.version),
                        ("base_score", selected.evidence.base_score),
                        ("native_severity", selected.evidence.native_severity),
                        ("risk_band", selected.evidence.risk_band),
                        ("source_types", source_type_counts),
                        ("source_ids", sorted(set(item.source_id for item in chain_submissions))),
                        (
                            "agents",
                            sorted(
                                set(item.agent_id for item in chain_submissions if item.agent_id)
                            ),
                        ),
                    ]
                )
                claim.source_chains.append(chain)

            claim.independence, claim.independence_detail = self._assess_independence(
                claim.source_chains
            )

            scored = [chain for chain in claim.source_chains if chain["base_score"] is not None]
            if scored:
                best = max(
                    scored,
                    key=lambda chain: (
                        RISK_ORDER[chain["risk_band"]],
                        chain["base_score"],
                    ),
                )
                claim.highest_score = best["base_score"]
                claim.highest_native_severity = best["native_severity"]
                claim.highest_risk_band = best["risk_band"]

            self.claim_list.append(claim)

        self.claim_list.sort(key=lambda item: (item.component.casefold(), item.claim_label))

    @staticmethod
    def _assess_independence(chains):
        roots = len(chains)
        valid = [chain for chain in chains if chain["base_score"] is not None]
        versions = sorted(set(chain["vector_version"] for chain in valid))
        bands = set(chain["risk_band"] for chain in valid)
        scores = set(round(chain["base_score"], 1) for chain in valid)

        duplicate_groups = OrderedDict()
        for chain in valid:
            key = "{0}|{1}".format(chain["vector_version"], chain["vector"])
            duplicate_groups.setdefault(key, []).append(chain["root_source_id"])
        duplicate_vectors = [
            OrderedDict([("vector", key.split("|", 1)[1]), ("roots", sorted(group))])
            for key, group in duplicate_groups.items()
            if len(group) > 1
        ]

        summary_groups = OrderedDict()
        for chain in chains:
            summary = chain.get("summary")
            if not summary:
                continue
            normalized = re.sub(r"\s+", " ", summary).strip().casefold()
            if normalized:
                summary_groups.setdefault(normalized, []).append(chain["root_source_id"])
        duplicate_summaries = [
            OrderedDict([("summary", key), ("roots", sorted(group))])
            for key, group in summary_groups.items()
            if len(group) > 1
        ]

        roots_without_valid_vector = roots - len(valid)
        if roots == 1:
            status = "single_source"
        elif len(valid) < roots:
            status = "unverified"
        elif len(bands) > 1:
            status = "conflicting"
        elif duplicate_vectors or duplicate_summaries:
            status = "suspected_copy"
        elif len(versions) > 1:
            status = "verified_cross_version"
        else:
            status = "verified_independent"

        if status in ("verified_independent", "verified_cross_version", "conflicting"):
            verified_independent_sources = roots
        elif status == "suspected_copy":
            verified_independent_sources = len(duplicate_groups)
        else:
            verified_independent_sources = 1

        score_values = sorted(score for score in scores)
        score_spread = None
        if score_values:
            score_spread = round(score_values[-1] - score_values[0], 1)

        detail = OrderedDict(
            [
                ("declared_source_chains", roots),
                ("verified_independent_sources", verified_independent_sources),
                ("valid_vector_chains", len(valid)),
                ("vector_versions", versions),
                ("same_base_score", len(scores) == 1 if scores else None),
                ("same_risk_band", len(bands) == 1 if bands else None),
                ("score_spread", score_spread),
                ("roots_without_valid_vector", roots_without_valid_vector),
                ("duplicate_vector_groups", duplicate_vectors),
                ("duplicate_summary_groups", duplicate_summaries),
            ]
        )
        return status, detail

    def _build_components(self):
        for claim in self.claim_list:
            key = claim.component.casefold()
            component = self.components.get(key)
            if component is None:
                component = OrderedDict(
                    [
                        ("component", claim.component),
                        ("claims", []),
                        ("submissions", 0),
                        ("duplicate_submissions", 0),
                        ("independent_roots", OrderedDict()),
                        ("highest_score", None),
                        ("highest_native_severity", None),
                        ("highest_risk_band", "Unscored"),
                        ("risk_band_counts", OrderedDict()),
                        ("vector_versions", OrderedDict()),
                    ]
                )
                self.components[key] = component
            component["claims"].append(claim)
            component["submissions"] += len(claim.submissions)
            component["duplicate_submissions"] += len(claim.submissions) - len(claim.chains)
            for root in claim.chains:
                component["independent_roots"][root] = True
            for version in claim.independence_detail["vector_versions"]:
                component["vector_versions"][version] = True

        for component in self.components.values():
            scored = [claim for claim in component["claims"] if claim.highest_score is not None]
            if scored:
                best = max(
                    scored,
                    key=lambda claim: (
                        RISK_ORDER[claim.highest_risk_band],
                        claim.highest_score,
                    ),
                )
                component["highest_score"] = best.highest_score
                component["highest_native_severity"] = best.highest_native_severity
                component["highest_risk_band"] = best.highest_risk_band
            for claim in component["claims"]:
                band = claim.highest_risk_band
                component["risk_band_counts"][band] = component["risk_band_counts"].get(band, 0) + 1
            self.component_list.append(component)

        self.component_list.sort(
            key=lambda item: (
                -RISK_ORDER[item["highest_risk_band"]],
                -(item["highest_score"] or 0.0),
                item["component"].casefold(),
            )
        )

    def _build_submission_reports(self):
        selected_ids = {}
        chain_sizes = {}
        source_counts = {}
        for claim in self.claim_list:
            for chain in claim.source_chains:
                selected_ids[(claim.key, chain["root_source_id"])] = chain["selected_submission_id"]
            for root, submissions in claim.chains.items():
                chain_sizes[(claim.key, root)] = len(submissions)
                counts = {}
                for submission in submissions:
                    counts[submission.source_id] = counts.get(submission.source_id, 0) + 1
                source_counts[(claim.key, root)] = counts

        for submission in self.submissions:
            chain_key = (submission.claim_key, submission.chain_root)
            selected_id = selected_ids.get(chain_key)
            chain_size = chain_sizes.get(chain_key, 1)
            repeated = source_counts.get(chain_key, {}).get(submission.source_id, 1) > 1
            info = self.sources.get(submission.chain_root)
            self.submission_reports.append(
                OrderedDict(
                    [
                        ("submission_id", submission.submission_id),
                        ("record_number", submission.index + 1),
                        ("component", submission.component),
                        ("claim_id", submission.claim_id),
                        ("claim_label", submission.claim_label),
                        ("source_id", submission.source_id),
                        ("source_type", submission.source_type),
                        ("derived_from", submission.derived_from),
                        ("agent_id", submission.agent_id),
                        ("observed_at", submission.observed_at),
                        ("chain_root", submission.chain_root),
                        ("chain_path", submission.chain_path),
                        ("chain_depth", submission.chain_depth),
                        ("root_resolved", bool(info.resolved) if info else False),
                        ("chain_size", chain_size),
                        ("selected", submission.submission_id == selected_id),
                        ("selected_submission_id", selected_id),
                        ("collapsed", chain_size > 1 and submission.submission_id != selected_id),
                        ("repeat_source", repeated),
                        ("vector_status", submission.evidence.status),
                        ("vector_version", submission.evidence.version),
                        ("clean_vector", submission.evidence.clean),
                        ("base_score", submission.evidence.base_score),
                        ("native_severity", submission.evidence.native_severity),
                        ("risk_band", submission.evidence.risk_band),
                        ("vector_error", submission.evidence.error),
                    ]
                )
            )

    def _build_unclaimed(self):
        for info in self.sources.values():
            if info.owner:
                continue
            is_root = not info.derived_from
            reason = "missing_parent" if not info.resolved else "no_owner"
            if info.resolved:
                submissions = len(info.submissions)
                agents = sorted(info.agents)
                components = sorted(info.components)
                claims = sorted(info.claim_labels)
            else:
                rooted = [
                    submission
                    for submission in self.submissions
                    if submission.chain_root == info.source_id
                ]
                submissions = len(rooted)
                agents = sorted(set(item.agent_id for item in rooted if item.agent_id))
                components = sorted(set(item.component for item in rooted))
                claims = sorted(set(item.claim_label for item in rooted if item.claim_label))
            self.unclaimed_sources.append(
                OrderedDict(
                    [
                        ("source_id", info.source_id),
                        ("reason", reason),
                        ("resolved", info.resolved),
                        ("source_type", info.source_type or "unknown"),
                        ("derived_from", info.derived_from),
                        ("is_root", is_root),
                        ("owner", info.owner),
                        ("submissions", submissions),
                        ("agents", agents),
                        ("components", components),
                        ("claims", claims),
                    ]
                )
            )

        self.unclaimed_sources.sort(
            key=lambda item: (
                0 if item["is_root"] else 1,
                0 if not item["resolved"] else 1,
                -item["submissions"],
                item["source_id"],
            )
        )

        missing = OrderedDict()
        for info in self.sources.values():
            if info.resolved:
                continue
            missing[info.source_id] = OrderedDict(
                [
                    ("source_id", info.source_id),
                    ("referenced_by", []),
                    ("submissions", 0),
                    ("components", OrderedDict()),
                    ("claims", OrderedDict()),
                ]
            )
        for info in self.sources.values():
            parent = info.derived_from
            if parent and parent in missing:
                missing[parent]["referenced_by"].append(info.source_id)
        for submission in self.submissions:
            root = submission.chain_root
            if root in missing:
                missing[root]["submissions"] += 1
                missing[root]["components"][submission.component] = True
                if submission.claim_label:
                    missing[root]["claims"][submission.claim_label] = True
        for item in missing.values():
            item["referenced_by"] = sorted(set(item["referenced_by"]))
            item["components"] = sorted(item["components"])
            item["claims"] = sorted(item["claims"])
        self.unresolved_parents = sorted(missing.values(), key=lambda item: item["source_id"])

    def _build_summary(self):
        independence_counts = OrderedDict(
            [
                ("single_source", 0),
                ("verified_independent", 0),
                ("verified_cross_version", 0),
                ("suspected_copy", 0),
                ("conflicting", 0),
                ("unverified", 0),
            ]
        )
        for claim in self.claim_list:
            independence_counts[claim.independence] += 1

        all_roots = OrderedDict()
        for claim in self.claim_list:
            for root in claim.chains:
                all_roots[root] = True

        invalid_vectors = sum(
            1 for submission in self.submissions if submission.evidence.status == "invalid"
        )
        missing_vectors = sum(
            1 for submission in self.submissions if submission.evidence.status == "missing"
        )
        unscored_claims = sum(1 for claim in self.claim_list if claim.highest_score is None)
        duplicate_submissions = sum(
            len(claim.submissions) - len(claim.chains) for claim in self.claim_list
        )

        risk_counts = OrderedDict((band, 0) for band in RISK_BANDS + ("Unscored",))
        for component in self.component_list:
            risk_counts[component["highest_risk_band"]] += 1
        claim_risk_counts = OrderedDict((band, 0) for band in RISK_BANDS + ("Unscored",))
        for claim in self.claim_list:
            claim_risk_counts[claim.highest_risk_band] += 1

        self.summary = OrderedDict(
            [
                ("submissions", len(self.submissions)),
                ("claims", len(self.claim_list)),
                ("components", len(self.component_list)),
                ("duplicate_submissions", duplicate_submissions),
                ("chain_representatives", len(self.submissions) - duplicate_submissions),
                (
                    "repeated_source_submissions",
                    sum(1 for item in self.submission_reports if item["repeat_source"]),
                ),
                ("independent_sources", len(all_roots)),
                (
                    "multi_source_claims",
                    sum(1 for claim in self.claim_list if len(claim.chains) > 1),
                ),
                ("single_source_claims", independence_counts["single_source"]),
                (
                    "verified_independent_claims",
                    independence_counts["verified_independent"]
                    + independence_counts["verified_cross_version"],
                ),
                ("suspected_copy_claims", independence_counts["suspected_copy"]),
                ("conflicting_claims", independence_counts["conflicting"]),
                ("unverified_claims", independence_counts["unverified"]),
                ("unscored_claims", unscored_claims),
                ("invalid_vectors", invalid_vectors),
                ("missing_vectors", missing_vectors),
                ("unclaimed_sources", len(self.unclaimed_sources)),
                (
                    "unclaimed_root_sources",
                    sum(1 for item in self.unclaimed_sources if item["is_root"]),
                ),
                ("unresolved_parents", len(self.unresolved_parents)),
                (
                    "deduplication_rate",
                    (
                        round(float(duplicate_submissions) / len(self.submissions), 4)
                        if self.submissions
                        else 0.0
                    ),
                ),
                ("claims_by_independence", independence_counts),
                ("risk_counts", risk_counts),
                ("claim_risk_counts", claim_risk_counts),
            ]
        )

        self.quarterly = OrderedDict(
            [
                ("risk_counts", risk_counts),
                ("claim_risk_counts", claim_risk_counts),
                ("components", self._component_reports()),
            ]
        )

    def _component_reports(self):
        reports = []
        for component in self.component_list:
            reports.append(
                OrderedDict(
                    [
                        ("component", component["component"]),
                        ("claims", len(component["claims"])),
                        ("submissions", component["submissions"]),
                        ("duplicate_submissions", component["duplicate_submissions"]),
                        ("independent_sources", len(component["independent_roots"])),
                        ("highest_score", component["highest_score"]),
                        ("highest_native_severity", component["highest_native_severity"]),
                        ("highest_risk_band", component["highest_risk_band"]),
                        ("risk_band_counts", component["risk_band_counts"]),
                        ("vector_versions", sorted(component["vector_versions"])),
                        ("claim_labels", [claim.claim_label for claim in component["claims"]]),
                    ]
                )
            )
        return reports

    def report(self, generated_at=None):
        """Return a JSON-serializable operations report."""
        if generated_at is None:
            generated_at = (
                datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
            )
        return OrderedDict(
            [
                ("schema_version", SCHEMA_VERSION),
                ("generated_at", generated_at),
                ("summary", self.summary),
                ("quarterly", self.quarterly),
                ("claims", [claim.as_dict() for claim in self.claim_list]),
                ("submissions", self.submission_reports),
                ("unclaimed_sources", self.unclaimed_sources),
                ("unresolved_parents", self.unresolved_parents),
                ("issues", self.issues),
            ]
        )


def analyze_ledger(records, strict=False, generated_at=None):
    """Analyze records and return a report dictionary."""
    ledger = SourceChainLedger(records, strict=strict)
    return ledger.report(generated_at=generated_at)


def _json_records_from_text(text, name="<input>"):
    try:
        parsed = json.loads(text)
    except ValueError as exc:
        raise LedgerError("cannot parse {0} as JSON: {1}".format(name, exc))
    if isinstance(parsed, list):
        return parsed
    if isinstance(parsed, dict):
        if "submissions" in parsed and isinstance(parsed["submissions"], list):
            return parsed["submissions"]
        if "records" in parsed and isinstance(parsed["records"], list):
            return parsed["records"]
    raise LedgerError(
        "{0} must contain a list of records or an object with a 'submissions' list".format(name)
    )


def _jsonl_records_from_text(text, name="<input>"):
    records = []
    for line_number, line in enumerate(text.splitlines(), 1):
        line = line.strip()
        if not line:
            continue
        try:
            record = json.loads(line)
        except ValueError as exc:
            raise LedgerError(
                "cannot parse {0} line {1} as JSON: {2}".format(name, line_number, exc)
            )
        if not isinstance(record, dict):
            raise LedgerError("{0} line {1} is not an object".format(name, line_number))
        records.append(record)
    return records


def _csv_records_from_text(text, name="<input>"):
    try:
        reader = csv.DictReader(io.StringIO(text))
        return [dict(row) for row in reader if any(value for value in row.values())]
    except csv.Error as exc:
        raise LedgerError("cannot parse {0} as CSV: {1}".format(name, exc))


def loads_records(text, input_format="auto", name="<input>"):
    """Load records from JSON, JSONL or CSV text."""
    if text.startswith("\ufeff"):
        text = text[1:]
    if input_format == "json":
        return _json_records_from_text(text, name)
    if input_format == "jsonl":
        return _jsonl_records_from_text(text, name)
    if input_format == "csv":
        return _csv_records_from_text(text, name)
    if input_format != "auto":
        raise LedgerError("unknown input format: {0}".format(input_format))

    stripped = text.lstrip()
    if not stripped:
        return []
    if stripped.startswith("["):
        return _json_records_from_text(text, name)
    if stripped.startswith("{"):
        try:
            return _json_records_from_text(text, name)
        except LedgerError:
            return _jsonl_records_from_text(text, name)
    return _csv_records_from_text(text, name)


def load_records(path, input_format="auto"):
    """Load records from a file path or stdin (``-``)."""
    if path == "-":
        return loads_records(sys.stdin.read(), input_format=input_format, name="<stdin>")
    with io.open(path, "r", encoding="utf-8") as handle:
        return loads_records(handle.read(), input_format=input_format, name=path)


def _cell(value):
    if value is None:
        return ""
    return str(value).replace("|", "\\|").replace("\n", " ")


def _table(headers, rows):
    lines = ["| " + " | ".join(headers) + " |"]
    lines.append("| " + " | ".join(["---"] * len(headers)) + " |")
    for row in rows:
        lines.append("| " + " | ".join(_cell(value) for value in row) + " |")
    return "\n".join(lines)


def report_to_markdown(report):
    """Render an operations report as Markdown."""
    summary = report["summary"]
    quarterly = report["quarterly"]
    lines = ["# Offline score ledger report", ""]
    lines.append("Generated: {0}".format(report.get("generated_at") or "(not set)"))
    lines.append("")
    lines.append("## Summary")
    lines.append("")
    summary_rows = [
        ["Submissions", summary["submissions"]],
        ["Claims", summary["claims"]],
        ["Components", summary["components"]],
        ["Duplicate submissions removed", summary["duplicate_submissions"]],
        ["Duplicate share", "{0:.1%}".format(summary["deduplication_rate"])],
        ["Chain representatives", summary["chain_representatives"]],
        ["Same-source repeat entries", summary["repeated_source_submissions"]],
        ["Independent source chains", summary["independent_sources"]],
        ["Verified independent claims", summary["verified_independent_claims"]],
        ["Suspected copies", summary["suspected_copy_claims"]],
        ["Conflicting claims", summary["conflicting_claims"]],
        ["Unverified claims", summary["unverified_claims"]],
        ["Unclaimed sources", summary["unclaimed_sources"]],
        ["  of which roots", summary["unclaimed_root_sources"]],
        ["Unresolved parents", summary["unresolved_parents"]],
        ["Invalid vectors", summary["invalid_vectors"]],
    ]
    lines.append(_table(["Metric", "Value"], summary_rows))
    lines.append("")

    lines.append("## Quarterly risk counts")
    lines.append("")
    lines.append(
        "Risk bands are unified across CVSS versions using the v3/v4 thresholds. "
        "Native severity is shown separately for audit."
    )
    lines.append("")
    lines.append("### Components (highest risk per component)")
    lines.append("")
    risk_rows = [[band, count] for band, count in quarterly["risk_counts"].items()]
    lines.append(_table(["Highest risk band", "Components"], risk_rows))
    lines.append("")
    lines.append("### Deduplicated claims (highest risk per claim)")
    lines.append("")
    claim_risk_rows = [[band, count] for band, count in quarterly["claim_risk_counts"].items()]
    lines.append(_table(["Highest risk band", "Deduplicated claims"], claim_risk_rows))
    lines.append("")
    lines.append("### Component detail")
    lines.append("")
    component_rows = []
    for component in quarterly["components"]:
        component_rows.append(
            [
                component["component"],
                component["highest_risk_band"],
                component["highest_score"],
                component["highest_native_severity"],
                component["claims"],
                component["submissions"],
                component["duplicate_submissions"],
                component["independent_sources"],
            ]
        )
    lines.append(
        _table(
            [
                "Component",
                "Highest band",
                "Score",
                "Native severity",
                "Claims",
                "Submissions",
                "Dup removed",
                "Independent roots",
            ],
            component_rows,
        )
    )
    lines.append("")

    lines.append("## Claim deduplication")
    lines.append("")
    claim_rows = []
    for claim in report["claims"]:
        claim_rows.append(
            [
                claim["component"],
                claim["claim_label"],
                claim["independence"],
                claim["chains"],
                claim["submissions"],
                claim["duplicate_submissions"],
                ", ".join(claim["vector_versions"]),
                claim["highest_score"],
                claim["highest_risk_band"],
            ]
        )
    lines.append(
        _table(
            [
                "Component",
                "Claim",
                "Independence",
                "Chains",
                "Subs",
                "Dup",
                "Versions",
                "Highest",
                "Band",
            ],
            claim_rows,
        )
    )
    lines.append("")

    lines.append("## Source chain evidence")
    lines.append("")
    chain_rows = []
    for claim in report["claims"]:
        for chain in claim["source_chains"]:
            root = chain["root_source_id"]
            if not chain["root_resolved"]:
                root += " (missing)"
            chain_rows.append(
                [
                    claim["component"],
                    claim["claim_label"],
                    root,
                    chain["selected_source_type"],
                    chain["selected_submission_id"],
                    chain["chain_depth"],
                    chain["vector_version"],
                    chain["base_score"],
                    chain["risk_band"],
                    chain["submissions"],
                    " <- ".join(chain["selected_chain_path"]),
                ]
            )
    lines.append(
        _table(
            [
                "Component",
                "Claim",
                "Root",
                "Selected type",
                "Selected entry",
                "Depth",
                "Vector",
                "Score",
                "Band",
                "Subs",
                "Selected chain path",
            ],
            chain_rows,
        )
    )
    lines.append("")

    lines.append("## Unclaimed sources")
    lines.append("")
    if report["unclaimed_sources"]:
        unclaimed_rows = []
        for item in report["unclaimed_sources"]:
            unclaimed_rows.append(
                [
                    item["source_id"],
                    item["reason"],
                    "yes" if item["is_root"] else "no",
                    item["source_type"],
                    item["submissions"],
                    ", ".join(item["claims"]),
                ]
            )
        lines.append(
            _table(
                ["Source", "Reason", "Root", "Type", "Subs", "Claims"],
                unclaimed_rows,
            )
        )
    else:
        lines.append("None.")
    lines.append("")

    lines.append("## Data quality")
    lines.append("")
    if report["issues"]:
        issue_rows = []
        for issue in report["issues"]:
            issue_rows.append(
                [
                    issue["severity"],
                    issue["code"],
                    issue["submission_id"],
                    issue["source_id"],
                    issue["message"],
                ]
            )
        lines.append(
            _table(
                ["Severity", "Code", "Submission", "Source", "Message"],
                issue_rows,
            )
        )
    else:
        lines.append("No issues.")
    lines.append("")
    return "\n".join(lines)


def report_to_csv(report):
    """Render a flat, machine-readable CSV report."""
    output = io.StringIO()
    writer = csv.writer(output, lineterminator="\n")
    writer.writerow(
        [
            "record_type",
            "component",
            "claim_id",
            "claim_label",
            "source_id",
            "source_type",
            "root_source_id",
            "owner",
            "independence",
            "submissions",
            "independent_sources",
            "duplicate_submissions",
            "vector_version",
            "base_score",
            "risk_band",
            "native_severity",
            "versions",
            "reason",
            "detail",
        ]
    )
    summary = report["summary"]
    writer.writerow(
        [
            "summary",
            "",
            "",
            "",
            "",
            "",
            "",
            "",
            "",
            summary["submissions"],
            summary["independent_sources"],
            summary["duplicate_submissions"],
            "",
            "",
            "",
            "",
            "",
            "",
            json.dumps(summary, ensure_ascii=False),
        ]
    )
    for component in report["quarterly"]["components"]:
        writer.writerow(
            [
                "component",
                component["component"],
                "",
                "",
                "",
                "",
                "",
                "",
                "",
                component["submissions"],
                component["independent_sources"],
                component["duplicate_submissions"],
                "",
                component["highest_score"],
                component["highest_risk_band"],
                component["highest_native_severity"],
                "|".join(component["vector_versions"]),
                "",
                "",
            ]
        )
    for claim in report["claims"]:
        chains = claim["source_chains"]
        writer.writerow(
            [
                "claim",
                claim["component"],
                claim["claim_id"],
                claim["claim_label"],
                "|".join(sorted(set(chain["root_source_id"] for chain in chains))),
                "",
                "",
                "",
                claim["independence"],
                claim["submissions"],
                claim["independent_sources"],
                claim["duplicate_submissions"],
                "|".join(claim["vector_versions"]),
                claim["highest_score"],
                claim["highest_risk_band"],
                claim["highest_native_severity"],
                "",
                "",
                "",
            ]
        )
    for submission in report["submissions"]:
        writer.writerow(
            [
                "submission",
                submission["component"],
                submission["claim_id"],
                submission["claim_label"],
                submission["source_id"],
                submission["source_type"],
                submission["chain_root"],
                "",
                "",
                1,
                "",
                "",
                submission["vector_version"],
                submission["base_score"],
                submission["risk_band"],
                submission["native_severity"],
                "",
                "collapsed" if submission["collapsed"] else "selected",
                json.dumps(submission, ensure_ascii=False),
            ]
        )
    for item in report["unclaimed_sources"]:
        writer.writerow(
            [
                "unclaimed_source",
                "",
                "",
                "",
                item["source_id"],
                item["source_type"],
                "",
                item["owner"],
                "",
                item["submissions"],
                "",
                "",
                "",
                "",
                "",
                "",
                "",
                item["reason"],
                json.dumps(item, ensure_ascii=False),
            ]
        )
    return output.getvalue()


def _infer_report_format(output):
    if output and output != "-":
        lowered = output.lower()
        if lowered.endswith(".json"):
            return "json"
        if lowered.endswith(".md") or lowered.endswith(".markdown"):
            return "markdown"
        if lowered.endswith(".csv"):
            return "csv"
    return "markdown"


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="cvss_source_chain",
        description=(
            "Deduplicate offline CVSS score entries by source chain and report "
            "quarterly highest-risk counts plus unclaimed sources."
        ),
    )
    parser.add_argument("input", nargs="?", default="-", help="ledger path, or - for stdin")
    parser.add_argument(
        "-i",
        "--input-format",
        choices=("auto", "json", "jsonl", "csv"),
        default="auto",
        help="input format (default: auto)",
    )
    parser.add_argument("-o", "--output", default="-", help="report path, or - for stdout")
    parser.add_argument(
        "-f",
        "--report-format",
        choices=("json", "markdown", "csv"),
        default=None,
        help="report format (default: infer from output extension, else markdown)",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="fail if any data-quality warning is present",
    )
    parser.add_argument("--indent", type=int, default=2, help="JSON indentation (default: 2)")
    args = parser.parse_args(argv)

    try:
        records = load_records(args.input, input_format=args.input_format)
        ledger = SourceChainLedger(records, strict=args.strict)
        report = ledger.report()
        report_format = args.report_format or _infer_report_format(args.output)
        if report_format == "json":
            rendered = json.dumps(report, indent=args.indent, ensure_ascii=False) + "\n"
        elif report_format == "csv":
            rendered = report_to_csv(report)
        else:
            rendered = report_to_markdown(report)

        if args.output == "-":
            sys.stdout.write(rendered)
        else:
            with io.open(args.output, "w", encoding="utf-8") as handle:
                handle.write(rendered)
            sys.stderr.write("wrote {0} report to {1}\n".format(report_format, args.output))
    except (LedgerError, IOError, OSError, ValueError) as exc:
        sys.stderr.write("error: {0}\n".format(exc))
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
