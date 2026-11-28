"""Rank fix options with an existing CVSS scorer under disputed metrics.

The score itself is always produced by :class:`cvss.cvss2.CVSS2`,
:class:`cvss.cvss3.CVSS3` or :class:`cvss.cvss4.CVSS4`.  This module only adds
the review layer around that scorer:

* allowed alternative metric values are read from a separate rule file,
* every combination of those values is a numbered condition (scenario),
* equal scores are broken only by the rule's manual priority (then by id),
* options are classified as required / possible / excluded across conditions,
* each option gets a first-out witness (and first-drop / first-entry when they
  differ from first-out).

The first allowed value of every disputed metric is the baseline.  Conditions
are enumerated in rule order, with the last metric varying fastest, so the
condition order is deterministic and can be quoted in meeting minutes.
"""

from __future__ import unicode_literals

import hashlib
import itertools
import json

from .constants2 import METRICS_VALUE_NAMES as METRICS_VALUE_NAMES_2
from .constants3 import METRICS_VALUE_NAMES as METRICS_VALUE_NAMES_3
from .constants4 import METRICS_VALUE_NAMES as METRICS_VALUE_NAMES_4
from .cvss2 import CVSS2
from .cvss3 import CVSS3
from .cvss4 import CVSS4
from .exceptions import CVSSError


class RankingError(ValueError):
    """Raised for an invalid rule, candidate set, or scoring input."""


_SCORER_ALIASES = {
    "2": "CVSS2",
    "V2": "CVSS2",
    "CVSS2": "CVSS2",
    "CVSS2.0": "CVSS2",
    "CVSS:2.0": "CVSS2",
    "3": "CVSS3",
    "V3": "CVSS3",
    "CVSS3": "CVSS3",
    "CVSS3.0": "CVSS3",
    "CVSS3.1": "CVSS3",
    "CVSS:3.0": "CVSS3",
    "CVSS:3.1": "CVSS3",
    "4": "CVSS4",
    "V4": "CVSS4",
    "CVSS4": "CVSS4",
    "CVSS4.0": "CVSS4",
    "CVSS:4.0": "CVSS4",
}

_SCORERS = {
    "CVSS2": (CVSS2, METRICS_VALUE_NAMES_2),
    "CVSS3": (CVSS3, METRICS_VALUE_NAMES_3),
    "CVSS4": (CVSS4, METRICS_VALUE_NAMES_4),
}


def normalize_scorer(name):
    """Return the canonical scorer name (CVSS2, CVSS3 or CVSS4)."""
    if not isinstance(name, str):
        raise RankingError("scorer must be a string")
    key = name.strip().upper()
    try:
        return _SCORER_ALIASES[key]
    except KeyError:
        raise RankingError(
            "unknown scorer {0!r}; use CVSS2, CVSS3 or CVSS4".format(name)
        )


def _require_string(value, what):
    if not isinstance(value, str) or not value.strip():
        raise RankingError("{0} must be a non-empty string".format(what))
    return value.strip()


class Candidate(object):
    """One fix option and the CVSS vector supplied by the material."""

    __slots__ = ("id", "vector", "title", "note")

    def __init__(self, candidate_id, vector, title=None, note=None):
        self.id = candidate_id
        self.vector = vector
        self.title = title
        self.note = note


class DisputedMetric(object):
    """A metric whose material permits more than one value."""

    __slots__ = ("metric", "allowed_values", "applies_to")

    def __init__(self, metric, allowed_values, applies_to=None):
        self.metric = metric
        self.allowed_values = tuple(allowed_values)
        self.applies_to = None if applies_to is None else tuple(applies_to)


class RankingRule(object):
    """Parsed, reviewable rule loaded from its own JSON file."""

    __slots__ = (
        "scorer_name",
        "scorer_class",
        "metric_values",
        "top_n",
        "disputed",
        "manual_priority",
        "max_scenarios",
        "raw",
        "fingerprint",
        "source",
    )

    def __init__(
        self,
        scorer_name,
        top_n,
        disputed,
        manual_priority,
        max_scenarios,
        raw,
        fingerprint,
        source=None,
    ):
        self.scorer_name = scorer_name
        self.scorer_class, self.metric_values = _SCORERS[scorer_name]
        self.top_n = top_n
        self.disputed = tuple(disputed)
        self.manual_priority = tuple(manual_priority)
        self.max_scenarios = max_scenarios
        self.raw = raw
        self.fingerprint = fingerprint
        self.source = source


class Condition(object):
    """One allowed combination of disputed metric values."""

    __slots__ = ("index", "code", "assignments", "baseline", "overrides", "label")

    def __init__(self, index, assignments, baseline, overrides, label):
        self.index = index
        self.code = "S{0:02d}".format(index)
        self.assignments = tuple(assignments)
        self.baseline = baseline
        self.overrides = overrides
        self.label = label


def load_json(path):
    """Load a UTF-8 JSON document."""
    with open(path, "r", encoding="utf-8") as handle:
        return json.load(handle)


def parse_candidates(data):
    """Parse either a list of candidates or an object with a candidates key."""
    if isinstance(data, dict):
        if "candidates" not in data:
            raise RankingError("candidate document must contain a 'candidates' list")
        items = data["candidates"]
    else:
        items = data
    if not isinstance(items, list) or not items:
        raise RankingError("candidates must be a non-empty list")

    candidates = []
    seen = set()
    for index, item in enumerate(items):
        if not isinstance(item, dict):
            raise RankingError("candidate {0} must be an object".format(index))
        candidate_id = _require_string(item.get("id"), "candidate id")
        if candidate_id in seen:
            raise RankingError("duplicate candidate id {0!r}".format(candidate_id))
        seen.add(candidate_id)
        vector = _require_string(
            item.get("vector"), "vector for candidate {0}".format(candidate_id)
        )
        title = item.get("title")
        note = item.get("note")
        if title is not None and not isinstance(title, str):
            raise RankingError("title for candidate {0} must be a string".format(candidate_id))
        if note is not None and not isinstance(note, str):
            raise RankingError("note for candidate {0} must be a string".format(candidate_id))
        candidates.append(Candidate(candidate_id, vector, title, note))
    return candidates


def parse_rule(data):
    """Parse the separate rule document and compute its stable fingerprint."""
    if not isinstance(data, dict):
        raise RankingError("rule must be a JSON object")

    scorer_name = normalize_scorer(data.get("scorer", "CVSS4"))

    top_n = data.get("top_n", 10)
    if isinstance(top_n, bool) or not isinstance(top_n, int) or top_n < 1:
        raise RankingError("top_n must be a positive integer")

    max_scenarios = data.get("max_scenarios", 256)
    if isinstance(max_scenarios, bool) or not isinstance(max_scenarios, int) or max_scenarios < 1:
        raise RankingError("max_scenarios must be a positive integer")

    if "disputed_metrics" in data and "disputed" in data:
        raise RankingError("use only one of 'disputed_metrics' and 'disputed'")
    raw_disputed = data.get("disputed_metrics", data.get("disputed", []))
    if isinstance(raw_disputed, dict):
        raw_disputed = [raw_disputed]
    if not isinstance(raw_disputed, list):
        raise RankingError("disputed_metrics must be a list or an object")

    disputed = []
    for index, item in enumerate(raw_disputed):
        if not isinstance(item, dict):
            raise RankingError("disputed_metrics[{0}] must be an object".format(index))
        metric = _require_string(item.get("metric"), "disputed metric name")

        if "allowed_values" in item and "values" in item:
            raise RankingError(
                "disputed metric {0}: use only one of 'allowed_values' and 'values'".format(metric)
            )
        values = item.get("allowed_values", item.get("values"))
        if not isinstance(values, list) or not values:
            raise RankingError(
                "disputed metric {0}: allowed_values must be a non-empty list".format(metric)
            )
        clean_values = []
        for value in values:
            clean_values.append(_require_string(value, "value for metric {0}".format(metric)))
        if len(set(clean_values)) != len(clean_values):
            raise RankingError("disputed metric {0}: duplicate allowed value".format(metric))

        applies_to = item.get("applies_to")
        if applies_to is not None:
            if not isinstance(applies_to, list) or not applies_to:
                raise RankingError(
                    "disputed metric {0}: applies_to must be a non-empty list".format(metric)
                )
            clean_applies_to = []
            for candidate_id in applies_to:
                clean_applies_to.append(
                    _require_string(candidate_id, "candidate id in applies_to")
                )
            if len(set(clean_applies_to)) != len(clean_applies_to):
                raise RankingError(
                    "disputed metric {0}: duplicate candidate id in applies_to".format(metric)
                )
            applies_to = clean_applies_to

        disputed.append(DisputedMetric(metric, clean_values, applies_to))

    if "manual_priority" in data and "tie_break" in data:
        raise RankingError("use only one of 'manual_priority' and 'tie_break'")
    raw_priority = data.get("manual_priority", data.get("tie_break", []))
    if raw_priority is None:
        raw_priority = []
    if not isinstance(raw_priority, list):
        raise RankingError("manual_priority must be a list of candidate ids")
    manual_priority = []
    for candidate_id in raw_priority:
        manual_priority.append(
            _require_string(candidate_id, "candidate id in manual_priority")
        )
    if len(set(manual_priority)) != len(manual_priority):
        raise RankingError("manual_priority contains a duplicate candidate id")

    canonical = json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    fingerprint = hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    return RankingRule(
        scorer_name=scorer_name,
        top_n=top_n,
        disputed=disputed,
        manual_priority=manual_priority,
        max_scenarios=max_scenarios,
        raw=data,
        fingerprint=fingerprint,
    )


def load_candidates(path):
    """Load candidates from a JSON file."""
    return parse_candidates(load_json(path))


def load_rule(path):
    """Load a rule from a JSON file and retain its source path for the report."""
    rule = parse_rule(load_json(path))
    rule.source = path
    return rule


def get_metric_value(vector, metric):
    """Return a metric's current value in a vector, or None if it is absent."""
    found = None
    for part in vector.split("/"):
        name, separator, value = part.partition(":")
        if separator and name == metric:
            if found is not None:
                raise RankingError("vector contains metric {0!r} more than once".format(metric))
            found = value
    return found


def apply_metric(vector, metric, value, scorer_name="CVSS4"):
    """Return a vector with one metric replaced, or appended if it was absent.

    The value is checked against the existing scorer's allowed values, so the
    rule cannot silently introduce a typo that the scorer might interpret
    differently.
    """
    scorer_name = normalize_scorer(scorer_name)
    metric_values = _SCORERS[scorer_name][1]
    if metric not in metric_values:
        raise RankingError(
            "metric {0!r} is not valid for {1}; valid metrics: {2}".format(
                metric, scorer_name, ", ".join(metric_values)
            )
        )
    if value not in metric_values[metric]:
        raise RankingError(
            "value {0!r} is not valid for {1}/{2}; valid values: {3}".format(
                value, scorer_name, metric, ", ".join(metric_values[metric])
            )
        )

    parts = vector.split("/")
    indexes = []
    for index, part in enumerate(parts):
        name, separator, unused = part.partition(":")
        if separator and name == metric:
            indexes.append(index)
    if len(indexes) > 1:
        raise RankingError("vector contains metric {0!r} more than once".format(metric))
    if indexes:
        parts[indexes[0]] = "{0}:{1}".format(metric, value)
    else:
        parts.append("{0}:{1}".format(metric, value))
    return "/".join(parts)


def _validate_rule(rule, candidates):
    by_id = {candidate.id: candidate for candidate in candidates}
    all_ids = [candidate.id for candidate in candidates]
    known_ids = set(all_ids)

    for candidate_id in rule.manual_priority:
        if candidate_id not in known_ids:
            raise RankingError(
                "manual_priority references unknown candidate {0!r}".format(candidate_id)
            )

    seen_pairs = {}
    for disputed in rule.disputed:
        if disputed.metric not in rule.metric_values:
            raise RankingError(
                "metric {0!r} is not valid for {1}; valid metrics: {2}".format(
                    disputed.metric, rule.scorer_name, ", ".join(rule.metric_values)
                )
            )
        valid_values = rule.metric_values[disputed.metric]
        for value in disputed.allowed_values:
            if value not in valid_values:
                raise RankingError(
                    "value {0!r} is not valid for {1}/{2}; valid values: {3}".format(
                        value,
                        rule.scorer_name,
                        disputed.metric,
                        ", ".join(valid_values),
                    )
                )

        targets = disputed.applies_to if disputed.applies_to is not None else all_ids
        for candidate_id in targets:
            if candidate_id not in known_ids:
                raise RankingError(
                    "disputed metric {0} references unknown candidate {1!r}".format(
                        disputed.metric, candidate_id
                    )
                )
            pair = (disputed.metric, candidate_id)
            if pair in seen_pairs:
                raise RankingError(
                    "disputed metric {0} applies to candidate {1} more than once".format(
                        disputed.metric, candidate_id
                    )
                )
            seen_pairs[pair] = disputed

            current = get_metric_value(by_id[candidate_id].vector, disputed.metric)
            if current is not None and current not in disputed.allowed_values:
                raise RankingError(
                    "candidate {0} has {1}={2}, which is not in allowed_values {3}".format(
                        candidate_id,
                        disputed.metric,
                        current,
                        list(disputed.allowed_values),
                    )
                )
            if current is not None and current != disputed.allowed_values[0]:
                raise RankingError(
                    "candidate {0} has {1}={2}, but the first allowed value ({3}) is the "
                    "baseline; reorder allowed_values so the material's baseline is first".format(
                        candidate_id,
                        disputed.metric,
                        current,
                        disputed.allowed_values[0],
                    )
                )


def _condition_label(assignments, baseline):
    if not assignments:
        return "baseline (no disputed metric)"
    text = ", ".join(
        "{0}={1}".format(assignment["metric"], assignment["value"])
        for assignment in assignments
    )
    if baseline:
        return "baseline: " + text
    return text


def build_conditions(rule, candidates):
    """Enumerate conditions in rule order; S00 is the baseline."""
    if not rule.disputed:
        assignments = []
        return [
            Condition(0, assignments, True, {}, _condition_label(assignments, True))
        ]

    total = 1
    for disputed in rule.disputed:
        total *= len(disputed.allowed_values)
        if total > rule.max_scenarios:
            raise RankingError(
                "rule expands to more than {0} scenarios; reduce disputed values or "
                "split the rule".format(rule.max_scenarios)
            )

    all_ids = tuple(candidate.id for candidate in candidates)
    conditions = []
    combinations = itertools.product(
        *[disputed.allowed_values for disputed in rule.disputed]
    )
    for index, combination in enumerate(combinations):
        assignments = []
        overrides = {}
        for disputed, value in zip(rule.disputed, combination):
            targets = disputed.applies_to if disputed.applies_to is not None else all_ids
            assignments.append(
                {
                    "metric": disputed.metric,
                    "value": value,
                    "applies_to": None if disputed.applies_to is None else list(targets),
                }
            )
            for candidate_id in targets:
                overrides.setdefault(candidate_id, {})[disputed.metric] = value
        baseline = index == 0
        conditions.append(
            Condition(
                index,
                assignments,
                baseline,
                overrides,
                _condition_label(assignments, baseline),
            )
        )
    return conditions


def _score_vector(scorer_class, vector, candidate_id, scorer_name):
    try:
        scores = scorer_class(vector).scores()
        return float(scores[0])
    except (CVSSError, ValueError, KeyError, IndexError, TypeError) as exc:
        raise RankingError(
            "candidate {0} has an invalid {1} vector {2!r}: {3}".format(
                candidate_id, scorer_name, vector, exc
            )
        )


def rank_condition(rule, candidates, condition):
    """Score and rank every candidate under one condition."""
    priority = {candidate_id: index for index, candidate_id in enumerate(rule.manual_priority)}
    entries = []
    for candidate in candidates:
        vector = candidate.vector
        for metric, value in condition.overrides.get(candidate.id, {}).items():
            vector = apply_metric(vector, metric, value, rule.scorer_name)
        score = _score_vector(rule.scorer_class, vector, candidate.id, rule.scorer_name)
        entries.append(
            {
                "id": candidate.id,
                "title": candidate.title,
                "score": score,
                "vector": vector,
                "priority_index": priority.get(candidate.id),
            }
        )

    fallback_priority = len(priority)
    entries.sort(
        key=lambda entry: (
            -entry["score"],
            entry["priority_index"]
            if entry["priority_index"] is not None
            else fallback_priority,
            entry["id"],
        )
    )
    for index, entry in enumerate(entries):
        entry["rank"] = index + 1
        entry["in_top_n"] = entry["rank"] <= rule.top_n
        same_previous = index > 0 and entry["score"] == entries[index - 1]["score"]
        same_next = index + 1 < len(entries) and entry["score"] == entries[index + 1]["score"]
        entry["tie"] = same_previous or same_next

    cutoff_rank = min(rule.top_n, len(entries))
    cutoff = entries[cutoff_rank - 1] if cutoff_rank else None
    return {
        "entries": entries,
        "by_id": {entry["id"]: entry for entry in entries},
        "cutoff_rank": cutoff_rank,
        "cutoff": cutoff,
    }


class RankingReport(object):
    """Reviewable result of applying a rule to a candidate set."""

    def __init__(self, rule, candidates, conditions, rankings):
        self.rule = rule
        self.candidates = tuple(candidates)
        self.conditions = tuple(conditions)
        self.rankings = tuple(rankings)
        self.candidate_by_id = {candidate.id: candidate for candidate in candidates}
        self.priority = {
            candidate_id: index for index, candidate_id in enumerate(rule.manual_priority)
        }
        self._compute()

    def _compute(self):
        all_ids = set(self.candidate_by_id)
        top_sets = []
        self.ranks = {}
        self.scores = {}
        self.inside = {}
        for condition, ranking in zip(self.conditions, self.rankings):
            top = set()
            for entry in ranking["entries"]:
                candidate_id = entry["id"]
                self.ranks.setdefault(candidate_id, {})[condition.code] = entry["rank"]
                self.scores.setdefault(candidate_id, {})[condition.code] = entry["score"]
                self.inside.setdefault(candidate_id, {})[condition.code] = entry["in_top_n"]
                if entry["in_top_n"]:
                    top.add(candidate_id)
            top_sets.append(top)

        required = set.intersection(*top_sets) if top_sets else set()
        ever_inside = set.union(*top_sets) if top_sets else set()
        possible = ever_inside - required
        excluded = all_ids - ever_inside

        self.membership = {}
        for candidate_id in all_ids:
            if candidate_id in required:
                self.membership[candidate_id] = "required"
            elif candidate_id in possible:
                self.membership[candidate_id] = "possible"
            else:
                self.membership[candidate_id] = "excluded"

        self.required = self._order_ids(required, "required")
        self.possible = self._order_ids(possible, "possible")
        self.excluded = self._order_ids(excluded, "excluded")
        self.options = [self._option_dict(candidate_id) for candidate_id in sorted(all_ids)]

    def _order_ids(self, ids, mode):
        def key(candidate_id):
            ranks = [self.ranks[candidate_id][condition.code] for condition in self.conditions]
            priority = self.priority.get(candidate_id)
            baseline = self.ranks[candidate_id].get("S00", len(ranks) + 1)
            best = min(ranks)
            priority_key = priority if priority is not None else len(self.priority)
            if mode == "excluded":
                return (best, baseline, priority_key, candidate_id)
            return (baseline, best, priority_key, candidate_id)

        return sorted(ids, key=key)

    def _witness(self, candidate_id, condition_index, previous_index=None):
        condition = self.conditions[condition_index]
        entry = self.rankings[condition_index]["by_id"][candidate_id]
        cutoff = self.rankings[condition_index]["cutoff"]
        witness = {
            "code": condition.code,
            "label": condition.label,
            "baseline": condition.baseline,
            "assignments": [dict(item) for item in condition.assignments],
            "rank": entry["rank"],
            "score": entry["score"],
            "in_top_n": entry["in_top_n"],
            "cutoff_rank": self.rankings[condition_index]["cutoff_rank"],
            "cutoff_option": None if cutoff is None else cutoff["id"],
            "cutoff_score": None if cutoff is None else cutoff["score"],
        }
        if previous_index is not None:
            previous_condition = self.conditions[previous_index]
            previous_entry = self.rankings[previous_index]["by_id"][candidate_id]
            witness["previous"] = {
                "code": previous_condition.code,
                "label": previous_condition.label,
                "rank": previous_entry["rank"],
                "score": previous_entry["score"],
                "in_top_n": previous_entry["in_top_n"],
            }
        return witness

    def _option_dict(self, candidate_id):
        ranks = self.ranks[candidate_id]
        rank_values = [ranks[condition.code] for condition in self.conditions]
        inside_values = [self.inside[candidate_id][condition.code] for condition in self.conditions]

        first_out = None
        first_drop = None
        first_entry = None
        for index, condition in enumerate(self.conditions):
            if not inside_values[index] and first_out is None:
                first_out = self._witness(candidate_id, index)
            if index == 0:
                continue
            if inside_values[index - 1] and not inside_values[index] and first_drop is None:
                first_drop = self._witness(candidate_id, index, index - 1)
            if not inside_values[index - 1] and inside_values[index] and first_entry is None:
                first_entry = self._witness(candidate_id, index, index - 1)

        candidate = self.candidate_by_id[candidate_id]
        return {
            "id": candidate_id,
            "title": candidate.title,
            "note": candidate.note,
            "membership": self.membership[candidate_id],
            "baseline_rank": ranks.get("S00"),
            "best_rank": min(rank_values),
            "worst_rank": max(rank_values),
            "ranks": dict(ranks),
            "scores": dict(self.scores[candidate_id]),
            "in_top_n": {
                condition.code: self.inside[candidate_id][condition.code]
                for condition in self.conditions
            },
            "first_out": first_out,
            "first_drop": first_drop,
            "first_entry": first_entry,
        }

    def as_dict(self):
        """Return a self-contained, JSON-serializable audit record."""
        conditions = []
        for condition, ranking in zip(self.conditions, self.rankings):
            entries = []
            for entry in ranking["entries"]:
                entries.append(
                    {
                        "rank": entry["rank"],
                        "id": entry["id"],
                        "title": entry["title"],
                        "score": entry["score"],
                        "in_top_n": entry["in_top_n"],
                        "tie": entry["tie"],
                        "manual_priority": None
                        if entry["priority_index"] is None
                        else entry["priority_index"] + 1,
                        "vector": entry["vector"],
                    }
                )
            cutoff = ranking["cutoff"]
            conditions.append(
                {
                    "code": condition.code,
                    "baseline": condition.baseline,
                    "label": condition.label,
                    "assignments": [dict(item) for item in condition.assignments],
                    "cutoff": {
                        "rank": ranking["cutoff_rank"],
                        "id": None if cutoff is None else cutoff["id"],
                        "score": None if cutoff is None else cutoff["score"],
                    },
                    "ranking": entries,
                }
            )

        return {
            "scorer": self.rule.scorer_name,
            "score": "base",
            "top_n": self.rule.top_n,
            "rule_sha256": self.rule.fingerprint,
            "rule_source": self.rule.source,
            "rule": self.rule.raw,
            "candidate_count": len(self.candidates),
            "condition_count": len(self.conditions),
            "condition_order": (
                "cartesian product in rule order; last dimension varies fastest; "
                "S00 is baseline"
            ),
            "tie_break": {
                "manual_priority": list(self.rule.manual_priority),
                "fallback": "candidate id ascending",
            },
            "conditions": conditions,
            "sets": {
                "required": list(self.required),
                "possible": list(self.possible),
                "excluded": list(self.excluded),
            },
            "membership": {
                candidate_id: self.membership[candidate_id]
                for candidate_id in sorted(self.membership)
            },
            "options": self.options,
        }

    @staticmethod
    def _format_score(score):
        return "{0:.1f}".format(score)

    @staticmethod
    def _scope_text(applies_to):
        if applies_to is None:
            return "all"
        return ",".join(applies_to)

    def _option_line(self, candidate_id):
        option = next(item for item in self.options if item["id"] == candidate_id)
        line = "  {0:<6} {1:>4}  S00={2} best={3}".format(
            candidate_id,
            self._format_score(option["scores"].get("S00", 0.0)),
            option["baseline_rank"],
            option["best_rank"],
        )
        if option["title"]:
            line += "  " + option["title"]
        return line

    def _first_out_text(self, option):
        witness = option["first_out"]
        if witness is None:
            return "- (all conditions inside)"
        text = "{0} [{1}]: rank {2}, score {3}, cutoff {4} {5}".format(
            witness["code"],
            witness["label"],
            witness["rank"],
            self._format_score(witness["score"]),
            witness["cutoff_option"],
            self._format_score(witness["cutoff_score"])
            if witness["cutoff_score"] is not None
            else "-",
        )
        if option["first_drop"] is not None and witness["code"] == option["first_drop"]["code"]:
            text += " (was inside in {0})".format(option["first_drop"]["previous"]["code"])
        if option["first_entry"] is not None:
            entry = option["first_entry"]
            text += "; first_entry {0} [{1}]: rank {2}".format(
                entry["code"], entry["label"], entry["rank"]
            )
        if option["membership"] == "excluded":
            text += "; never entered"
        return text

    def render_text(self, summary=False):
        """Render a meeting-friendly text report.

        Args:
            summary (bool): omit the full per-condition ranking if True.
        """
        lines = []
        lines.append(
            "CVSS fix ranking: top {0} of {1} options".format(
                self.rule.top_n, len(self.candidates)
            )
        )
        lines.append(
            "Scorer: {0} (base score, scores()[0])".format(self.rule.scorer_name)
        )
        if self.rule.source:
            lines.append("Rule: {0}".format(self.rule.source))
        lines.append("Rule SHA-256: {0}".format(self.rule.fingerprint))
        lines.append(
            "Conditions: {0} (S00 is baseline; order is fixed by the rule)".format(
                len(self.conditions)
            )
        )
        if self.rule.manual_priority:
            lines.append(
                "Manual priority (ties only): {0} (then candidate id)".format(
                    " > ".join(self.rule.manual_priority)
                )
            )
        else:
            lines.append("Manual priority (ties only): none (then candidate id)")
        lines.append("")

        lines.append("Conditions:")
        for condition, ranking in zip(self.conditions, self.rankings):
            scopes = []
            for assignment in condition.assignments:
                scopes.append(
                    "{0} applies to {1}".format(
                        assignment["metric"], self._scope_text(assignment["applies_to"])
                    )
                )
            scope = "; ".join(scopes)
            cutoff = ranking["cutoff"]
            line = "  {0}  {1}".format(condition.code, condition.label)
            if scope:
                line += "  ({0})".format(scope)
            line += "  -- cutoff {0} ({1})".format(
                self._format_score(cutoff["score"]) if cutoff else "-",
                cutoff["id"] if cutoff else "-",
            )
            lines.append(line)
        lines.append("")

        sections = (
            (
                "Required (必选)",
                self.required,
                "in top {0} under every condition".format(self.rule.top_n),
            ),
            (
                "Possible (可能)",
                self.possible,
                "in top {0} under at least one condition, but not all".format(self.rule.top_n),
            ),
            ("Excluded (排除)", self.excluded, "never in top {0}".format(self.rule.top_n)),
        )
        for title, ids, explanation in sections:
            lines.append("{0}: {1} -- {2}".format(title, len(ids), explanation))
            if not ids:
                lines.append("  (none)")
            for candidate_id in ids:
                lines.append(self._option_line(candidate_id))
            lines.append("")

        lines.append("First outside condition per option (逐项首个会外条件):")
        for option in self.options:
            lines.append(
                "  {0:<6} {1:<9} {2}".format(
                    option["id"], option["membership"], self._first_out_text(option)
                )
            )
        lines.append("")

        if not summary:
            lines.append("Condition details:")
            for condition, ranking in zip(self.conditions, self.rankings):
                lines.append(
                    "  {0}  {1}".format(condition.code, condition.label)
                )
                for entry in ranking["entries"]:
                    markers = []
                    if entry["rank"] == ranking["cutoff_rank"]:
                        markers.append("cutoff")
                    if entry["tie"]:
                        if entry["priority_index"] is None:
                            markers.append("tie, id fallback")
                        else:
                            markers.append(
                                "tie, priority {0}".format(entry["priority_index"] + 1)
                            )
                    marker = "  [{0}]".format("; ".join(markers)) if markers else ""
                    line = "    {0:>3}  {1:<6} {2:>4}".format(
                        entry["rank"], entry["id"], self._format_score(entry["score"])
                    )
                    if entry["title"]:
                        line += "  " + entry["title"]
                    line += marker
                    lines.append(line)
                lines.append("")

        return "\n".join(lines).rstrip() + "\n"


def analyze_ranking(rule, candidates):
    """Apply a rule to candidates and return a :class:`RankingReport`.

    ``rule`` may be a :class:`RankingRule` or a raw rule dictionary.  ``candidates``
    may be a list of :class:`Candidate` objects or raw candidate data.
    """
    if isinstance(rule, dict):
        rule = parse_rule(rule)
    if not isinstance(rule, RankingRule):
        raise RankingError("rule must be a RankingRule or a dict")

    if isinstance(candidates, dict):
        candidates = parse_candidates(candidates)
    elif isinstance(candidates, list):
        if not candidates:
            raise RankingError("candidates must be a non-empty list")
        if not isinstance(candidates[0], Candidate):
            candidates = parse_candidates(candidates)
    else:
        raise RankingError("candidates must be a list or candidate document")

    _validate_rule(rule, candidates)
    conditions = build_conditions(rule, candidates)
    rankings = [rank_condition(rule, candidates, condition) for condition in conditions]
    return RankingReport(rule, candidates, conditions, rankings)
