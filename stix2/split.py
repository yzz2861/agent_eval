"""Offline split of a mistakenly merged STIX object.

When an investigation merges two entities (e.g. two devices believed to
share one identity) into a single STIX object, and later approved
material shows they must be tracked separately, this module performs an
*offline* split:

* The old STIX identifiers and relationships of the merged object are
  preserved verbatim in a history snapshot.
* Every assertion about the merged object (each non-structural property
  and each relationship) is classified in the current view as ATTRIBUTED
  (clearly belongs to one side), SHARED (applies to both sides) or
  PENDING (awaiting review, withheld from both sides).
* A pre-split report (dry run) and a post-split report can be produced,
  and an append-only audit ledger records when every attribution
  decision appeared, so any specific attribution can be re-audited.
"""

import copy
import dataclasses
import datetime as dt
import enum
import uuid

import stix2.exceptions
import stix2.parsing
from stix2.utils import format_datetime, get_timestamp

# Properties which identify/version the object itself rather than assert
# something about the entity.  They never become assertions.
STRUCTURAL_PROPERTIES = frozenset({
    "type", "id", "spec_version", "created", "modified", "revoked",
})

SIDES = ("a", "b")

SNAPSHOT_TYPE = "split-history-snapshot"


class AttributionState(enum.Enum):
    """Classification of a single assertion in the current view."""

    #: The assertion clearly belongs to one side of the split.
    ATTRIBUTED = "attributed"
    #: The assertion applies to both sides of the split.
    SHARED = "shared"
    #: The assertion is awaiting review and is withheld from both sides.
    PENDING = "pending"


class AssertionKind(enum.Enum):
    """What an assertion is made of."""

    PROPERTY = "property"
    RELATIONSHIP = "relationship"


@dataclasses.dataclass(frozen=True)
class Assertion:
    """A single claim carried by the merged object.

    assertion_id is stable and suitable for audit lookups:
    prop:<property-name> or rel:<relationship-id>.
    """

    assertion_id: str
    kind: AssertionKind
    subject: str
    value: object


@dataclasses.dataclass(frozen=True)
class AttributionDecision:
    """An analyst decision about one assertion.

    Usually backed by approved material, referenced via source.
    """

    assertion_id: str
    state: AttributionState
    side: str = None
    rationale: str = ""
    source: str = ""


@dataclasses.dataclass(frozen=True)
class LedgerEntry:
    """One immutable record in the audit ledger."""

    sequence: int
    timestamp: dt.datetime
    assertion_id: str
    state: AttributionState
    side: str
    rationale: str
    source: str

    def to_dict(self):
        return {
            "sequence": self.sequence,
            "timestamp": format_datetime(self.timestamp),
            "assertion_id": self.assertion_id,
            "state": self.state.value,
            "side": self.side,
            "rationale": self.rationale,
            "source": self.source,
        }


class AttributionLedger:
    """Append-only audit journal of attribution decisions.

    Entries are never modified or removed, so it is always possible to
    re-audit when a specific attribution appeared (and whether it
    changed later).  A custom clock (zero-arg callable returning a
    datetime) may be injected for deterministic testing.
    """

    def __init__(self, clock=None):
        self._clock = clock or get_timestamp
        self._entries = []

    def record(self, decision):
        """Append a decision and return the created ledger entry."""
        _validate_decision_shape(decision)
        entry = LedgerEntry(
            sequence=len(self._entries) + 1,
            timestamp=self._clock(),
            assertion_id=decision.assertion_id,
            state=decision.state,
            side=decision.side,
            rationale=decision.rationale,
            source=decision.source,
        )
        self._entries.append(entry)
        return entry

    @property
    def entries(self):
        return tuple(self._entries)

    def history(self, assertion_id):
        """All entries for one assertion, in the order they appeared."""
        return [
            entry for entry in self._entries
            if entry.assertion_id == assertion_id
        ]

    def first_recorded_at(self, assertion_id):
        """When an attribution for this assertion first appeared."""
        history = self.history(assertion_id)
        return history[0].timestamp if history else None

    def latest(self):
        """Latest decision per assertion id, keyed by assertion id."""
        latest = {}
        for entry in self._entries:
            latest[entry.assertion_id] = entry
        return latest


@dataclasses.dataclass(frozen=True)
class CurrentViewEntry:
    """How one assertion is classified and where it landed."""

    assertion_id: str
    kind: AssertionKind
    state: AttributionState
    side: str
    placed_in: tuple

    def to_dict(self):
        return {
            "assertion_id": self.assertion_id,
            "kind": self.kind.value,
            "state": self.state.value,
            "side": self.side,
            "placed_in": list(self.placed_in),
        }


@dataclasses.dataclass(frozen=True)
class SplitResult:
    """Outcome of split_offline()."""

    old_id: str
    side_a_id: str
    side_b_id: str
    side_a: object
    side_b: object
    relationships_a: tuple
    relationships_b: tuple
    snapshot: dict
    current_view: tuple
    pending_assertions: tuple
    ledger: AttributionLedger

    def attribution_history(self, assertion_id):
        """Audit trail for one assertion: every decision, in order."""
        return self.ledger.history(assertion_id)

    def view_of(self, assertion_id):
        """The current-view entry for one assertion."""
        for entry in self.current_view:
            if entry.assertion_id == assertion_id:
                return entry
        raise stix2.exceptions.SplitError(
            "Unknown assertion id: {0}".format(assertion_id),
        )


def _as_plain_dict(obj):
    if not hasattr(obj, "items"):
        raise stix2.exceptions.SplitError(
            "Expected a STIX object or mapping, got {0}".format(type(obj)),
        )
    return copy.deepcopy(dict(obj))


def _validate_decision_shape(decision):
    if decision.state is AttributionState.ATTRIBUTED:
        if decision.side not in SIDES:
            raise stix2.exceptions.SplitError(
                "Attribution of {0} requires side 'a' or 'b', got {1!r}".format(
                    decision.assertion_id, decision.side,
                ),
            )
    elif decision.state not in (AttributionState.SHARED, AttributionState.PENDING):
        raise stix2.exceptions.SplitError(
            "Unknown attribution state for {0}: {1!r}".format(
                decision.assertion_id, decision.state,
            ),
        )


def _default_id_factory(type_name):
    return "{0}--{1}".format(type_name, uuid.uuid4())


def build_assertions(merged, relationships=()):
    """Derive the assertion inventory of a merged object.

    Every non-structural property becomes one prop:<name> assertion;
    every relationship becomes one rel:<relationship-id> assertion.
    """
    merged_dict = _as_plain_dict(merged)
    assertions = []
    for prop, value in merged_dict.items():
        if prop in STRUCTURAL_PROPERTIES:
            continue
        assertions.append(Assertion(
            assertion_id="prop:{0}".format(prop),
            kind=AssertionKind.PROPERTY,
            subject=prop,
            value=copy.deepcopy(value),
        ))
    for relationship in relationships:
        rel_dict = _as_plain_dict(relationship)
        rel_id = rel_dict.get("id")
        if not rel_id:
            raise stix2.exceptions.SplitError(
                "Relationship is missing its 'id'",
            )
        assertions.append(Assertion(
            assertion_id="rel:{0}".format(rel_id),
            kind=AssertionKind.RELATIONSHIP,
            subject=rel_id,
            value=rel_dict,
        ))
    return assertions


def _classify(assertions, ledger):
    """Latest classification per assertion; undecided means PENDING."""
    latest = ledger.latest()
    classification = {}
    for assertion in assertions:
        entry = latest.get(assertion.assertion_id)
        if entry is None:
            classification[assertion.assertion_id] = (AttributionState.PENDING, None)
        else:
            classification[assertion.assertion_id] = (entry.state, entry.side)
    return classification


def _placement(state, side):
    if state is AttributionState.SHARED:
        return ("a", "b")
    if state is AttributionState.ATTRIBUTED:
        return (side,)
    return ()


def _build_side(merged_dict, new_id, side_name, property_assertions,
                classification, overrides, clock):
    now = clock()
    side_dict = {
        "type": merged_dict["type"],
        "id": new_id,
        "created": now,
        "modified": now,
    }
    if "spec_version" in merged_dict:
        side_dict["spec_version"] = merged_dict["spec_version"]
    for assertion in property_assertions:
        state, side = classification[assertion.assertion_id]
        if side_name in _placement(state, side):
            side_dict[assertion.subject] = copy.deepcopy(assertion.value)
    side_dict.update(overrides or {})
    return side_dict


def _rewire_relationship(rel_dict, old_id, new_endpoint_id, id_factory, clock):
    now = clock()
    new_rel = copy.deepcopy(rel_dict)
    new_rel["id"] = id_factory("relationship")
    new_rel["created"] = now
    new_rel["modified"] = now
    for ref_prop in ("source_ref", "target_ref"):
        if new_rel.get(ref_prop) == old_id:
            new_rel[ref_prop] = new_endpoint_id
    return new_rel


def _parse_checked(obj_dict, allow_custom, what):
    try:
        return stix2.parsing.parse(obj_dict, allow_custom=allow_custom)
    except stix2.exceptions.STIXError as exc:
        raise stix2.exceptions.SplitError(
            "Split produced an invalid {0}: {1}. Ensure required properties "
            "are attributed or shared, or supply them via side_properties.".format(
                what, exc,
            ),
        ) from exc


def split_offline(merged, relationships=(), decisions=(), *, reason="",
                  side_a_id=None, side_b_id=None, side_properties=None,
                  ledger=None, clock=None, id_factory=None, allow_custom=True):
    """Split a mistakenly merged STIX object into two, offline.

    :param merged: the merged STIX object (or mapping)
    :param relationships: relationships involving the merged object
    :param decisions: iterable of AttributionDecision; assertions without
        a decision remain PENDING
    :param reason: free-text reason stored in the history snapshot
    :param side_a_id/side_b_id: optional explicit ids for the two new
        objects; fresh uuids are generated when omitted
    :param side_properties: optional {"a": {...}, "b": {...}} property
        overrides applied to each side (e.g. distinct names)
    :param ledger: optional existing AttributionLedger to append to
    :param clock: zero-arg datetime factory, for deterministic testing
    :param id_factory: callable mapping a STIX type to a new id
    :param allow_custom: allow custom properties when re-parsing results
    :return: SplitResult
    """
    clock = clock or get_timestamp
    id_factory = id_factory or _default_id_factory
    merged_dict = _as_plain_dict(merged)
    old_id = merged_dict.get("id")
    if not old_id:
        raise stix2.exceptions.SplitError(
            "Merged object is missing its 'id'",
        )
    rel_dicts = [_as_plain_dict(rel) for rel in relationships]
    assertions = build_assertions(merged_dict, rel_dicts)

    ledger = ledger if ledger is not None else AttributionLedger(clock=clock)
    known_ids = {assertion.assertion_id for assertion in assertions}
    for decision in decisions:
        if decision.assertion_id not in known_ids:
            raise stix2.exceptions.SplitError(
                "Decision refers to unknown assertion: {0}".format(
                    decision.assertion_id,
                ),
            )
        ledger.record(decision)

    classification = _classify(assertions, ledger)

    side_a_id = side_a_id or id_factory(merged_dict["type"])
    side_b_id = side_b_id or id_factory(merged_dict["type"])

    property_assertions = [
        assertion for assertion in assertions
        if assertion.kind is AssertionKind.PROPERTY
    ]
    relationship_assertions = [
        assertion for assertion in assertions
        if assertion.kind is AssertionKind.RELATIONSHIP
    ]

    side_properties = side_properties or {}
    side_a_dict = _build_side(
        merged_dict, side_a_id, "a", property_assertions, classification,
        side_properties.get("a"), clock,
    )
    side_b_dict = _build_side(
        merged_dict, side_b_id, "b", property_assertions, classification,
        side_properties.get("b"), clock,
    )

    rels_a, rels_b = [], []
    for assertion in relationship_assertions:
        state, side = classification[assertion.assertion_id]
        for side_name, new_id, bucket in (
            ("a", side_a_id, rels_a), ("b", side_b_id, rels_b),
        ):
            if side_name in _placement(state, side):
                bucket.append(_rewire_relationship(
                    assertion.value, old_id, new_id, id_factory, clock,
                ))

    side_a = _parse_checked(side_a_dict, allow_custom, "side A object")
    side_b = _parse_checked(side_b_dict, allow_custom, "side B object")
    relationships_a = tuple(
        _parse_checked(rel, allow_custom, "side A relationship")
        for rel in rels_a
    )
    relationships_b = tuple(
        _parse_checked(rel, allow_custom, "side B relationship")
        for rel in rels_b
    )

    snapshot = {
        "type": SNAPSHOT_TYPE,
        "snapshot_id": id_factory(SNAPSHOT_TYPE),
        "snapshot_at": format_datetime(clock()),
        "reason": reason,
        "original_object_id": old_id,
        "original_object": merged_dict,
        "original_relationship_ids": [rel["id"] for rel in rel_dicts],
        "relationships": copy.deepcopy(rel_dicts),
        "split_into": {"a": side_a_id, "b": side_b_id},
    }

    current_view = tuple(
        CurrentViewEntry(
            assertion_id=assertion.assertion_id,
            kind=assertion.kind,
            state=classification[assertion.assertion_id][0],
            side=classification[assertion.assertion_id][1],
            placed_in=_placement(*classification[assertion.assertion_id]),
        )
        for assertion in assertions
    )
    pending = tuple(
        assertion.assertion_id for assertion in assertions
        if classification[assertion.assertion_id][0] is AttributionState.PENDING
    )

    return SplitResult(
        old_id=old_id,
        side_a_id=side_a_id,
        side_b_id=side_b_id,
        side_a=side_a,
        side_b=side_b,
        relationships_a=relationships_a,
        relationships_b=relationships_b,
        snapshot=snapshot,
        current_view=current_view,
        pending_assertions=pending,
        ledger=ledger,
    )


def pre_split_report(merged, relationships=(), decisions=(), *, clock=None):
    """Dry-run report: how every assertion would be classified.

    Nothing is split and nothing is recorded; use this to review the
    plan (including what is still PENDING) before committing to it.
    """
    clock = clock or get_timestamp
    merged_dict = _as_plain_dict(merged)
    rel_dicts = [_as_plain_dict(rel) for rel in relationships]
    assertions = build_assertions(merged_dict, rel_dicts)
    known_ids = {assertion.assertion_id for assertion in assertions}

    latest = {}
    unknown = []
    for decision in decisions:
        _validate_decision_shape(decision)
        if decision.assertion_id not in known_ids:
            unknown.append(decision.assertion_id)
            continue
        latest[decision.assertion_id] = decision

    rows = []
    counts = {state: 0 for state in AttributionState}
    for assertion in assertions:
        decision = latest.get(assertion.assertion_id)
        state = decision.state if decision else AttributionState.PENDING
        side = decision.side if decision else None
        counts[state] += 1
        rows.append({
            "assertion_id": assertion.assertion_id,
            "kind": assertion.kind.value,
            "planned_state": state.value,
            "planned_side": side,
            "planned_placement": list(_placement(state, side)),
        })

    return {
        "report_type": "pre-split",
        "generated_at": format_datetime(clock()),
        "merged_object_id": merged_dict.get("id"),
        "assertions": rows,
        "summary": {state.value: counts[state] for state in AttributionState},
        "pending_review": [
            row["assertion_id"] for row in rows
            if row["planned_state"] == AttributionState.PENDING.value
        ],
        "unknown_decisions": unknown,
    }


def post_split_report(result, *, clock=None):
    """After-the-fact report from a SplitResult.

    Includes the history snapshot reference, the preserved old ids, the
    final placement of every assertion, and per-assertion audit data
    showing when each attribution first appeared and how it evolved.
    """
    clock = clock or get_timestamp
    rows = []
    for entry in result.current_view:
        history = result.ledger.history(entry.assertion_id)
        row = entry.to_dict()
        row["first_recorded_at"] = (
            format_datetime(history[0].timestamp) if history else None
        )
        row["history"] = [item.to_dict() for item in history]
        rows.append(row)

    return {
        "report_type": "post-split",
        "generated_at": format_datetime(clock()),
        "snapshot_id": result.snapshot["snapshot_id"],
        "snapshot_at": result.snapshot["snapshot_at"],
        "original_object_id": result.old_id,
        "preserved_ids": (
            [result.old_id]
            + list(result.snapshot["original_relationship_ids"])
        ),
        "split_into": {"a": result.side_a_id, "b": result.side_b_id},
        "assertions": rows,
        "pending_review": list(result.pending_assertions),
        "audit_trail": [item.to_dict() for item in result.ledger.entries],
    }


def attribution_history(result_or_ledger, assertion_id):
    """Audit when a specific attribution appeared (and changed).

    Returns a list of entry dicts, oldest first.
    """
    if isinstance(result_or_ledger, SplitResult):
        ledger = result_or_ledger.ledger
    else:
        ledger = result_or_ledger
    return [entry.to_dict() for entry in ledger.history(assertion_id)]


def render_report(report):
    """Render a pre- or post-split report as plain text."""
    lines = [
        "{0} report (generated {1})".format(
            report["report_type"], report["generated_at"],
        ),
    ]
    if report["report_type"] == "pre-split":
        lines.append("merged object: {0}".format(report["merged_object_id"]))
        summary = report["summary"]
        lines.append("assertions: {0} attributed, {1} shared, {2} pending".format(
            summary["attributed"], summary["shared"], summary["pending"],
        ))
        for row in report["assertions"]:
            lines.append("  {0} [{1}] -> {2} {3}".format(
                row["assertion_id"], row["kind"], row["planned_state"],
                row["planned_side"] or "",
            ))
        if report["unknown_decisions"]:
            lines.append("unknown decisions: {0}".format(
                ", ".join(report["unknown_decisions"]),
            ))
    else:
        lines.append("snapshot: {0} at {1}".format(
            report["snapshot_id"], report["snapshot_at"],
        ))
        lines.append("original object: {0}".format(report["original_object_id"]))
        lines.append("split into: a={0} b={1}".format(
            report["split_into"]["a"], report["split_into"]["b"],
        ))
        for row in report["assertions"]:
            lines.append("  {0} [{1}] {2} {3} placed_in={4} first={5}".format(
                row["assertion_id"], row["kind"], row["state"],
                row["side"] or "", ",".join(row["placed_in"]) or "-",
                row["first_recorded_at"] or "-",
            ))
    if report["pending_review"]:
        lines.append("pending review: {0}".format(
            ", ".join(report["pending_review"]),
        ))
    return "\n".join(lines)
