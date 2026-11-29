import json

import pytest

from cpe.retraction import (
    CoveragePromise,
    Condition,
    FactRetractionReview,
    STATUS_HOLDS,
    STATUS_REFUTED,
    STATUS_UNKNOWN,
)


WIDGET_1 = "cpe:2.3:a:acme:widget:1.0:*:*:*:*:*:*:*"
WIDGET_2 = "cpe:2.3:a:acme:widget:2.0:*:*:*:*:*:*:*"
WIDGET_3 = "cpe:2.3:a:acme:widget:3.0:*:*:*:*:*:*:*"
OTHER_1 = "cpe:2.3:a:other:thing:1.0:*:*:*:*:*:*:*"


def _inventory():
    return {
        "asset-1": WIDGET_1,
        "asset-2": WIDGET_2,
        "asset-3": OTHER_1,
    }


def _coverage():
    return [CoveragePromise("inventory", _inventory().keys(),
                            description="small complete inventory")]


def _review():
    shared = Condition.any_of(
        Condition.fact(WIDGET_1),
        Condition.fact(WIDGET_2),
    )
    return FactRetractionReview(
        inventory=_inventory(),
        expressions={
            "widget-any": shared,
            "widget-1": Condition.fact(WIDGET_1),
            "widget-3-negated": Condition.not_(Condition.fact(WIDGET_3)),
            "widget-1-negated": Condition.not_(Condition.fact(WIDGET_1)),
        },
        advisories={
            "adv-widget-any": "widget-any",
            "adv-widget-1": "widget-1",
            "adv-no-widget-3": "widget-3-negated",
            "adv-no-widget-1": "widget-1-negated",
        },
        coverage=_coverage(),
    )


def test_match_evidence_keeps_support_and_counter_evidence():
    review = _review()
    evidence = review.match_evidence("widget-1")[0]

    assert evidence.supporting_ids == ("asset-1",)
    assert set(evidence.counter_ids) == {"asset-2", "asset-3"}
    assert evidence.value == "TRUE"

    # Counter-evidence is recorded for each record rather than collapsed into
    # a single Boolean.
    counter = {item.record_id: item for item in evidence.counter}
    assert counter["asset-2"].relation == "disjoint"
    assert counter["asset-3"].relation_detail  # attribute-level refutation


def test_retraction_keeps_independently_supported_alert_and_unknowns_dependent_one():
    review = _review()

    assert review.assessment("adv-widget-any").status == STATUS_HOLDS
    assert review.assessment("adv-widget-1").status == STATUS_HOLDS

    review.retract("asset-1", "misattributed machine")

    # The disjunction still has independent support from asset-2.
    still_true = review.assessment("adv-widget-any")
    assert still_true.status == STATUS_HOLDS
    assert still_true.reason.facts == ("record:asset-2",)

    # The single-support alert loses its proof instead of being deleted.
    dependent = review.assessment("adv-widget-1")
    assert dependent.status == STATUS_UNKNOWN
    assert dependent.reason.code == "RETRACTED_SUPPORT"
    assert dependent.reason.facts == ("record:asset-1",)


def test_negation_branch_checks_coverage_invalidation():
    review = _review()

    # No asset matches widget 3.0, so the coverage promise justifies the
    # negation while it is valid.
    negated = review.assessment("adv-no-widget-3")
    assert negated.status == STATUS_HOLDS
    assert negated.reason.facts == ("coverage:inventory",)

    # A matching widget 1.0 asset refutes the negation.
    assert review.assessment("adv-no-widget-1").status == STATUS_REFUTED

    review.retract("asset-1", "misattributed machine")

    # The retraction invalidates the coverage promise.  Absence of a current
    # match is therefore no longer enough to make either negation true.
    assert review.assessment("adv-no-widget-3").status == STATUS_UNKNOWN
    assert review.assessment("adv-no-widget-1").status == STATUS_UNKNOWN
    assert review.assessment("adv-no-widget-3").reason.code == "NEGATED_UNKNOWN"


def test_independent_coverage_promise_can_keep_negation_true():
    review = FactRetractionReview(
        inventory=_inventory(),
        expressions={"no-widget-3": Condition.not_(Condition.fact(WIDGET_3))},
        advisories={"adv": "no-widget-3"},
        coverage=[
            CoveragePromise("covers-asset-1", ["asset-1"]),
            CoveragePromise("covers-others", ["asset-2", "asset-3"]),
        ],
    )

    assert review.assessment("adv").status == STATUS_HOLDS
    review.retract("asset-1")

    # The first promise is invalidated, but the second still covers the scope
    # used by the negative conclusion.
    assert review.assessment("adv").status == STATUS_HOLDS
    assert review.assessment("adv").reason.facts == ("coverage:covers-others",)


def test_batch_retract_and_restore_are_atomic_and_keep_old_conclusions():
    review = _review()
    old = review.assessment("adv-widget-any")
    old_revision = review.revision

    revision = review.retract_many(["asset-1", "asset-2"], "batch correction")

    assert revision.action == "batch_retract"
    assert revision.affected_records == ("asset-1", "asset-2")
    assert review.revision == old_revision + 1
    assert review.assessment("adv-widget-any").status == STATUS_UNKNOWN

    # The previous conclusion is still available unchanged.
    preserved = review.assessment_at(old_revision, "adv-widget-any")
    assert preserved is old
    assert preserved.status == STATUS_HOLDS
    assert preserved.reason.facts == ("record:asset-1",)
    assert old is not review.assessment("adv-widget-any")

    restored = review.restore_many(["asset-1", "asset-2"])
    assert restored.action == "batch_restore"
    assert review.assessment("adv-widget-any").status == STATUS_HOLDS


def test_batch_retract_is_atomic_when_validation_fails():
    review = _review()
    review.retract("asset-1")
    before = review.assessment("adv-widget-any")
    revision_before = review.revision

    with pytest.raises(ValueError):
        review.retract_many(["asset-2", "asset-1"])

    assert review.revision == revision_before
    assert review.assessment("adv-widget-any").status == before.status
    assert not review.records["asset-2"].retracted


def test_preview_retraction_does_not_commit_or_change_current_state():
    review = _review()
    revision = review.revision
    before = review.assessment("adv-widget-1")

    preview = review.preview_retract(["asset-1"], "what if?")

    assert preview["adv-widget-1"].status == STATUS_UNKNOWN
    assert preview["adv-widget-1"].reason.facts == ("record:asset-1",)
    assert review.revision == revision
    assert review.assessment("adv-widget-1") is before
    assert review.assessment("adv-widget-1").status == STATUS_HOLDS
    assert not review.records["asset-1"].retracted


def test_shared_expression_xml_and_incremental_full_agreement():
    xml = """<?xml version="1.0"?>
    <cpe:platform-specification xmlns:cpe="http://cpe.mitre.org/language/2.0">
      <cpe:platform id="shared">
        <cpe:logical-test operator="OR" negate="FALSE">
          <cpe:fact-ref name="{0}" />
          <cpe:fact-ref name="{1}" />
        </cpe:logical-test>
      </cpe:platform>
    </cpe:platform-specification>
    """.format(WIDGET_1, WIDGET_2)

    review = FactRetractionReview(
        inventory=_inventory(),
        expressions={"shared": Condition.from_xml(xml)},
        advisories={"adv-a": "shared", "adv-b": "shared"},
        coverage=_coverage(),
    )

    comparison = review.assert_incremental_matches_full()
    assert comparison.all_match
    assert comparison.total_atoms == 2
    assert len(comparison.entries) == 2

    review.retract_many(["asset-1"])
    comparison = review.assert_incremental_matches_full()
    assert comparison.all_match
    assert review.assessment("adv-a").reason.facts == ("record:asset-2",)
    assert review.assessment("adv-b").reason.facts == ("record:asset-2",)

    report = review.report(compare=True)
    payload = report.to_dict()
    assert payload["incremental_comparison"]["all_match"] is True
    json.dumps(payload)  # reports are directly serialisable


def test_minimal_reasons_for_and_or_and_refutation():
    review = FactRetractionReview(
        inventory=_inventory(),
        expressions={
            "or": Condition.any_of(Condition.fact(WIDGET_1),
                                   Condition.fact(WIDGET_2)),
            "and": Condition.all_of(Condition.fact(WIDGET_1),
                                    Condition.fact(OTHER_1)),
            "neg": Condition.not_(Condition.fact(WIDGET_1)),
        },
        advisories={"adv-or": "or", "adv-and": "and", "adv-neg": "neg"},
        coverage=_coverage(),
    )

    assert review.assessment("adv-or").reason.facts == ("record:asset-1",)
    assert set(review.assessment("adv-and").reason.facts) == {
        "record:asset-1", "record:asset-3"}
    assert review.assessment("adv-neg").status == STATUS_REFUTED
    assert review.assessment("adv-neg").reason.facts == ("record:asset-1",)

    for assessment in review.report().entries:
        assert assessment.reason.explanation


def test_retraction_of_unrelated_counter_evidence_does_not_change_positive_alert():
    review = _review()
    before = review.assessment("adv-widget-1")

    # asset-3 is only counter-evidence for widget 1.0, not support.
    review.retract("asset-3")
    after = review.assessment("adv-widget-1")

    assert after.status == before.status == STATUS_HOLDS
    assert after.reason.facts == before.reason.facts == ("record:asset-1",)


def test_nvd_json_configuration_and_revoked_coverage():
    config = [{
        "operator": "OR",
        "children": [],
        "cpe_match": [
            {"vulnerable": True, "cpe23Uri": WIDGET_1},
            {"vulnerable": False, "cpe23Uri": WIDGET_3},
        ],
    }]

    review = FactRetractionReview(
        inventory=_inventory(),
        expressions={"nvd": Condition.from_nvd(config)},
        advisories={"adv": "nvd"},
        coverage=_coverage(),
    )

    assert review.assessment("adv").status == STATUS_HOLDS
    review.revoke_coverage("inventory", "coverage evidence withdrawn")
    # The positive widget 1.0 branch still supports the OR; the explicit
    # vulnerable=false branch is not needed for that support.
    assert review.assessment("adv").status == STATUS_HOLDS


def test_ambiguous_evidence_tracks_retraction_without_changing_truth():
    broad = "cpe:2.3:a:acme:widget:*:*:*:*:*:*:*:*"
    review = FactRetractionReview(
        inventory={"asset-1": WIDGET_1, "asset-2": WIDGET_2},
        expressions={"broad": Condition.fact(broad)},
        advisories={"adv": "broad"},
    )

    evidence = review.match_evidence("broad")[0]
    assert evidence.supporting_ids == ()
    assert evidence.counter_ids == ()
    assert set(evidence.ambiguous_ids) == {"asset-1", "asset-2"}
    assert review.assessment("adv").status == STATUS_UNKNOWN

    review.retract("asset-1")
    evidence = review.match_evidence("broad")[0]
    assert evidence.ambiguous_ids == ("asset-2",)
    assert review.assessment("adv").status == STATUS_UNKNOWN


def test_ambiguous_evidence_refresh_keeps_atom_truth_value():
    extra = "cpe:2.3:a:acme:widget:1.0:*:*:*:*:*:*:x"
    review = FactRetractionReview(
        inventory={"exact": WIDGET_1, "extra": extra},
        expressions={"widget-1": Condition.fact(WIDGET_1)},
        advisories={"adv": "widget-1"},
    )

    before = review.match_evidence("widget-1")[0]
    assert before.value == "TRUE"
    assert before.supporting_ids == ("exact",)
    assert before.ambiguous_ids == ("extra",)

    review.retract("extra")
    after = review.match_evidence("widget-1")[0]
    assert after.value == "TRUE"
    assert after.supporting_ids == ("exact",)
    assert after.ambiguous_ids == ()
    assert review.assessment("adv").status == STATUS_HOLDS
