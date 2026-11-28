import datetime as dt

import pytest
import pytz

import stix2
import stix2.exceptions
import stix2.split

MERGED_ID = "identity--11111111-1111-4111-8111-111111111111"
SIDE_A_ID = "identity--22222222-2222-4222-8222-222222222222"
SIDE_B_ID = "identity--33333333-3333-4333-8333-333333333333"
REL_SHARED_ID = "relationship--44444444-4444-4444-8444-444444444444"
REL_ATTRIBUTED_ID = "relationship--55555555-5555-4555-8555-555555555555"
REL_PENDING_ID = "relationship--66666666-6666-4666-8666-666666666666"
TARGET_ID = "ipv4-addr--77777777-7777-4777-8777-777777777777"


class Ticker:
    """Deterministic clock: every call is one second later."""

    def __init__(self):
        self._now = dt.datetime(2026, 11, 29, tzinfo=pytz.UTC)

    def __call__(self):
        self._now += dt.timedelta(seconds=1)
        return self._now


def _merged():
    return stix2.v21.Identity(
        id=MERGED_ID,
        name="merged-device",
        description="two devices merged during investigation",
        roles=["initial-compromise"],
        contact_information="soc@example.com",
    )


def _relationships():
    return [
        stix2.v21.Relationship(
            id=REL_SHARED_ID,
            relationship_type="communicates-with",
            source_ref=MERGED_ID,
            target_ref=TARGET_ID,
        ),
        stix2.v21.Relationship(
            id=REL_ATTRIBUTED_ID,
            relationship_type="uses",
            source_ref=MERGED_ID,
            target_ref=TARGET_ID,
        ),
        stix2.v21.Relationship(
            id=REL_PENDING_ID,
            relationship_type="related-to",
            source_ref=TARGET_ID,
            target_ref=MERGED_ID,
        ),
    ]


def _decisions():
    return [
        stix2.split.AttributionDecision(
            "prop:name", stix2.split.AttributionState.ATTRIBUTED, side="a",
            rationale="asset tag on device A", source="approval-2026-11-28",
        ),
        stix2.split.AttributionDecision(
            "prop:description", stix2.split.AttributionState.SHARED,
            rationale="still true for both", source="approval-2026-11-28",
        ),
        stix2.split.AttributionDecision(
            "prop:roles", stix2.split.AttributionState.ATTRIBUTED, side="b",
            rationale="only device B was the initial compromise",
            source="approval-2026-11-28",
        ),
        stix2.split.AttributionDecision(
            "rel:" + REL_SHARED_ID, stix2.split.AttributionState.SHARED,
            rationale="both devices contacted the address",
            source="approval-2026-11-28",
        ),
        stix2.split.AttributionDecision(
            "rel:" + REL_ATTRIBUTED_ID, stix2.split.AttributionState.ATTRIBUTED,
            side="b", rationale="session came from device B",
            source="approval-2026-11-28",
        ),
    ]


def _split():
    return stix2.split.split_offline(
        _merged(), _relationships(), _decisions(),
        reason="approved material shows device B must be listed separately",
        side_a_id=SIDE_A_ID, side_b_id=SIDE_B_ID,
        side_properties={"b": {"name": "device-b"}},
        clock=Ticker(),
    )


def test_build_assertions():
    assertions = stix2.split.build_assertions(_merged(), _relationships())
    by_id = {a.assertion_id: a for a in assertions}

    assert "prop:name" in by_id
    assert "prop:description" in by_id
    assert "rel:" + REL_SHARED_ID in by_id
    # structural properties never become assertions
    assert "prop:id" not in by_id
    assert "prop:created" not in by_id
    assert "prop:modified" not in by_id
    assert "prop:type" not in by_id


def test_split_places_assertions_in_current_view():
    result = _split()

    # attributed: only on its own side
    assert result.side_a["name"] == "merged-device"
    assert result.side_b["name"] == "device-b"
    assert "roles" not in result.side_a
    assert result.side_b["roles"] == ["initial-compromise"]

    # shared: on both sides
    assert result.side_a["description"] == result.side_b["description"]

    # pending: withheld from both sides, tracked for review
    assert "contact_information" not in result.side_a
    assert "contact_information" not in result.side_b
    assert "prop:contact_information" in result.pending_assertions

    view = result.view_of("prop:roles")
    assert view.state is stix2.split.AttributionState.ATTRIBUTED
    assert view.placed_in == ("b",)
    view = result.view_of("prop:description")
    assert view.state is stix2.split.AttributionState.SHARED
    assert view.placed_in == ("a", "b")
    view = result.view_of("prop:contact_information")
    assert view.state is stix2.split.AttributionState.PENDING
    assert view.placed_in == ()


def test_split_preserves_old_ids_and_relationships_in_snapshot():
    result = _split()
    snapshot = result.snapshot

    assert snapshot["original_object_id"] == MERGED_ID
    assert snapshot["original_object"]["id"] == MERGED_ID
    assert snapshot["original_object"]["name"] == "merged-device"
    assert set(snapshot["original_relationship_ids"]) == {
        REL_SHARED_ID, REL_ATTRIBUTED_ID, REL_PENDING_ID,
    }
    snapshot_rel_ids = {rel["id"] for rel in snapshot["relationships"]}
    assert REL_PENDING_ID in snapshot_rel_ids
    assert snapshot["split_into"] == {"a": SIDE_A_ID, "b": SIDE_B_ID}

    # the new objects get fresh ids; the old id lives only in the snapshot
    assert result.side_a.id == SIDE_A_ID
    assert result.side_b.id == SIDE_B_ID
    assert result.old_id == MERGED_ID


def test_split_relationships_rewired_per_side():
    result = _split()

    # shared relationship duplicated to both sides with fresh ids
    assert len(result.relationships_a) == 1
    assert result.relationships_a[0].id != REL_SHARED_ID
    assert result.relationships_a[0].source_ref == SIDE_A_ID
    assert result.relationships_a[0].target_ref == TARGET_ID

    # side B gets the shared one plus the one attributed to it
    assert len(result.relationships_b) == 2
    for rel in result.relationships_b:
        assert rel.source_ref == SIDE_B_ID

    # pending relationship appears in neither current view
    all_new_rel_ids = {
        rel.id for rel in result.relationships_a + result.relationships_b
    }
    assert REL_PENDING_ID not in all_new_rel_ids
    assert "rel:" + REL_PENDING_ID in result.pending_assertions


def test_audit_trail_shows_when_attribution_appeared():
    result = _split()

    history = result.attribution_history("prop:name")
    assert len(history) == 1
    assert history[0].state is stix2.split.AttributionState.ATTRIBUTED
    first_seen = result.ledger.first_recorded_at("prop:name")
    assert first_seen == history[0].timestamp

    # a later correction is appended, never overwritten
    result.ledger.record(stix2.split.AttributionDecision(
        "prop:name", stix2.split.AttributionState.SHARED,
        rationale="re-review", source="approval-2026-11-29",
    ))
    history = result.attribution_history("prop:name")
    assert len(history) == 2
    assert history[0].timestamp < history[1].timestamp
    assert history[1].state is stix2.split.AttributionState.SHARED
    # first appearance is still the original decision
    assert result.ledger.first_recorded_at("prop:name") == history[0].timestamp


def test_pre_split_report():
    report = stix2.split.pre_split_report(
        _merged(), _relationships(), _decisions(), clock=Ticker(),
    )

    assert report["report_type"] == "pre-split"
    assert report["merged_object_id"] == MERGED_ID
    assert report["summary"] == {
        "attributed": 3, "shared": 2, "pending": 2,
    }
    assert set(report["pending_review"]) == {
        "prop:contact_information", "rel:" + REL_PENDING_ID,
    }
    assert report["unknown_decisions"] == []

    by_id = {row["assertion_id"]: row for row in report["assertions"]}
    assert by_id["prop:name"]["planned_placement"] == ["a"]
    assert by_id["prop:description"]["planned_placement"] == ["a", "b"]


def test_pre_split_report_flags_unknown_decisions():
    decisions = _decisions() + [
        stix2.split.AttributionDecision(
            "prop:bogus", stix2.split.AttributionState.SHARED,
        ),
    ]
    report = stix2.split.pre_split_report(
        _merged(), _relationships(), decisions, clock=Ticker(),
    )
    assert report["unknown_decisions"] == ["prop:bogus"]


def test_post_split_report():
    result = _split()
    report = stix2.split.post_split_report(result, clock=Ticker())

    assert report["report_type"] == "post-split"
    assert report["snapshot_id"] == result.snapshot["snapshot_id"]
    assert report["original_object_id"] == MERGED_ID
    assert set(report["preserved_ids"]) == {
        MERGED_ID, REL_SHARED_ID, REL_ATTRIBUTED_ID, REL_PENDING_ID,
    }
    assert report["split_into"] == {"a": SIDE_A_ID, "b": SIDE_B_ID}

    by_id = {row["assertion_id"]: row for row in report["assertions"]}
    name_row = by_id["prop:name"]
    assert name_row["state"] == "attributed"
    assert name_row["placed_in"] == ["a"]
    assert name_row["first_recorded_at"] is not None
    assert len(name_row["history"]) == 1
    # undecided assertions have no attribution history
    assert by_id["prop:contact_information"]["first_recorded_at"] is None
    assert report["pending_review"] == list(result.pending_assertions)
    # full audit trail is part of the report
    assert len(report["audit_trail"]) == len(_decisions())


def test_attribution_history_helper():
    result = _split()
    history = stix2.split.attribution_history(result, "prop:roles")
    assert len(history) == 1
    assert history[0]["side"] == "b"
    assert history[0]["source"] == "approval-2026-11-28"


def test_unknown_decision_rejected():
    with pytest.raises(stix2.exceptions.SplitError):
        stix2.split.split_offline(
            _merged(), _relationships(),
            [stix2.split.AttributionDecision(
                "prop:bogus", stix2.split.AttributionState.SHARED,
            )],
        )


def test_attributed_decision_requires_side():
    with pytest.raises(stix2.exceptions.SplitError):
        stix2.split.split_offline(
            _merged(), _relationships(),
            [stix2.split.AttributionDecision(
                "prop:name", stix2.split.AttributionState.ATTRIBUTED,
            )],
        )


def test_split_requires_valid_sides():
    # name pending on both sides would produce invalid identities
    with pytest.raises(stix2.exceptions.SplitError):
        stix2.split.split_offline(_merged(), _relationships(), [])


def test_render_report_smoke():
    result = _split()
    pre = stix2.split.pre_split_report(
        _merged(), _relationships(), _decisions(), clock=Ticker(),
    )
    post = stix2.split.post_split_report(result, clock=Ticker())

    pre_text = stix2.split.render_report(pre)
    assert "pre-split report" in pre_text
    assert "prop:name" in pre_text

    post_text = stix2.split.render_report(post)
    assert "post-split report" in post_text
    assert MERGED_ID in post_text
    assert SIDE_A_ID in post_text
