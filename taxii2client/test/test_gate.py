"""Tests for the publication gate (taxii2client.gate).

A fake HTTP session and a fake downstream confirmer are used to
interleave permission shrinkage, timeouts, and lost confirmations with
a paginated TAXII pull, verifying that every object ends up with exactly
one commit decision plus the capability evidence it was decided under.
"""
from __future__ import unicode_literals

import pytest
import requests

from taxii2client.common import _HTTPConnection
from taxii2client.exceptions import InvalidArgumentsError
from taxii2client.gate import (
    CapabilityGrant, CapabilityRegistry, ConfirmationLost,
    ConfirmationTimeout, GateDenied, Outcome, Phase, PublicationGate,
    collection_scope, object_scope, poll_collection
)
from taxii2client.v21 import Collection

COLLECTION_ID = "91a7b528-80eb-42ed-a74d-c6fbd5a26116"
COLLECTION_URL = "https://example.com/api1/collections/{}/".format(COLLECTION_ID)
TAXII_21_CONTENT_TYPE = "application/taxii+json;version=2.1"


def make_obj(num):
    return {
        "type": "indicator",
        "id": "indicator--{:032d}".format(num),
        "name": "obj-{}".format(num),
    }


OBJS = [make_obj(n) for n in range(1, 5)]
O1, O2, O3, O4 = [o["id"] for o in OBJS]


def make_grant(version, objects=(), collections=(COLLECTION_ID,), signer="caller"):
    scopes = [collection_scope(c) for c in collections]
    scopes += [object_scope(o["id"] if isinstance(o, dict) else o) for o in objects]
    return CapabilityGrant(version=version, signer=signer, scopes=scopes)


def make_envelope(objects, more=False, next_token=""):
    envelope = {"objects": list(objects)}
    if more:
        envelope["more"] = True
        envelope["next"] = next_token
    return envelope


class FakeRequest(object):
    def __init__(self, url):
        self.url = url


class FakeResponse(object):
    """Minimal stand-in for requests.Response."""

    def __init__(self, payload, url, status_code=200):
        self._payload = payload
        self.status_code = status_code
        self.headers = {"Content-Type": TAXII_21_CONTENT_TYPE}
        self.request = FakeRequest(url)

    def json(self):
        return self._payload

    def raise_for_status(self):
        if self.status_code >= 400:
            raise requests.exceptions.HTTPError(
                "status {}".format(self.status_code)
            )


class FakeHttpSession(object):
    """Scripted stand-in for requests.Session.

    Pages and errors are queued up front; an optional 'before_call'
    hook fires inside each GET so tests can shrink capabilities while a
    pull is in flight.
    """

    def __init__(self):
        self._script = []
        self.calls = []
        self.before_call = None
        self.closed = False

    def queue_page(self, payload):
        self._script.append(("page", payload))

    def queue_error(self, exc):
        self._script.append(("error", exc))

    def get(self, url, headers=None, params=None):
        index = len(self.calls)
        self.calls.append({"url": url, "headers": headers, "params": params})
        if self.before_call is not None:
            self.before_call(self, index)
        assert index < len(self._script), "unexpected HTTP call #{}".format(index)
        kind, value = self._script[index]
        if kind == "error":
            raise value
        return FakeResponse(value, url=url)

    def close(self):
        self.closed = True


class FakeConfirmer(object):
    """Downstream commit sink with droppable confirmations.

    Commits are idempotent per object id (a re-delivery after a lost
    confirmation does not create a second effective commit), while
    'commit_calls' records every delivery attempt.
    """

    def __init__(self):
        self.commit_calls = []
        self.committed = {}
        self.revocations = []
        self._drops = {}

    def drop_once(self, object_id, exc):
        self._drops[object_id] = exc

    def commit(self, obj, evidence):
        object_id = obj["id"]
        self.commit_calls.append((object_id, evidence))
        if object_id in self._drops:
            raise self._drops.pop(object_id)
        self.committed.setdefault(object_id, evidence)
        return "receipt-{}".format(len(self.commit_calls))

    def revoke(self, notice):
        self.revocations.append(notice)


def make_collection(session):
    conn = _HTTPConnection(version="2.1")
    conn.session = session
    info = {
        "id": COLLECTION_ID,
        "title": "gated collection",
        "can_read": True,
        "can_write": False,
    }
    return Collection(COLLECTION_URL, conn=conn, collection_info=info)


def make_gate(grant, sink=None):
    sink = sink if sink is not None else FakeConfirmer()
    registry = CapabilityRegistry(grant)
    gate = PublicationGate(registry, sink)
    return gate, registry, sink


def decisions_by_id(gate):
    return {e.decision.object_id: e for e in gate.ledger.entries()}


def test_request_permit_denied_makes_no_http_call():
    session = FakeHttpSession()
    gate, registry, sink = make_gate(make_grant(1, objects=OBJS, collections=()))

    with pytest.raises(GateDenied) as excinfo:
        poll_collection(make_collection(session), gate)

    evidence = excinfo.value.evidence
    assert evidence.phase == Phase.REQUEST
    assert evidence.grant_version == 1
    assert excinfo.value.scope == collection_scope(COLLECTION_ID)
    assert session.calls == []
    assert len(gate.ledger) == 0
    assert sink.commit_calls == []


def test_happy_path_unique_decisions_carry_capability_evidence():
    session = FakeHttpSession()
    session.queue_page(make_envelope(OBJS[:2], more=True, next_token="p2"))
    session.queue_page(make_envelope(OBJS[2:]))
    grant = make_grant(7, objects=OBJS)
    gate, registry, sink = make_gate(grant)

    report = poll_collection(make_collection(session), gate, per_request=2)

    assert report.pages == 2
    assert report.retries == 0
    assert [ev.phase for ev in report.request_evidence] == [Phase.REQUEST] * 2
    assert len(gate.ledger) == 4
    assert [e.decision.seq for e in gate.ledger.entries()] == [1, 2, 3, 4]
    for entry in gate.ledger.entries():
        decision = entry.decision
        assert decision.outcome == Outcome.COMMITTED
        assert decision.evidence.phase == Phase.COMMIT
        assert decision.evidence.grant_version == 7
        assert decision.evidence.grant_digest == grant.digest
        assert decision.evidence.signer == "caller"
        assert entry.confirmed
        assert entry.receipt is not None
    assert set(sink.committed) == {o["id"] for o in OBJS}
    first_request_tick = report.request_evidence[0].tick
    assert all(
        e.decision.evidence.tick > first_request_tick
        for e in gate.ledger.entries()
    )


def test_shrink_mid_pull_quarantines_uncommitted_at_response_phase():
    session = FakeHttpSession()
    session.queue_page(make_envelope(OBJS[:2], more=True, next_token="p2"))
    session.queue_page(make_envelope(OBJS[2:]))
    gate, registry, sink = make_gate(make_grant(1, objects=OBJS))
    # o4's read capability is revoked while the pull is in flight
    grant_v2 = make_grant(2, objects=OBJS[:3])

    def shrink_before_second_page(sess, index):
        if index == 1:
            registry.update(grant_v2)

    session.before_call = shrink_before_second_page
    poll_collection(make_collection(session), gate, per_request=2)

    assert len(gate.ledger) == 4
    by_id = decisions_by_id(gate)
    assert by_id[O1].decision.evidence.grant_version == 1
    assert by_id[O2].decision.evidence.grant_version == 1
    assert by_id[O3].decision.outcome == Outcome.COMMITTED
    assert by_id[O3].decision.evidence.grant_version == 2
    o4 = by_id[O4].decision
    assert o4.outcome == Outcome.QUARANTINED
    assert o4.evidence.phase == Phase.RESPONSE
    assert o4.evidence.grant_version == 2
    assert o4.evidence.grant_digest == grant_v2.digest
    assert O4 not in sink.committed


def test_shrink_between_response_and_commit_quarantines_pending():
    gate, registry, sink = make_gate(make_grant(1, objects=OBJS[:2]))
    admitted, quarantined = gate.admit_response(COLLECTION_ID, OBJS[:2])
    assert [o["id"] for o in admitted] == [O1, O2]
    assert quarantined == []

    # o2 is revoked after the response arrived but before its commit
    registry.update(make_grant(2, objects=OBJS[:1]))

    d1 = gate.publish(OBJS[0])
    assert d1.outcome == Outcome.COMMITTED
    assert d1.evidence.grant_version == 2

    notices, pending_quarantined = gate.on_capability_change()
    assert notices == []
    assert [d.object_id for d in pending_quarantined] == [O2]

    # the pending object already has its unique decision; publishing it
    # again must return that decision instead of deciding anew
    d2 = gate.publish(OBJS[1])
    assert d2 is pending_quarantined[0]
    assert d2.outcome == Outcome.QUARANTINED
    assert d2.evidence.phase == Phase.COMMIT
    assert d2.evidence.grant_version == 2
    assert O2 not in sink.committed
    assert len(gate.ledger) == 2


def test_committed_objects_get_revocation_notice_not_erasure():
    gate, registry, sink = make_gate(make_grant(1, objects=OBJS[:2]))
    for obj in OBJS[:2]:
        gate.publish(obj)
    assert set(sink.committed) == {O1, O2}

    registry.update(make_grant(2, objects=OBJS[:1]))
    notices, quarantined = gate.on_capability_change()

    assert quarantined == []
    assert len(notices) == 1
    notice = notices[0]
    assert notice.object_id == O2
    assert notice.commit_evidence.grant_version == 1
    assert notice.revoked_by.grant_version == 2
    assert sink.revocations == notices

    # history is preserved, not fabricated away
    decision = gate.ledger.get(O2)
    assert decision.outcome == Outcome.COMMITTED
    assert decision.evidence.grant_version == 1
    assert O2 in sink.committed
    assert len(gate.ledger) == 2

    # a repeated shrink pass does not emit duplicate notices
    notices_again, _ = gate.on_capability_change()
    assert notices_again == []
    assert len(sink.revocations) == 1


def test_pagination_retry_does_not_duplicate_commits():
    session = FakeHttpSession()
    session.queue_error(requests.exceptions.Timeout("read timed out"))
    session.queue_page(make_envelope(OBJS[:2], more=True, next_token="p2"))
    # the server redelivers o2 on the next page (overlapping pagination)
    session.queue_page(make_envelope(OBJS[1:3]))
    gate, registry, sink = make_gate(make_grant(1, objects=OBJS[:3]))

    report = poll_collection(
        make_collection(session), gate, per_request=2,
        retry_exceptions=(requests.exceptions.Timeout,),
    )

    assert report.retries == 1
    assert len(session.calls) == 3
    assert len(gate.ledger) == 3
    assert [e.decision.seq for e in gate.ledger.entries()] == [1, 2, 3]
    assert set(sink.committed) == {O1, O2, O3}
    delivered = [object_id for object_id, _ in sink.commit_calls]
    assert sorted(delivered) == sorted([O1, O2, O3])


def test_lost_confirmation_retries_delivery_with_same_decision():
    gate, registry, sink = make_gate(make_grant(1, objects=OBJS[:1]))
    sink.drop_once(O1, ConfirmationTimeout("ack timed out"))

    decision = gate.publish(OBJS[0])
    assert decision.outcome == Outcome.COMMITTED
    entry = gate.ledger.entry(O1)
    assert not entry.confirmed
    assert O1 not in sink.committed
    assert gate.ledger.unconfirmed() == [decision]

    confirmed = gate.retry_unconfirmed({O1: OBJS[0]})

    assert confirmed == [decision]
    assert gate.ledger.get(O1) is decision
    assert entry.confirmed
    assert entry.receipt is not None
    # two delivery attempts, exactly one effective commit
    assert len(sink.commit_calls) == 2
    assert list(sink.committed) == [O1]
    # both attempts carried the same capability evidence
    evidences = [ev.grant_version for _, ev in sink.commit_calls]
    assert evidences == [1, 1]


def test_interleaved_shrink_timeout_and_lost_confirmation():
    session = FakeHttpSession()
    session.queue_error(requests.exceptions.Timeout("read timed out"))
    session.queue_page(make_envelope(OBJS[:2], more=True, next_token="p2"))
    session.queue_page(make_envelope([OBJS[2]], more=True, next_token="p3"))
    session.queue_page(make_envelope([OBJS[3]]))

    grant_v1 = make_grant(1, objects=OBJS)
    gate, registry, sink = make_gate(grant_v1)
    # v2 revokes o2 (already committed by then) and o4 (not yet fetched)
    grant_v2 = make_grant(2, objects=[OBJS[0], OBJS[2]])

    def shrink_before_third_call(sess, index):
        if index == 2:
            registry.update(grant_v2)

    session.before_call = shrink_before_third_call
    sink.drop_once(O3, ConfirmationLost("ack lost"))

    report = poll_collection(
        make_collection(session), gate, per_request=2,
        retry_exceptions=(requests.exceptions.Timeout,),
    )
    notices, quarantined = gate.on_capability_change()
    confirmed = gate.retry_unconfirmed({O3: OBJS[2]})

    assert report.retries == 1
    assert quarantined == []
    # every object has exactly one decision
    assert len(gate.ledger) == 4
    by_id = decisions_by_id(gate)

    o1 = by_id[O1]
    assert o1.decision.outcome == Outcome.COMMITTED
    assert o1.decision.evidence.grant_version == 1
    assert o1.confirmed

    # o2 was committed under v1 before the shrink: revocation notice
    # only, the original commit decision is preserved
    o2 = by_id[O2]
    assert o2.decision.outcome == Outcome.COMMITTED
    assert o2.decision.evidence.grant_version == 1
    assert o2.confirmed
    assert len(notices) == 1
    assert notices[0].object_id == O2
    assert notices[0].commit_evidence.grant_digest == grant_v1.digest
    assert notices[0].revoked_by.grant_digest == grant_v2.digest
    assert O2 in sink.committed

    # o3's confirmation was lost once, then re-delivered with the same
    # decision and evidence
    o3 = by_id[O3]
    assert o3.decision.outcome == Outcome.COMMITTED
    assert o3.decision.evidence.grant_version == 2
    assert o3.confirmed
    assert confirmed == [o3.decision]
    assert [c[0] for c in sink.commit_calls].count(O3) == 2
    assert list(sink.committed).count(O3) == 1

    # o4 arrived after the shrink and was quarantined at response time
    o4 = by_id[O4]
    assert o4.decision.outcome == Outcome.QUARANTINED
    assert o4.decision.evidence.phase == Phase.RESPONSE
    assert o4.decision.evidence.grant_version == 2
    assert O4 not in sink.committed

    # every decision's evidence is consistent with the grant it cites
    digests = {1: grant_v1.digest, 2: grant_v2.digest}
    for entry in gate.ledger.entries():
        evidence = entry.decision.evidence
        assert evidence.grant_digest == digests[evidence.grant_version]


def test_registry_rejects_non_monotonic_versions():
    registry = CapabilityRegistry(make_grant(2))
    with pytest.raises(InvalidArgumentsError):
        registry.update(make_grant(2))
    with pytest.raises(InvalidArgumentsError):
        registry.update(make_grant(1))
