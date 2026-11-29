"""Publication gating for TAXII object flows.

A TAXII pull can span a permission change: a collection may be readable
when the request is issued, yet have its read capability revoked by the
time later pages arrive or before fetched objects are handed downstream.
This module adds a *publication gate* in front of the client so that
every object is released under an explicit, auditable rule set:

* Capability is modeled as caller-signed, monotonically versioned
  grants (CapabilityGrant).  A grant is checked independently at three
  phases: request time, response arrival, and downstream commit.
* Every object receives exactly one commit decision (DecisionLedger).
  Retries -- paginated or otherwise -- look the object up before
  deciding, so a decision is never duplicated or rewritten.
* When capability shrinks, objects that were not committed yet are
  quarantined under the *new* grant's evidence.  Objects that were
  already committed keep their original decision (history is not
  fabricated away); the gate only emits a RevocationNotice for them.
* Downstream acknowledgement loss (timeout / lost confirmation) does
  not create a new decision.  The same decision, with the same
  capability evidence, is re-delivered until confirmed.

The gate talks to the downstream side through a *sink*: any object
with 'commit(obj, evidence)' and 'revoke(notice)' methods.  'commit'
should raise ConfirmationLost when the downstream acknowledgement did
not arrive.
"""
from __future__ import unicode_literals

import hashlib
import itertools
import logging
import threading

from .exceptions import InvalidArgumentsError, TAXIIServiceException

# Module-level logger
log = logging.getLogger(__name__)


class Phase(object):
    """The three checkpoints at which capability is consulted."""

    REQUEST = "request"
    RESPONSE = "response"
    COMMIT = "commit"


class Outcome(object):
    """Possible object-level commit decisions."""

    COMMITTED = "committed"
    QUARANTINED = "quarantined"


class GateDenied(TAXIIServiceException):
    """A request-time capability check failed; no request was sent."""

    def __init__(self, scope, evidence):
        msg = (
            "Capability grant v{version} by '{signer}' does not permit "
            "scope '{scope}' at the {phase} phase"
        ).format(
            version=evidence.grant_version,
            signer=evidence.signer,
            scope=scope,
            phase=evidence.phase,
        )
        super(GateDenied, self).__init__(msg)
        self.scope = scope
        self.evidence = evidence


class ConfirmationLost(TAXIIServiceException):
    """The downstream acknowledgement for a commit did not arrive."""


class ConfirmationTimeout(ConfirmationLost):
    """The downstream acknowledgement timed out."""


def collection_scope(collection_id):
    """Capability scope covering a whole collection."""
    return "collection:" + str(collection_id)


def object_scope(object_id):
    """Capability scope covering a single object."""
    return "object:" + str(object_id)


class CapabilityGrant(object):
    """An immutable, caller-signed capability snapshot.

    Args:
        version (int): Grant version.  Must increase monotonically when
            registered; a shrink is simply a newer version with fewer
            scopes.
        signer (str): Identity of the caller who signed off this grant.
        scopes: Iterable of scope strings (see 'collection_scope' and
            'object_scope') this grant permits.
        allow_all (bool): Shortcut permitting every scope.

    """

    __slots__ = ("version", "signer", "scopes", "allow_all", "_digest")

    def __init__(self, version, signer, scopes=(), allow_all=False):
        self.version = int(version)
        self.signer = signer
        self.scopes = frozenset(scopes)
        self.allow_all = bool(allow_all)
        canonical = "|".join(
            [str(self.version), str(self.signer), str(self.allow_all)] +
            sorted(self.scopes)
        )
        self._digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    @property
    def digest(self):
        """Stable fingerprint of this grant, usable as evidence."""
        return self._digest

    def permits(self, scope):
        """Whether this grant permits the given scope."""
        return self.allow_all or scope in self.scopes

    def __repr__(self):
        return "CapabilityGrant(version={!r}, signer={!r}, scopes={!r}, allow_all={!r})".format(
            self.version, self.signer, sorted(self.scopes), self.allow_all
        )


class CapabilityEvidence(object):
    """Proof of which grant was consulted, and at which phase."""

    __slots__ = ("grant_version", "grant_digest", "signer", "phase", "tick")

    def __init__(self, grant, phase, tick):
        self.grant_version = grant.version
        self.grant_digest = grant.digest
        self.signer = grant.signer
        self.phase = phase
        self.tick = tick

    def as_dict(self):
        return {
            "grant_version": self.grant_version,
            "grant_digest": self.grant_digest,
            "signer": self.signer,
            "phase": self.phase,
            "tick": self.tick,
        }

    def __repr__(self):
        return "CapabilityEvidence({!r})".format(self.as_dict())


class CapabilityRegistry(object):
    """Holds the currently effective grant.

    Grants may only move forward: registering a grant whose version is
    not greater than the current one is rejected, so evidence versions
    always order consistently with real time.
    """

    def __init__(self, grant):
        self._lock = threading.Lock()
        self._grant = grant

    def current(self):
        """The grant currently in effect."""
        with self._lock:
            return self._grant

    def update(self, grant):
        """Install a newer grant (e.g. after a permission shrink).

        Returns the superseded grant.
        """
        with self._lock:
            if grant.version <= self._grant.version:
                raise InvalidArgumentsError(
                    "Capability grants must increase monotonically: "
                    "current is v{}, got v{}".format(self._grant.version, grant.version)
                )
            previous = self._grant
            self._grant = grant
            return previous


class CommitDecision(object):
    """The unique, immutable commit decision for one object."""

    __slots__ = ("object_id", "outcome", "evidence", "seq")

    def __init__(self, object_id, outcome, evidence, seq):
        self.object_id = object_id
        self.outcome = outcome
        self.evidence = evidence
        self.seq = seq

    def __repr__(self):
        return "CommitDecision(object_id={!r}, outcome={!r}, seq={!r})".format(
            self.object_id, self.outcome, self.seq
        )


class LedgerEntry(object):
    """A decision plus its downstream delivery state."""

    __slots__ = ("decision", "confirmed", "receipt", "attempts")

    def __init__(self, decision):
        self.decision = decision
        self.confirmed = False
        self.receipt = None
        self.attempts = 0


class DecisionLedger(object):
    """Records exactly one commit decision per object.

    The first decision recorded for an object id wins; later attempts
    for the same id return the existing decision unchanged.  This is
    what makes paginated retries and confirmation-loss retries safe.
    """

    def __init__(self):
        self._lock = threading.Lock()
        self._entries = {}
        self._seq = itertools.count(1)

    def decide_once(self, object_id, outcome, evidence):
        """Record a decision, or return the one already recorded.

        Returns:
            tuple: (CommitDecision, created) where 'created' is True
            only for the call that actually recorded the decision.
        """
        with self._lock:
            entry = self._entries.get(object_id)
            if entry is not None:
                if entry.decision.outcome != outcome:
                    log.warning(
                        "Object %s already decided as '%s'; ignoring "
                        "conflicting outcome '%s'",
                        object_id, entry.decision.outcome, outcome,
                    )
                return entry.decision, False
            decision = CommitDecision(object_id, outcome, evidence, next(self._seq))
            self._entries[object_id] = LedgerEntry(decision)
            return decision, True

    def get(self, object_id):
        """The decision recorded for an object, or None."""
        with self._lock:
            entry = self._entries.get(object_id)
            return entry.decision if entry is not None else None

    def entry(self, object_id):
        """The full ledger entry (decision + delivery state), or None."""
        with self._lock:
            return self._entries.get(object_id)

    def entries(self):
        """All ledger entries, in decision order."""
        with self._lock:
            return sorted(self._entries.values(), key=lambda e: e.decision.seq)

    def mark_confirmed(self, object_id, receipt=None):
        with self._lock:
            entry = self._entries[object_id]
            entry.confirmed = True
            entry.receipt = receipt

    def unconfirmed(self):
        """Committed-but-unconfirmed decisions awaiting re-delivery."""
        return [
            entry.decision for entry in self.entries()
            if entry.decision.outcome == Outcome.COMMITTED and not entry.confirmed
        ]

    def __len__(self):
        with self._lock:
            return len(self._entries)


class RevocationNotice(object):
    """Notice that a previously committed object lost its capability.

    The original commit decision stays in the ledger untouched; this
    notice only *appends* the fact that a newer grant revoked it.
    """

    __slots__ = ("object_id", "commit_evidence", "revoked_by", "seq")

    def __init__(self, object_id, commit_evidence, revoked_by, seq):
        self.object_id = object_id
        self.commit_evidence = commit_evidence
        self.revoked_by = revoked_by
        self.seq = seq

    def __repr__(self):
        return "RevocationNotice(object_id={!r}, seq={!r})".format(self.object_id, self.seq)


class PollReport(object):
    """Outcome of a gated paginated pull."""

    __slots__ = ("request_evidence", "decisions", "pages", "retries")

    def __init__(self):
        self.request_evidence = []
        self.decisions = []
        self.pages = 0
        self.retries = 0


class PublicationGate(object):
    """Enforces capability checks around a TAXII object flow.

    Args:
        registry (CapabilityRegistry): Source of the current grant.
        sink: Downstream receiver with 'commit(obj, evidence)' and
            'revoke(notice)' methods.
        ledger (DecisionLedger): Decision store; a fresh one is created
            if not given.

    """

    def __init__(self, registry, sink, ledger=None):
        self._registry = registry
        self._sink = sink
        self.ledger = ledger if ledger is not None else DecisionLedger()
        self._clock = itertools.count(1)
        self._pending = {}
        self._revoked = set()
        self._notice_seq = itertools.count(1)

    def _evidence(self, phase):
        return CapabilityEvidence(self._registry.current(), phase, next(self._clock))

    def authorize_request(self, collection_id):
        """Request-time checkpoint.  Raises GateDenied if not permitted."""
        evidence = self._evidence(Phase.REQUEST)
        scope = collection_scope(collection_id)
        if not self._registry.current().permits(scope):
            raise GateDenied(scope, evidence)
        return evidence

    def admit_response(self, collection_id, objects):
        """Response-arrival checkpoint.

        Splits a fetched page into objects admitted towards commit and
        objects quarantined right away under the current grant.

        Returns:
            tuple: (admitted objects, quarantine decisions)
        """
        grant = self._registry.current()
        evidence = self._evidence(Phase.RESPONSE)
        collection_ok = grant.permits(collection_scope(collection_id))
        admitted = []
        quarantined = []
        for obj in objects:
            object_id = obj["id"]
            if self.ledger.get(object_id) is not None:
                # Already decided (e.g. a re-fetched page): never re-decide.
                continue
            if collection_ok and grant.permits(object_scope(object_id)):
                admitted.append(obj)
                self._pending[object_id] = obj
            else:
                decision, _ = self.ledger.decide_once(object_id, Outcome.QUARANTINED, evidence)
                quarantined.append(decision)
        return admitted, quarantined

    def publish(self, obj):
        """Commit-phase checkpoint for one admitted object.

        Returns the object's unique decision, committing it downstream
        if (and only if) the current grant still permits it.
        """
        object_id = obj["id"]
        existing = self.ledger.get(object_id)
        if existing is not None:
            self._pending.pop(object_id, None)
            return existing
        evidence = self._evidence(Phase.COMMIT)
        if self._registry.current().permits(object_scope(object_id)):
            decision, _ = self.ledger.decide_once(object_id, Outcome.COMMITTED, evidence)
            self._pending.pop(object_id, None)
            self._deliver(decision, obj)
        else:
            decision, _ = self.ledger.decide_once(object_id, Outcome.QUARANTINED, evidence)
            self._pending.pop(object_id, None)
        return decision

    def _deliver(self, decision, obj):
        entry = self.ledger.entry(decision.object_id)
        entry.attempts += 1
        try:
            receipt = self._sink.commit(obj, decision.evidence)
        except ConfirmationLost:
            log.warning(
                "Confirmation lost for object %s; decision seq=%s stays "
                "unconfirmed and can be retried",
                decision.object_id, decision.seq,
            )
            return False
        self.ledger.mark_confirmed(decision.object_id, receipt=receipt)
        return True

    def retry_unconfirmed(self, objects_by_id):
        """Re-deliver committed decisions whose confirmation was lost.

        The same decision (same evidence, same seq) is delivered again;
        no new decision is created.  Sinks are expected to be idempotent
        per object id.

        Returns:
            list: Decisions confirmed by this pass.
        """
        confirmed = []
        for decision in self.ledger.unconfirmed():
            obj = objects_by_id.get(decision.object_id)
            if obj is None:
                log.warning("No payload available to retry object %s", decision.object_id)
                continue
            if self._deliver(decision, obj):
                confirmed.append(decision)
        return confirmed

    def on_capability_change(self):
        """Enforce shrink rules after the registry moved to a new grant.

        * Committed objects that lost their scope produce exactly one
          revocation notice each; their commit decisions are preserved.
        * Admitted-but-not-yet-committed objects that lost their scope
          are quarantined under the new grant.

        Returns:
            tuple: (revocation notices, quarantine decisions)
        """
        grant = self._registry.current()
        evidence = self._evidence(Phase.COMMIT)
        notices = []
        for entry in self.ledger.entries():
            decision = entry.decision
            if decision.outcome != Outcome.COMMITTED:
                continue
            if grant.permits(object_scope(decision.object_id)):
                continue
            if decision.object_id in self._revoked:
                continue
            notice = RevocationNotice(
                decision.object_id, decision.evidence, evidence, next(self._notice_seq)
            )
            self._sink.revoke(notice)
            self._revoked.add(decision.object_id)
            notices.append(notice)
        quarantined = []
        for object_id in list(self._pending):
            if grant.permits(object_scope(object_id)):
                continue
            decision, _ = self.ledger.decide_once(object_id, Outcome.QUARANTINED, evidence)
            self._pending.pop(object_id, None)
            quarantined.append(decision)
        return notices, quarantined


def poll_collection(collection, gate, per_request=0, max_retries=3,
                    retry_exceptions=()):
    """Pull a collection page by page through the publication gate.

    Every page request is authorized against the current grant, every
    response is re-checked on arrival, and every admitted object is
    committed under its own unique decision.  Retried pages (after a
    timeout, for instance) never cause a second decision or a second
    downstream commit for the same object.

    Args:
        collection: A v20/v21 Collection (or anything with 'id' and
            'get_objects(**params)').
        gate (PublicationGate): The gate to pull through.
        per_request (int): Page size; 0 lets the server choose.
        max_retries (int): Retries per page on 'retry_exceptions'.
        retry_exceptions: Exception types that trigger a page retry.

    Returns:
        PollReport: Per-page request evidence and all decisions made.

    """
    report = PollReport()
    seen = set()
    next_token = None
    while True:
        report.request_evidence.append(gate.authorize_request(collection.id))
        params = {"limit": per_request}
        if next_token:
            params["next"] = next_token
        attempts = 0
        while True:
            try:
                envelope = collection.get_objects(**params)
                break
            except retry_exceptions:
                attempts += 1
                report.retries += 1
                if attempts > max_retries:
                    raise
        report.pages += 1
        admitted, quarantined = gate.admit_response(
            collection.id, envelope.get("objects", [])
        )
        report.decisions.extend(quarantined)
        for obj in admitted:
            object_id = obj["id"]
            if object_id in seen:
                continue
            seen.add(object_id)
            report.decisions.append(gate.publish(obj))
        if not envelope.get("more", False):
            break
        next_token = envelope.get("next", "")
    return report

