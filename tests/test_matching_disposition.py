from datetime import datetime, timedelta, timezone

import pytest

from sigma.collection import SigmaCollection
from sigma.matching import (
    CooldownTicket,
    DispositionAction,
    DispositionPermission,
    DispositionPermissionType,
    DispositionResult,
    Event,
    EventLogSource,
    SigmaMatch,
    SigmaDispositionGate,
    SigmaMatcher,
)


RULE_YAML = """
title: Low Priority Repeatable Event
name: low_priority_repeatable_event
status: test
level: low
logsource:
    category: test
    product: test
detection:
    selection:
        event_type: repeatable
    condition: selection
"""


def _matches() -> tuple[SigmaMatch, SigmaMatch]:
    collection = SigmaCollection.from_yaml(RULE_YAML)
    logsource = EventLogSource(category="test", product="test")
    earlier_time = datetime(2026, 1, 1, 10, 0, tzinfo=timezone.utc)
    boundary_time = earlier_time + timedelta(minutes=1)
    with SigmaMatcher(collection) as matcher:
        earlier_event = Event(
            timestamp=earlier_time,
            logsource=logsource,
            data={"event_type": "repeatable", "sequence": 1},
        )
        boundary_event = Event(
            timestamp=boundary_time,
            logsource=logsource,
            data={"event_type": "repeatable", "sequence": 2},
        )
        return matcher.match(earlier_event)[0], matcher.match(boundary_event)[0]


def test_out_of_order_events_are_suppressed_but_retain_separate_alerts():
    earlier_match, boundary_match = _matches()
    gate = SigmaDispositionGate(cooldown=timedelta(minutes=5))
    ticket = CooldownTicket(
        ticket_id="approved-cooldown-7",
        expires_at=boundary_match.timestamp,
        used_count=0,
    )
    cooldown_permission = DispositionPermission(
        permission_id=ticket.ticket_id,
        permission_type=DispositionPermissionType.COOLDOWN_TICKET,
    )
    evidence_permission = DispositionPermission(
        permission_id="reopen-case-42",
        permission_type=DispositionPermissionType.REOPEN_EVIDENCE,
        effective_at=boundary_match.timestamp,
    )

    boundary_result, ticket_after_boundary = gate.dispose(
        boundary_match,
        permissions=[cooldown_permission, evidence_permission],
        cooldown_ticket=ticket,
    )
    earlier_result, ticket_after_earlier = gate.dispose(
        earlier_match,
        permissions=[cooldown_permission],
        cooldown_ticket=ticket_after_boundary,
    )

    sequences = [
        result.match.events[0].data["sequence"]
        for result in (boundary_result, earlier_result)
    ]
    assert sequences == [2, 1]
    assert boundary_result.match is not earlier_result.match
    assert all(
        isinstance(result, DispositionResult)
        for result in (boundary_result, earlier_result)
    )
    assert all(
        result.action is DispositionAction.SUPPRESS
        for result in (boundary_result, earlier_result)
    )
    assert boundary_result.permission is evidence_permission
    assert earlier_result.permission is cooldown_permission
    assert ticket_after_boundary is ticket
    assert ticket_after_boundary.used_count == 0
    assert ticket_after_earlier.used_count == 1


def test_reopen_evidence_does_not_consume_cooldown_ticket():
    _, later_match = _matches()
    gate = SigmaDispositionGate(cooldown=timedelta(minutes=5))
    ticket = CooldownTicket(
        ticket_id="approved-cooldown-7",
        expires_at=later_match.timestamp,
        used_count=1,
    )
    cooldown_permission = DispositionPermission(
        permission_id=ticket.ticket_id,
        permission_type=DispositionPermissionType.COOLDOWN_TICKET,
    )
    evidence_permission = DispositionPermission(
        permission_id="reopen-case-42",
        permission_type=DispositionPermissionType.REOPEN_EVIDENCE,
        effective_at=later_match.timestamp,
    )

    result, ticket_after_disposition = gate.dispose(
        later_match,
        permissions=[cooldown_permission, evidence_permission],
        cooldown_ticket=ticket,
    )

    assert result.action is DispositionAction.SUPPRESS
    assert result.suppressed is True
    assert result.permission is evidence_permission
    assert ticket_after_disposition is ticket
    assert ticket_after_disposition.used_count == 1


def test_evidence_permission_is_used_at_boundary_instant():
    earlier_match, boundary_match = _matches()
    gate = SigmaDispositionGate(cooldown=timedelta(minutes=5))
    ticket = CooldownTicket(
        ticket_id="approved-cooldown-7",
        expires_at=boundary_match.timestamp,
        used_count=0,
    )
    cooldown_permission = DispositionPermission(
        permission_id=ticket.ticket_id,
        permission_type=DispositionPermissionType.COOLDOWN_TICKET,
    )
    evidence_permission = DispositionPermission(
        permission_id="reopen-case-42",
        permission_type=DispositionPermissionType.REOPEN_EVIDENCE,
        effective_at=boundary_match.timestamp,
    )

    result, ticket_after_disposition = gate.dispose(
        boundary_match,
        permissions=[cooldown_permission, evidence_permission],
        cooldown_ticket=ticket,
    )

    assert result.permission is evidence_permission
    assert ticket_after_disposition is ticket
    assert ticket_after_disposition.used_count == 0


def test_cooldown_permission_is_used_before_boundary_instant():
    earlier_match, _ = _matches()
    gate = SigmaDispositionGate(cooldown=timedelta(minutes=5))
    ticket = CooldownTicket(
        ticket_id="approved-cooldown-7",
        expires_at=earlier_match.timestamp + timedelta(minutes=1),
        used_count=0,
    )
    cooldown_permission = DispositionPermission(
        permission_id=ticket.ticket_id,
        permission_type=DispositionPermissionType.COOLDOWN_TICKET,
    )
    evidence_permission = DispositionPermission(
        permission_id="reopen-case-42",
        permission_type=DispositionPermissionType.REOPEN_EVIDENCE,
        effective_at=ticket.expires_at,
    )

    result, ticket_after_disposition = gate.dispose(
        earlier_match,
        permissions=[cooldown_permission, evidence_permission],
        cooldown_ticket=ticket,
    )

    assert result.permission is cooldown_permission
    assert ticket_after_disposition.used_count == 1


def test_evidence_permission_wins_while_cooldown_ticket_is_active():
    earlier_match, _ = _matches()
    gate = SigmaDispositionGate(cooldown=timedelta(minutes=5))
    ticket = CooldownTicket(
        ticket_id="approved-cooldown-7",
        expires_at=earlier_match.timestamp + timedelta(minutes=5),
        used_count=1,
    )
    cooldown_permission = DispositionPermission(
        permission_id=ticket.ticket_id,
        permission_type=DispositionPermissionType.COOLDOWN_TICKET,
    )
    evidence_permission = DispositionPermission(
        permission_id="reopen-case-42",
        permission_type=DispositionPermissionType.REOPEN_EVIDENCE,
        effective_at=earlier_match.timestamp,
    )

    result, ticket_after_disposition = gate.dispose(
        earlier_match,
        permissions=[cooldown_permission, evidence_permission],
        cooldown_ticket=ticket,
    )

    assert result.permission is evidence_permission
    assert ticket_after_disposition is ticket
    assert ticket_after_disposition.used_count == 1


def test_disposition_requires_explicit_permission():
    match, _ = _matches()
    gate = SigmaDispositionGate(cooldown=timedelta(minutes=5))

    with pytest.raises(ValueError, match="explicit cooldown permission"):
        gate.dispose(match, permissions=[])


def test_explicit_cooldown_permission_can_issue_first_ticket():
    match, _ = _matches()
    gate = SigmaDispositionGate(cooldown=timedelta(minutes=5))
    expected_ticket_id = (
        f"cooldown-{match.rule.name}-{match.timestamp.isoformat()}"
    )
    permission = DispositionPermission(
        permission_id=expected_ticket_id,
        permission_type=DispositionPermissionType.COOLDOWN_TICKET,
    )

    result, ticket = gate.dispose(match, permissions=[permission])

    assert result.permission is permission
    assert result.cooldown_ticket is ticket
    assert ticket.ticket_id == expected_ticket_id
    assert ticket.expires_at == match.timestamp + timedelta(minutes=5)
    assert ticket.used_count == 1
