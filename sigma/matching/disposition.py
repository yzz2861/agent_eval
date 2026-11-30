from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta
from enum import Enum

from sigma.matching.match import SigmaMatch


class DispositionAction(str, Enum):
    SUPPRESS = "suppress"


class DispositionPermissionType(str, Enum):
    COOLDOWN_TICKET = "cooldown_ticket"
    REOPEN_EVIDENCE = "reopen_evidence"


@dataclass(frozen=True)
class DispositionPermission:
    permission_id: str
    permission_type: DispositionPermissionType
    effective_at: datetime | None = None
    metadata: dict[str, object] = field(default_factory=dict)


@dataclass(frozen=True)
class CooldownTicket:
    ticket_id: str
    expires_at: datetime
    used_count: int = 0

    def valid_at(self, timestamp: datetime) -> bool:
        return timestamp < self.expires_at


@dataclass(frozen=True)
class DispositionResult:
    match: SigmaMatch
    action: DispositionAction
    permission: DispositionPermission
    cooldown_ticket: CooldownTicket | None
    suppressed: bool
    reason: str


class SigmaDispositionGate:
    """Applies explicit downstream disposition permissions to Sigma matches."""

    def __init__(self, cooldown: timedelta) -> None:
        self._cooldown = cooldown

    def dispose(
        self,
        match: SigmaMatch,
        permissions: list[DispositionPermission],
        cooldown_ticket: CooldownTicket | None = None,
    ) -> tuple[DispositionResult, CooldownTicket | None]:
        timestamp = match.timestamp

        evidence_permission = self._active_evidence_permission(permissions, timestamp)
        if evidence_permission is not None:
            return (
                DispositionResult(
                    match=match,
                    action=DispositionAction.SUPPRESS,
                    permission=evidence_permission,
                    cooldown_ticket=cooldown_ticket,
                    suppressed=True,
                    reason=(
                        "Intervention suppressed while reopening evidence and alert are retained."
                    ),
                ),
                cooldown_ticket,
            )

        if cooldown_ticket is not None and cooldown_ticket.valid_at(timestamp):
            reused_ticket = CooldownTicket(
                ticket_id=cooldown_ticket.ticket_id,
                expires_at=cooldown_ticket.expires_at,
                used_count=cooldown_ticket.used_count + 1,
            )
            permission = self._permission_for_ticket(cooldown_ticket, permissions)
            return (
                DispositionResult(
                    match=match,
                    action=DispositionAction.SUPPRESS,
                    permission=permission,
                    cooldown_ticket=reused_ticket,
                    suppressed=True,
                    reason="Suppressed by an active cooldown ticket.",
                ),
                reused_ticket,
            )

        new_ticket = CooldownTicket(
            ticket_id=f"cooldown-{match.rule.name}-{timestamp.isoformat()}",
            expires_at=timestamp + self._cooldown,
            used_count=1,
        )
        try:
            permission = self._permission_for_ticket(new_ticket, permissions)
        except ValueError as exc:
            raise ValueError(
                "An explicit cooldown permission is required to issue a ticket."
            ) from exc
        return (
            DispositionResult(
                match=match,
                action=DispositionAction.SUPPRESS,
                permission=permission,
                cooldown_ticket=new_ticket,
                suppressed=True,
                reason="Suppressed by a newly issued cooldown ticket.",
            ),
            new_ticket,
        )

    @staticmethod
    def _permission_for_ticket(
        ticket: CooldownTicket, permissions: list[DispositionPermission]
    ) -> DispositionPermission:
        for permission in permissions:
            if (
                permission.permission_type is DispositionPermissionType.COOLDOWN_TICKET
                and permission.permission_id == ticket.ticket_id
            ):
                return permission
        raise ValueError(f"No explicit cooldown permission for ticket '{ticket.ticket_id}'.")

    @staticmethod
    def _active_evidence_permission(
        permissions: list[DispositionPermission], timestamp: datetime
    ) -> DispositionPermission | None:
        for permission in permissions:
            if permission.permission_type is not DispositionPermissionType.REOPEN_EVIDENCE:
                continue
            if permission.effective_at is None or timestamp >= permission.effective_at:
                return permission
        return None
