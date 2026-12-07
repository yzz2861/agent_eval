from __future__ import annotations

import threading
from dataclasses import dataclass, field
from typing import Any, Optional


class StageStatus:
    PENDING = "pending"
    RUNNING = "running"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    SKIPPED = "skipped"
    DISABLED = "disabled"


@dataclass(frozen=True, slots=True)
class StageEvent:
    attempt: int
    status: str
    reason_type: Optional[type[BaseException]] = None
    reason_message: Optional[str] = None


@dataclass(frozen=True, slots=True)
class MiddlewareHookEvent:
    middleware: str
    attempt: int
    status: str
    reason_type: Optional[type[BaseException]] = None
    reason_message: Optional[str] = None


class MessageFinalizationError(Exception):
    """Raised when one or more post-actor finalization hooks fail."""

    def __init__(self, message: str, exceptions: list[BaseException]) -> None:
        super().__init__(message)
        self.exceptions = exceptions


@dataclass(slots=True)
class MessageDiagnostic:
    """Per-message record of the stages between actor completion and broker settlement."""

    message_id: str
    actor_name: str
    queue_name: str
    attempts: int = 0
    result: Any = None
    final_exception: Optional[BaseException] = None
    stages: dict[str, list[StageEvent]] = field(
        default_factory=lambda: {
            "actor_result": [],
            "result_persistence": [],
            "middleware_finalization": [],
            "broker_acknowledgement": [],
        }
    )
    middleware_hooks: list[MiddlewareHookEvent] = field(default_factory=list)
    middleware_order: list[str] = field(default_factory=list)
    finalization_retry: bool = False

    def begin_attempt(self) -> None:
        self.attempts += 1

    def record_stage(self, stage: str, status: str, *, reason: Optional[BaseException] = None) -> None:
        self.stages[stage].append(
            StageEvent(
                self.attempts,
                status,
                type(reason) if reason is not None else None,
                str(reason) if reason is not None else None,
            )
        )

    def record_stage_if_active(self, stage: str, status: str, *, reason: Optional[BaseException] = None) -> None:
        if self.stage_status(stage) == StageStatus.RUNNING:
            self.record_stage(stage, status, reason=reason)

    def stage_status(self, stage: str) -> str:
        events = self.stages[stage]
        return events[-1].status if events else StageStatus.PENDING

    def stage_reason(self, stage: str) -> Optional[str]:
        for event in reversed(self.stages[stage]):
            if event.reason_message is not None:
                return event.reason_message
        return None

    def stage_reason_type(self, stage: str) -> Optional[type[BaseException]]:
        for event in reversed(self.stages[stage]):
            if event.reason_type is not None:
                return event.reason_type
        return None

    @property
    def actor_exception(self) -> Optional[str]:
        return self.stage_reason("actor_result")

    def record_hook(self, middleware: Any, status: str, *, reason: Optional[BaseException] = None) -> None:
        self.middleware_hooks.append(
            MiddlewareHookEvent(
                type(middleware).__name__,
                self.attempts,
                status,
                type(reason) if reason is not None else None,
                str(reason) if reason is not None else None,
            )
        )

    @property
    def failed_stage(self) -> Optional[str]:
        for stage in (
            "actor_result",
            "result_persistence",
            "middleware_finalization",
            "broker_acknowledgement",
        ):
            if self.stage_status(stage) == StageStatus.FAILED:
                return stage
        return None

    @property
    def acknowledged(self) -> bool:
        return self.stage_status("broker_acknowledgement") == StageStatus.SUCCEEDED


class DiagnosticRegistry:
    """Thread-safe per-broker store used by the in-memory StubBroker in tests."""

    def __init__(self) -> None:
        self._diagnostics: dict[str, MessageDiagnostic] = {}
        self._lock = threading.Lock()

    def start(self, message: Any) -> MessageDiagnostic:
        with self._lock:
            diagnostic = self._diagnostics.get(message.message_id)
            if diagnostic is None:
                diagnostic = MessageDiagnostic(
                    message_id=message.message_id,
                    actor_name=message.actor_name,
                    queue_name=message.queue_name,
                )
                self._diagnostics[message.message_id] = diagnostic
            diagnostic.begin_attempt()
            return diagnostic

    def get(self, message_id: str) -> Optional[MessageDiagnostic]:
        with self._lock:
            return self._diagnostics.get(message_id)

    def get_message_diagnostic(self, message_id: str) -> MessageDiagnostic:
        with self._lock:
            return self._diagnostics[message_id]

    def clear(self) -> None:
        with self._lock:
            self._diagnostics.clear()
