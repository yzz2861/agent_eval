from __future__ import annotations

import asyncio
import threading
from dataclasses import dataclass
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from fakeredis._socket._base import BaseFakeSocket

PHASE_EXECUTING = "executing"
PHASE_COMPLETED = "completed"
PHASE_RESPONSE_HELD = "response_held"
PHASE_RESPONSE_DELIVERED = "response_delivered"


@dataclass(frozen=True)
class SchedulingCheckpoint:
    client_id: int
    command: str
    phase: str
    occurrence: int


@dataclass(frozen=True)
class ImpossibleSchedulingRequest:
    client_id: int | None
    command: str | None
    occurrence: int | None
    reason: str


class SchedulingGate:
    """A one-shot gate usable from both worker threads and asyncio tasks."""

    def __init__(self, client_id: int, command: str, occurrence: int) -> None:
        self.client_id = client_id
        self.command = command
        self.occurrence = occurrence
        self._lock = threading.Lock()
        self._open = threading.Event()
        self._held = threading.Event()
        self._open_events: dict[asyncio.AbstractEventLoop, asyncio.Event] = {}
        self._held_events: dict[asyncio.AbstractEventLoop, asyncio.Event] = {}

    @staticmethod
    def _async_event(
        events: dict[asyncio.AbstractEventLoop, asyncio.Event],
        source: threading.Event,
    ) -> asyncio.Event:
        loop = asyncio.get_running_loop()
        event = events.get(loop)
        if event is None:
            event = asyncio.Event()
            events[loop] = event
        if source.is_set():
            event.set()
        return event

    def _set_thread_event(
        self,
        event: threading.Event,
        async_events: dict[asyncio.AbstractEventLoop, asyncio.Event],
    ) -> None:
        with self._lock:
            event.set()
            for loop, async_event in list(async_events.items()):
                try:
                    try:
                        current_loop = asyncio.get_running_loop()
                    except RuntimeError:
                        current_loop = None
                    if loop.is_running() and loop is current_loop:
                        async_event.set()
                    else:
                        loop.call_soon_threadsafe(async_event.set)
                except RuntimeError:
                    # The loop that observed the gate may have finished while a thread still owns it.
                    pass

    def mark_held(self) -> None:
        self._set_thread_event(self._held, self._held_events)

    def open(self) -> None:
        self._set_thread_event(self._open, self._open_events)

    def wait_until_held(self, timeout: float | None = None) -> bool:
        if not self._held.wait(timeout):
            raise TimeoutError("Timed out waiting for scheduling gate to be held")
        return True

    async def wait_until_held_async(self, timeout: float | None = None) -> None:
        await asyncio.wait_for(self._async_event(self._held_events, self._held).wait(), timeout)

    def wait(self) -> None:
        self._open.wait()

    @property
    def is_open(self) -> bool:
        return self._open.is_set()

    async def wait_async(self) -> None:
        await self._async_event(self._open_events, self._open).wait()


class SchedulingProbe:
    """Deterministic coordination points for fake socket command processing.

    The probe only observes and gates well-defined command boundaries. It never waits while
    ``FakeServer.lock`` is held, so its scheduling happens after each command's atomic state change.
    """

    def __init__(self) -> None:
        self._condition = threading.Condition()
        self._checkpoints: list[SchedulingCheckpoint] = []
        self._command_occurrences: dict[tuple[int, str], int] = {}
        self._delivery_occurrences: dict[tuple[int, str], int] = {}
        self._delivery_gates: dict[tuple[int, str, int], SchedulingGate] = {}
        self.impossible_requests: list[ImpossibleSchedulingRequest] = []
        self._closed = False

    @staticmethod
    def _client_id(socket: BaseFakeSocket) -> int:
        client_id = socket._client_info["id"]
        return int(client_id)

    def _record(self, socket: BaseFakeSocket, command: str, phase: str, occurrence: int) -> None:
        client_id = self._client_id(socket)
        with self._condition:
            if self._closed:
                return
            self._checkpoints.append(SchedulingCheckpoint(client_id, command, phase, occurrence))
            self._condition.notify_all()

    def _impossible(
        self,
        reason: str,
        client_id: int | None = None,
        command: str | None = None,
        occurrence: int | None = None,
    ) -> None:
        self.impossible_requests.append(ImpossibleSchedulingRequest(client_id, command, occurrence, reason))

    def record_execution(self, socket: BaseFakeSocket, command: str) -> int:
        client_id = self._client_id(socket)
        key = (client_id, command)
        with self._condition:
            if self._closed:
                return self._command_occurrences.get(key, 0)
            occurrence = self._command_occurrences.get(key, 0) + 1
            self._command_occurrences[key] = occurrence
            self._checkpoints.append(SchedulingCheckpoint(client_id, command, PHASE_EXECUTING, occurrence))
            self._condition.notify_all()
            return occurrence

    def record_completion(self, socket: BaseFakeSocket, command: str, occurrence: int) -> None:
        self._record(socket, command, PHASE_COMPLETED, occurrence)

    def record_delivery(self, socket: BaseFakeSocket, command: str, occurrence: int) -> None:
        client_id = self._client_id(socket)
        key = (client_id, command)
        with self._condition:
            if self._closed:
                return
            self._delivery_occurrences[key] = max(self._delivery_occurrences.get(key, 0), occurrence)
            self._checkpoints.append(SchedulingCheckpoint(client_id, command, PHASE_RESPONSE_DELIVERED, occurrence))
            self._condition.notify_all()

    def hold_delivery(self, client_id: int, command: str, occurrence: int = 1) -> SchedulingGate:
        key = (client_id, command, occurrence)
        with self._condition:
            if self._closed:
                self._impossible("scheduling probe is closed", client_id, command, occurrence)
                raise RuntimeError("Cannot schedule delivery on a closed scheduling probe")
            if occurrence <= 0:
                self._impossible("delivery occurrence must be positive", client_id, command, occurrence)
                raise ValueError("Scheduling occurrence must be positive")
            delivered = self._delivery_occurrences.get((client_id, command), 0)
            if occurrence <= delivered:
                self._impossible("requested delivery has already happened", client_id, command, occurrence)
                raise RuntimeError("Requested scheduling point is already in the past")
            gate = self._delivery_gates.get(key)
            if gate is None:
                gate = SchedulingGate(client_id, command, occurrence)
                self._delivery_gates[key] = gate
            return gate

    def take_delivery_gate(self, socket: BaseFakeSocket, command: str, occurrence: int) -> SchedulingGate | None:
        client_id = self._client_id(socket)
        key = (client_id, command, occurrence)
        with self._condition:
            if self._closed:
                return None
            gate = self._delivery_gates.pop(key, None)
            if gate is not None:
                gate.mark_held()
                self._checkpoints.append(SchedulingCheckpoint(client_id, command, PHASE_RESPONSE_HELD, occurrence))
                self._condition.notify_all()
            return gate

    def wait_for_checkpoint(
        self,
        client_id: int,
        command: str,
        phase: str,
        occurrence: int = 1,
        timeout: float | None = None,
    ) -> None:
        def happened() -> bool:
            return any(
                checkpoint.client_id == client_id
                and checkpoint.command == command
                and checkpoint.phase == phase
                and checkpoint.occurrence == occurrence
                for checkpoint in self._checkpoints
            )

        with self._condition:
            if self._condition.wait_for(happened, timeout):
                return
            reason = "scheduling probe is closed" if self._closed else "checkpoint timed out"
            self._impossible(reason, client_id, command, occurrence)
            if self._closed:
                raise RuntimeError("Requested scheduling point can no longer happen")
            raise TimeoutError("Timed out waiting for scheduling checkpoint")

    def checkpoints(
        self,
        client_id: int | None = None,
        command: str | None = None,
        phase: str | None = None,
    ) -> list[SchedulingCheckpoint]:
        with self._condition:
            return [
                checkpoint
                for checkpoint in self._checkpoints
                if (client_id is None or checkpoint.client_id == client_id)
                and (command is None or checkpoint.command == command)
                and (phase is None or checkpoint.phase == phase)
            ]

    def close(self) -> None:
        with self._condition:
            if self._closed:
                return
            self._closed = True
            for gate in self._delivery_gates.values():
                self._impossible(
                    "probe closed before requested delivery",
                    gate.client_id,
                    gate.command,
                    gate.occurrence,
                )
                gate.open()
            self._delivery_gates.clear()
            self._condition.notify_all()
