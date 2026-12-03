from __future__ import annotations

from collections import deque
from collections.abc import AsyncIterator, Awaitable, Callable, Hashable, Iterable
from contextlib import asynccontextmanager
from dataclasses import dataclass, replace
from typing import Any, Generic, Literal, TypeVar

import anyio

from starlette._utils import is_async_callable
from starlette.types import Message, Receive, Scope, Send
from starlette.websockets import WebSocket, WebSocketState

HandlerT = TypeVar("HandlerT", bound=Hashable)
Direction = Literal["receive", "send"]
CompatibilityCheck = Callable[["WebSocketMigrationHandler[Any]"], bool | Awaitable[bool]]


class WebSocketMigrationError(RuntimeError):
    """Raised when a WebSocket handler is no longer allowed to use the connection."""


@dataclass(frozen=True, slots=True)
class WebSocketFrameEvent:
    sequence: int
    direction: Direction
    owner: HandlerT
    delivered_to: HandlerT
    generation: int
    message: Message


@dataclass(frozen=True, slots=True)
class WebSocketMigrationEvent:
    source: HandlerT
    target: HandlerT
    compatible: bool
    generation: int


class WebSocketMigrationHandler(WebSocket, Generic[HandlerT]):
    def __init__(
        self,
        handler: HandlerT,
        migration: WebSocketMigration[HandlerT],
        scope: Scope,
    ) -> None:
        super().__init__(scope, migration._receive_for(handler), migration._send_for(handler))
        self.handler = handler
        self._migration = migration
        self.client_state = WebSocketState.CONNECTED
        self.application_state = WebSocketState.CONNECTED

    async def accept(
        self,
        subprotocol: str | None = None,
        headers: Iterable[tuple[bytes, bytes]] | None = None,
    ) -> None:
        del subprotocol, headers
        raise WebSocketMigrationError("A migrated WebSocket is already connected and cannot be accepted again.")

    async def receive_event(self) -> WebSocketFrameEvent[HandlerT]:
        return await self._migration.receive_event_for(self.handler)


@dataclass(frozen=True)
class _StagedFrame(Generic[HandlerT]):
    sequence: int
    message: Message
    handler: HandlerT


class WebSocketMigration(Generic[HandlerT]):
    def __init__(self, scope: Scope, receive: Receive, send: Send, handlers: Iterable[HandlerT]) -> None:
        self._scope = scope
        self._raw_receive = receive
        self._raw_send = send
        self._handlers = tuple(dict.fromkeys(handlers))
        if len(self._handlers) < 2:
            raise ValueError("At least two WebSocket handlers are required.")

        self._websockets = {handler: WebSocketMigrationHandler(handler, self, scope) for handler in self._handlers}
        self._owner = self._handlers[0]
        self._generation = 0
        self._receive_sequence = 0
        self._send_sequence = 0
        self._closed = False
        self._condition = anyio.Condition()
        self._send_lock = anyio.Lock()
        self._waiting: dict[HandlerT, bool] = {handler: False for handler in self._handlers}
        self._queues: dict[HandlerT, deque[WebSocketFrameEvent[HandlerT]]] = {
            handler: deque() for handler in self._handlers
        }
        self._pending_target: HandlerT | None = None
        self._staged_frames: deque[_StagedFrame[HandlerT]] | None = None
        self._committing = False
        self._inflight_sequence: int | None = None
        self._raw_receive_active = False
        self.audit: list[WebSocketFrameEvent[HandlerT] | WebSocketMigrationEvent[HandlerT]] = []

    @property
    def owner(self) -> HandlerT:
        return self._owner

    @property
    def generation(self) -> int:
        return self._generation

    def is_waiting(self, handler: HandlerT) -> bool:
        return self._waiting[handler]

    def websocket(self, handler: HandlerT) -> WebSocketMigrationHandler[HandlerT]:
        try:
            return self._websockets[handler]
        except KeyError as exc:
            raise ValueError(f"Unknown WebSocket handler {handler!r}.") from exc

    @asynccontextmanager
    async def start(self) -> AsyncIterator[WebSocketMigration[HandlerT]]:
        async with anyio.create_task_group() as task_group:
            task_group.start_soon(self._receive_loop)
            try:
                yield self
            finally:
                async with self._condition:
                    self._closed = True
                    self._condition.notify_all()
                task_group.cancel_scope.cancel()

    async def migrate(
        self,
        target: HandlerT,
        compatibility_check: CompatibilityCheck[HandlerT],
    ) -> bool:
        async with self._condition:
            if target not in self._websockets:
                raise ValueError(f"Unknown WebSocket handler {target!r}.")
            if target == self._owner:
                return True
            if self._pending_target is not None:
                raise RuntimeError("A WebSocket migration is already in progress.")

            source = self._owner
            self._pending_target = target
            self._staged_frames = deque()
            self._committing = False

        target_websocket = self._websockets[target]
        compatible = False
        decision_made = False
        try:
            if is_async_callable(compatibility_check):
                compatible = await compatibility_check(target_websocket)
            else:
                compatible = compatibility_check(target_websocket)

            async with self._condition:
                decision_made = True
                if not compatible:
                    self._finalize_staged_frames(source, source)
                    self.audit.append(WebSocketMigrationEvent(source, target, False, self._generation))
                    self._condition.notify_all()
                else:
                    self._finalize_staged_frames(source, target)
                    pending = self._queues[source].copy()
                    self._queues[source].clear()
                    for event in pending:
                        transferred = replace(event, delivered_to=target)
                        self._queues[target].append(transferred)

                    self._owner = target
                    self._generation += 1
                    if self._raw_receive_active:
                        self._receive_sequence += 1
                        self._inflight_sequence = self._receive_sequence
                        self._committing = True
                    self.audit.append(WebSocketMigrationEvent(source, target, True, self._generation))
                    self._condition.notify_all()

                self._pending_target = None
                if not self._committing:
                    self._staged_frames = None
                return compatible
        finally:
            if not decision_made and self._pending_target is not None:
                async with self._condition:
                    self._finalize_staged_frames(source, source)
                    self._pending_target = None
                    self._staged_frames = None
                    self._committing = False
                    self._condition.notify_all()

    async def _receive_loop(self) -> None:
        while True:
            if self._closed:
                return
            async with self._condition:
                frame_owner = self._owner
                frame_generation = self._generation
                inflight_sequence = self._receive_sequence + 1
                self._inflight_sequence = inflight_sequence
                self._raw_receive_active = True
            try:
                message = await self._raw_receive()
            finally:
                self._raw_receive_active = False
            async with self._condition:
                if self._closed:
                    return

                frame_sequence = self._inflight_sequence if self._committing else self._receive_sequence + 1
                self._receive_sequence = frame_sequence
                self._inflight_sequence = None
                if self._pending_target is not None and self._staged_frames is not None:
                    self._staged_frames.append(
                        _StagedFrame(
                            sequence=frame_sequence,
                            message=message,
                            handler=self._owner,
                        )
                    )
                else:
                    if self._committing:
                        self._committing = False
                        self._pending_target = None
                        self._staged_frames = None
                    event = WebSocketFrameEvent(
                        sequence=frame_sequence,
                        direction="receive",
                        owner=frame_owner,
                        delivered_to=self._owner,
                        generation=frame_generation,
                        message=message,
                    )
                    self._queues[self._owner].append(event)
                    self.audit.append(event)
                    self._condition.notify_all()

                if message["type"] == "websocket.disconnect":
                    self._closed = True
                    return

    def _finalize_staged_frames(self, source: HandlerT, delivered_to: HandlerT) -> None:
        if self._staged_frames is None:
            return

        for staged_frame in self._staged_frames:
            event = WebSocketFrameEvent(
                sequence=staged_frame.sequence,
                direction="receive",
                owner=staged_frame.handler,
                delivered_to=delivered_to,
                generation=self._generation,
                message=staged_frame.message,
            )
            self._queues[delivered_to].append(event)
            self.audit.append(event)
        self._staged_frames.clear()

    async def receive_event_for(self, handler: HandlerT) -> WebSocketFrameEvent[HandlerT]:
        async with self._condition:
            if handler != self._owner:
                raise WebSocketMigrationError(f"WebSocket handler {handler!r} does not own the connection.")
            if self._closed and not self._queues[handler]:
                raise WebSocketMigrationError("The migrated WebSocket is closed.")

            self._waiting[handler] = True
            try:
                while not self._queues[handler]:
                    await self._condition.wait()
                    if handler != self._owner:
                        raise WebSocketMigrationError(
                            f"WebSocket handler {handler!r} lost ownership while waiting to receive."
                        )
                return self._queues[handler].popleft()
            finally:
                self._waiting[handler] = False

    def _receive_for(self, handler: HandlerT) -> Receive:
        async def receive() -> Message:
            event = await self.receive_event_for(handler)
            return event.message

        return receive

    def _send_for(self, handler: HandlerT) -> Send:
        async def send(message: Message) -> None:
            async with self._send_lock, self._condition:
                if handler != self._owner:
                    raise WebSocketMigrationError(f"WebSocket handler {handler!r} does not own the connection.")
                if self._closed:
                    raise WebSocketMigrationError("The migrated WebSocket is closed.")

                await self._raw_send(message)
                self._send_sequence += 1
                self.audit.append(
                    WebSocketFrameEvent(
                        sequence=self._send_sequence,
                        direction="send",
                        owner=handler,
                        delivered_to=handler,
                        generation=self._generation,
                        message=message,
                    )
                )

        return send
