from __future__ import annotations

import math

import anyio
import pytest

from starlette.types import Message, Scope
from starlette.websocket_migration import (
    WebSocketFrameEvent,
    WebSocketMigration,
    WebSocketMigrationError,
    WebSocketMigrationEvent,
)


class RawConnection:
    def __init__(self, messages: list[Message]) -> None:
        self._send, self._receive = anyio.create_memory_object_stream[Message](math.inf)
        for message in messages:
            self._send.send_nowait(message)
        self.active_receives = 0
        self.max_active_receives = 0
        self.sent: list[Message] = []

    async def receive(self) -> Message:
        self.active_receives += 1
        self.max_active_receives = max(self.max_active_receives, self.active_receives)
        try:
            return await self._receive.receive()
        finally:
            self.active_receives -= 1

    async def send(self, message: Message) -> None:
        self.sent.append(message)

    def put(self, message: Message) -> None:
        self._send.send_nowait(message)


def frame(text: str) -> Message:
    return {"type": "websocket.receive", "text": text, "bytes": None}


async def wait_until_waiting(migration: WebSocketMigration[str], handler: str) -> None:
    while not migration.is_waiting(handler):
        await anyio.sleep(0)


def frame_events(audit: list[object]) -> list[WebSocketFrameEvent[str]]:
    return [event for event in audit if isinstance(event, WebSocketFrameEvent)]


def receive_events(audit: list[object]) -> list[WebSocketFrameEvent[str]]:
    return [event for event in frame_events(audit) if event.direction == "receive"]


@pytest.mark.anyio
async def test_migrates_blocked_handler_with_queued_frames_and_audit() -> None:
    raw = RawConnection([])
    scope: Scope = {"type": "websocket", "headers": []}
    async with WebSocketMigration(scope, raw.receive, raw.send, ["preview", "live"]).start() as migration:
        old_websocket = migration.websocket("preview")
        new_websocket = migration.websocket("live")
        received_by_old: list[WebSocketFrameEvent[str]] = []
        old_stopped = anyio.Event()

        async def receive_old() -> None:
            try:
                while True:
                    received_by_old.append(await old_websocket.receive_event())
            except WebSocketMigrationError:
                old_stopped.set()

        async with anyio.create_task_group() as task_group:
            task_group.start_soon(receive_old)
            await wait_until_waiting(migration, "preview")

            async def reject_live(_: object) -> bool:
                await anyio.sleep(0)
                raw.put(frame("one"))
                raw.put(frame("two"))
                return False

            assert await migration.migrate("live", reject_live) is False
            assert migration.owner == "preview"
            assert migration.generation == 0
            while len(received_by_old) != 2:
                await anyio.sleep(0)
            await wait_until_waiting(migration, "preview")
            assert raw.max_active_receives == 1
            assert [event.sequence for event in received_by_old] == [1, 2]
            assert [event.delivered_to for event in received_by_old] == ["preview", "preview"]
            assert [event.message["text"] for event in received_by_old] == ["one", "two"]
            assert [event.generation for event in received_by_old] == [0, 0]

            async def accept_live(_: object) -> bool:
                await anyio.sleep(0)
                raw.put(frame("three"))
                raw.put(frame("four"))
                return True

            assert await migration.migrate("live", accept_live) is True
            assert migration.owner == "live"
            assert migration.generation == 1
            await old_stopped.wait()
            await new_websocket.send_text("ready")

            third_event = await new_websocket.receive_event()
            fourth_event = await new_websocket.receive_event()
            assert [third_event.message["text"], fourth_event.message["text"]] == ["three", "four"]
            assert [event.sequence for event in (third_event, fourth_event)] == [3, 4]
            assert [event.owner for event in (third_event, fourth_event)] == ["preview", "live"]
            assert [event.delivered_to for event in (third_event, fourth_event)] == ["live", "live"]
            assert [event.generation for event in (third_event, fourth_event)] == [0, 1]
            all_frames = receive_events(migration.audit)
            assert [event.sequence for event in all_frames] == [1, 2, 3, 4]
            assert [event.delivered_to for event in all_frames] == ["preview", "preview", "live", "live"]
            send_frames = [event for event in frame_events(migration.audit) if event.direction == "send"]
            assert len(send_frames) == 1
            assert send_frames[0].sequence == 1
            assert send_frames[0].owner == "live"
            assert send_frames[0].delivered_to == "live"
            assert send_frames[0].generation == 1

            with pytest.raises(WebSocketMigrationError):
                await old_websocket.receive_text()
            with pytest.raises(WebSocketMigrationError):
                await old_websocket.send_text("late")
            with pytest.raises(WebSocketMigrationError):
                await old_websocket.accept()

    migration_events = [event for event in migration.audit if isinstance(event, WebSocketMigrationEvent)]
    assert migration_events == [
        WebSocketMigrationEvent("preview", "live", False, 0),
        WebSocketMigrationEvent("preview", "live", True, 1),
    ]
    assert raw.max_active_receives == 1
    assert raw.sent == [{"type": "websocket.send", "text": "ready"}]


@pytest.mark.anyio
async def test_only_owner_can_receive() -> None:
    raw = RawConnection([])
    scope: Scope = {"type": "websocket", "headers": []}
    async with WebSocketMigration(scope, raw.receive, raw.send, ["preview", "live"]).start() as migration:
        with pytest.raises(WebSocketMigrationError):
            await migration.websocket("live").receive()


@pytest.mark.anyio
async def test_transfer_queued_frames_before_switch() -> None:
    raw = RawConnection([frame("queued")])
    scope: Scope = {"type": "websocket", "headers": []}
    async with WebSocketMigration(scope, raw.receive, raw.send, ["preview", "live"]).start() as migration:
        event = await migration.websocket("preview").receive_event()
        assert event.message["text"] == "queued"
        raw.put(frame("pending"))
        assert await migration.migrate("live", lambda websocket: True) is True
        transferred = await migration.websocket("live").receive_event()
        assert transferred.message["text"] == "pending"
        assert transferred.owner == "preview"
        assert transferred.delivered_to == "live"


@pytest.mark.anyio
async def test_disconnect_is_delivered_to_owner_and_closes_adapter() -> None:
    raw = RawConnection([{"type": "websocket.disconnect", "code": 1000, "reason": ""}])
    scope: Scope = {"type": "websocket", "headers": []}
    async with WebSocketMigration(scope, raw.receive, raw.send, ["preview", "live"]).start() as migration:
        event = await migration.websocket("preview").receive_event()

        assert event.message["type"] == "websocket.disconnect"
        assert event.owner == "preview"
        assert event.delivered_to == "preview"
        with pytest.raises(WebSocketMigrationError):
            await migration.websocket("preview").receive()
        with pytest.raises(WebSocketMigrationError):
            await migration.websocket("live").receive()
