from __future__ import annotations

import asyncio
import typing as t

import blinker


def test_sync_request_tracks_received_late_and_unanswered() -> None:
    signal = blinker.Signal()
    delayed_request: blinker.Request | None = None

    def immediate_receiver(sender: t.Any, request: blinker.Request) -> None:
        request.reply(immediate_receiver, "immediate")

    def delayed_receiver(sender: t.Any, request: blinker.Request) -> None:
        nonlocal delayed_request
        delayed_request = request

    signal.connect(immediate_receiver, weak=False)
    signal.connect(delayed_receiver, weak=False)

    response = signal.request(timeout=0.01)

    assert response.wait() is False
    assert [reply.status for reply in response.received] == [
        blinker.ReplyStatus.RECEIVED
    ]
    assert [reply.receiver for reply in response.unanswered] == [delayed_receiver]
    assert response.late == []

    assert delayed_request is not None
    assert delayed_request.reply(delayed_receiver, "late") is True

    assert len(response.late) == 1
    assert response.late[0].receiver is delayed_receiver
    assert response.late[0].value == "late"
    assert response.unanswered == []
    assert response.for_receiver(immediate_receiver).value == "immediate"


async def test_async_request_mixes_sync_and_async_receivers() -> None:
    signal = blinker.Signal()
    delayed_request: blinker.Request | None = None

    async def immediate_receiver(sender: t.Any, request: blinker.Request) -> None:
        request.reply(immediate_receiver, "immediate")

    async def delayed_receiver(sender: t.Any, request: blinker.Request) -> None:
        nonlocal delayed_request
        delayed_request = request
        await asyncio.sleep(10)

    def sync_receiver(sender: t.Any, request: blinker.Request) -> None:
        request.reply(sync_receiver, "sync")

    signal.connect(immediate_receiver, weak=False)
    signal.connect(delayed_receiver, weak=False)
    signal.connect(sync_receiver, weak=False)

    def run_sync(receiver: t.Any) -> t.Any:
        async def inner(*args: t.Any, **kwargs: t.Any) -> None:
            receiver(*args, **kwargs)

        return inner

    response = await signal.request_async(timeout=0.01, _sync_wrapper=run_sync)
    assert await response.wait_async() is False

    assert delayed_request is not None
    assert delayed_request.reply(delayed_receiver, "late") is True

    statuses = {reply.receiver: reply.status for reply in response.replies}
    assert statuses[immediate_receiver] is blinker.ReplyStatus.RECEIVED
    assert statuses[sync_receiver] is blinker.ReplyStatus.RECEIVED
    assert statuses[delayed_receiver] is blinker.ReplyStatus.LATE


def test_disconnecting_receiver_preserves_in_flight_response() -> None:
    signal = blinker.Signal()
    delayed_request: blinker.Request | None = None

    def delayed_receiver(sender: t.Any, request: blinker.Request) -> None:
        nonlocal delayed_request
        delayed_request = request

    signal.connect(delayed_receiver, weak=False)
    response = signal.request(timeout=0.01)
    signal.disconnect(delayed_receiver)

    assert response.wait() is False
    assert response.unanswered[0].receiver is delayed_receiver

    assert delayed_request is not None
    assert delayed_request.reply(delayed_receiver, "after disconnect") is True
    assert response.late[0].value == "after disconnect"


def test_reply_from_unknown_receiver_is_rejected() -> None:
    signal = blinker.Signal()
    seen: list[blinker.Request] = []

    def receiver(sender: t.Any, request: blinker.Request) -> None:
        seen.append(request)

    def outsider(sender: t.Any, request: blinker.Request) -> None:
        pass

    signal.connect(receiver, weak=False)
    response = signal.request()

    assert seen[0].reply(outsider, "invalid") is False
    assert response.pending[0].receiver is receiver


def test_request_cancel_marks_pending_receivers_cancelled() -> None:
    signal = blinker.Signal()
    seen: list[blinker.Request] = []

    def receiver(sender: t.Any, request: blinker.Request) -> None:
        seen.append(request)

    signal.connect(receiver, weak=False)
    response = signal.request()

    assert response.request.cancel() is True
    assert response.request.cancelled is True
    assert response.cancelled[0].receiver is receiver
    assert response.wait() is True
    assert seen[0].reply(receiver, "too late") is False


def test_synchronous_reentrant_reply_is_accepted_during_dispatch() -> None:
    signal = blinker.Signal()
    seen: list[blinker.Response] = []

    def reentrant_receiver(sender: t.Any, request: blinker.Request) -> None:
        response = t.cast(blinker.Response, request._response)
        seen.append(response)
        assert response.pending[0].receiver is reentrant_receiver
        request.reply(reentrant_receiver, "reentrant")
        assert response.received[0].receiver is reentrant_receiver

    signal.connect(reentrant_receiver, weak=False)
    response = signal.request()

    assert seen == [response]
    assert response.wait() is True
    assert response.received[0].value == "reentrant"
    assert response.request.reply(reentrant_receiver, "duplicate") is False
    assert response.received[0].value == "reentrant"


def test_request_identifies_sender_signal_and_deadline() -> None:
    sender = object()
    signal = blinker.Signal()
    seen: list[blinker.Request] = []

    def receiver(sender: t.Any, request: blinker.Request) -> None:
        seen.append(request)

    signal.connect(receiver, weak=False)
    response = signal.request(sender, timeout=1)

    assert seen[0].id == response.request.id
    assert seen[0].signal is signal
    assert seen[0].sender is sender
    assert seen[0].deadline is not None
    assert seen[0].remaining is not None
    assert 0 < seen[0].remaining <= 1


async def test_async_receiver_exception_is_reported_by_wait() -> None:
    signal = blinker.Signal()

    async def failing_receiver(sender: t.Any, request: blinker.Request) -> None:
        raise RuntimeError("boom")

    signal.connect(failing_receiver, weak=False)
    response = await signal.request_async(timeout=0.01)

    try:
        await response.wait_async()
    except RuntimeError as error:
        assert str(error) == "boom"
    else:
        raise AssertionError("Expected receiver exception")


def test_sync_request_without_subscribers_completes_immediately() -> None:
    response = blinker.Signal().request(timeout=1)

    assert response.replies == []
    assert response.wait() is True


async def test_async_request_without_subscribers_completes_immediately() -> None:
    response = await blinker.Signal().request_async(timeout=1)

    assert response.replies == []
    assert await response.wait_async() is True
