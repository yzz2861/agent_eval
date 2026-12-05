from __future__ import annotations

import asyncio
import gc
import sys
import typing as t
import weakref

import blinker


def collect_acyclic_refs() -> None:
    if sys.implementation.name == "pypy":
        gc.collect()


def test_takeover_inside_receiver() -> None:
    calls: list[tuple[str, t.Any]] = []
    sig = blinker.Signal()

    class Old:
        def receive(self, sender: t.Any) -> None:
            calls.append(("old", sender))
            sig.takeover(self.receive, new.receive, sender=sender)

    class New:
        def receive(self, sender: t.Any) -> None:
            calls.append(("new", sender))

    old = Old()
    new = New()
    sig.connect(old.receive, sender="packet", weak=False)

    sig.send("packet")
    assert calls == [("old", "packet")]

    sig.send("packet")
    assert calls == [("old", "packet"), ("new", "packet")]


def test_takeover_old_receiver_collected() -> None:
    calls: list[tuple[str, t.Any]] = []
    sig = blinker.Signal()

    class Old:
        def receive(self, sender: t.Any) -> None:
            calls.append(("old", sender))
            sig.takeover(self.receive, new.receive, sender=sender)

    class New:
        def receive(self, sender: t.Any) -> None:
            calls.append(("new", sender))

    old = Old()
    new = New()
    old_ref = weakref.ref(old)
    sig.connect(old.receive, sender="packet")

    transfer = sig.prepare_takeover(old.receive, new.receive, sender="packet")
    assert transfer.pending
    del old
    collect_acyclic_refs()

    assert old_ref() is None
    transfer.commit()
    assert transfer.applied

    sig.send("packet")
    assert calls == [("new", "packet")]


async def test_takeover_with_concurrent_send_async() -> None:
    calls: list[tuple[str, t.Any]] = []
    sig = blinker.Signal()
    barrier = asyncio.Event()

    class Old:
        async def receive(self, sender: t.Any) -> None:
            calls.append(("old", sender))
            await barrier.wait()

    class New:
        async def receive(self, sender: t.Any) -> None:
            calls.append(("new", sender))

    old = Old()
    new = New()
    sig.connect(old.receive, sender="packet")

    first = asyncio.create_task(sig.send_async("packet"))
    second = asyncio.create_task(sig.send_async("packet"))
    await asyncio.sleep(0)
    await asyncio.sleep(0)

    assert sig.is_dispatching
    sig.takeover(old.receive, new.receive, sender="packet")
    assert sig.pending_takeovers
    barrier.set()

    await asyncio.gather(first, second)
    assert sorted(calls) == [("old", "packet"), ("old", "packet")]

    calls.clear()
    await sig.send_async("packet")
    assert calls == [("new", "packet")]


def test_takeover_preserves_sender_associations() -> None:
    calls: list[tuple[str, t.Any]] = []
    sig = blinker.Signal()

    def old(sender: t.Any) -> None:
        calls.append(("old", sender))

    def new(sender: t.Any) -> None:
        calls.append(("new", sender))

    sig.connect(old, sender="first", weak=False)
    sig.connect(old, sender="second", weak=False)
    sig.takeover(old, new, sender="first")

    sig.send("first")
    sig.send("second")
    assert calls == [("new", "first"), ("old", "second")]
    assert sig.receivers[blinker.base.make_id(new)] is new


def test_deferred_takeover_can_roll_back() -> None:
    calls: list[tuple[str, t.Any]] = []
    sig = blinker.Signal()

    def old(sender: t.Any) -> None:
        calls.append(("old", sender))

    def new(sender: t.Any) -> None:
        calls.append(("new", sender))

    sig.connect(old, sender="packet")
    transfer = sig.prepare_takeover(old, new, sender="packet")
    assert transfer.pending
    assert not sig.is_dispatching

    transfer.rollback()
    assert transfer.rolled_back
    sig.send("packet")
    assert calls == [("old", "packet")]


def test_takeover_preserves_weak_subscription() -> None:
    sig = blinker.Signal()

    def old(sender: t.Any) -> None:
        pass

    def new(sender: t.Any) -> None:
        pass

    sig.connect(old, sender="packet")
    sig.takeover(old, new, sender="packet")

    entry = sig.receivers[blinker.base.make_id(new)]
    assert isinstance(entry, weakref.ref)


def test_pending_takeover_completes_after_source_is_collected() -> None:
    calls: list[str] = []
    sig = blinker.Signal()

    class Old:
        def receive(self, sender: t.Any) -> None:
            calls.append("old")

    class New:
        def receive(self, sender: t.Any) -> None:
            calls.append("new")

    old = Old()
    new = New()
    old_ref = weakref.ref(old)
    sig.connect(old.receive, sender="packet")
    transfer = sig.prepare_takeover(old.receive, new.receive, sender="packet")

    del old
    collect_acyclic_refs()

    assert old_ref() is None
    assert transfer.pending
    sig.send("packet")
    assert transfer.applied
    assert calls == ["new"]


def test_takeover_into_existing_subscription_does_not_duplicate() -> None:
    calls: list[str] = []
    sig = blinker.Signal()

    def old(sender: t.Any) -> None:
        calls.append("old")

    def new(sender: t.Any) -> None:
        calls.append("new")

    sig.connect(old, sender="packet", weak=False)
    sig.connect(new, sender=blinker.ANY, weak=False)
    sig.takeover(old, new, sender="packet")

    sig.send("packet")
    assert calls == ["new"]
