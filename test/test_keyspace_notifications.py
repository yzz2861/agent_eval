import time
from collections.abc import Callable

import pytest
from redis.client import PubSub

from fakeredis._typing import ClientType

# Dragonfly implements only the `Ex` event class (expired keyevents), enabled with the `--notify_keyspace_events=Ex`
# startup flag; `CONFIG SET notify-keyspace-events` always fails there.
pytestmark = pytest.mark.unsupported_server_types("dragonfly")


def wait_for_message(pubsub: PubSub, timeout: float = 0.5, ignore_subscribe_messages: bool = False):
    now = time.time()
    timeout = now + timeout
    while now < timeout:
        message = pubsub.get_message(ignore_subscribe_messages=ignore_subscribe_messages)
        if message is not None:
            return message
        time.sleep(0.01)
        now = time.time()
    return None


def drain_messages(pubsub: PubSub, timeout: float = 0.3) -> list:
    """All (channel, data) pairs delivered to `pubsub`, in order."""
    msgs = []
    msg = wait_for_message(pubsub, timeout=timeout, ignore_subscribe_messages=True)
    while msg is not None:
        msgs.append((msg["channel"], msg["data"]))
        msg = wait_for_message(pubsub, timeout=0.05, ignore_subscribe_messages=True)
    return msgs


def test_keyspace_notifications_keyspace(r: ClientType):
    # Enable keyspace notifications in redis
    r.config_set("notify-keyspace-events", "KEA")

    p = r.pubsub()
    p.psubscribe("__keyspace@*__:*")

    msg1 = wait_for_message(p)

    assert msg1["type"] == "psubscribe"

    r.set("foo", "bar")

    msgs = []
    msg = wait_for_message(p, timeout=1.0)
    while msg is not None:
        msgs.append(msg)
        msg = wait_for_message(p, timeout=0.1)

    assert len(msgs) >= 1
    keyspace_msg = next((m for m in msgs if m["channel"] == b"__keyspace@2__:foo"), None)

    assert keyspace_msg is not None
    assert keyspace_msg["data"] == b"set"


def test_keyspace_notifications_event(r: ClientType):
    # Enable keyspace notifications in redis
    r.config_set("notify-keyspace-events", "KEA")

    p = r.pubsub()
    p.psubscribe("__keyevent@*__:*")

    msg1 = wait_for_message(p)
    assert msg1["type"] == "psubscribe"

    r.set("foo", "bar")

    msgs = []
    msg = wait_for_message(p, timeout=1.0)
    while msg is not None:
        msgs.append(msg)
        msg = wait_for_message(p, timeout=0.1)

    assert len(msgs) >= 1

    # We are using db=2 based on conftest.py
    keyevent_msg = next((m for m in msgs if m["channel"] == b"__keyevent@2__:set"), None)

    assert keyevent_msg is not None
    assert keyevent_msg["data"] == b"foo"


def test_notify_keyspace_events_runtime_switch(r: ClientType, create_connection: Callable[..., ClientType]):
    """Switching `notify-keyspace-events` off -> keyevents-only -> off applies live to three connections that
    subscribed before any change: each keeps its subscriptions, and only writes made while its channel family was
    enabled are delivered to it."""
    r.config_set("notify-keyspace-events", "")
    clients = [create_connection(db=2) for _ in range(3)]
    keyevent_pubsub = clients[0].pubsub()
    keyevent_pubsub.psubscribe("__keyevent@2__:*")
    keyspace_pubsub = clients[1].pubsub()
    keyspace_pubsub.psubscribe("__keyspace@2__:*")
    both_pubsub = clients[2].pubsub()
    both_pubsub.psubscribe("__keyevent@2__:*", "__keyspace@2__:*")
    pubsubs = (keyevent_pubsub, keyspace_pubsub, both_pubsub)
    for pubsub, subscribe_count in zip(pubsubs, (1, 1, 2)):
        for _ in range(subscribe_count):
            msg = wait_for_message(pubsub)
            assert msg is not None and msg["type"] == "psubscribe"

    # Notifications off: a real write reaches nobody.
    r.set("while-off", "1")
    for pubsub in pubsubs:
        assert drain_messages(pubsub) == []

    # Keyevents only: the write reaches the keyevent subscribers, not the keyspace one.
    r.config_set("notify-keyspace-events", "EA")
    assert r.config_get("notify-keyspace-events") == {"notify-keyspace-events": "EA"}
    r.set("while-keyevent", "1")
    assert drain_messages(keyevent_pubsub) == [(b"__keyevent@2__:set", b"while-keyevent")]
    assert drain_messages(keyspace_pubsub) == []
    assert drain_messages(both_pubsub) == [(b"__keyevent@2__:set", b"while-keyevent")]

    # Back to zero: the subscriptions are still in place, but nothing is published anymore.
    r.config_set("notify-keyspace-events", "")
    assert r.config_get("notify-keyspace-events") == {"notify-keyspace-events": ""}
    r.set("after-off", "1")
    for pubsub in pubsubs:
        assert drain_messages(pubsub) == []

    # The three connections kept their subscriptions throughout.
    assert set(keyevent_pubsub.patterns) == {b"__keyevent@2__:*"}
    assert set(keyspace_pubsub.patterns) == {b"__keyspace@2__:*"}
    assert set(both_pubsub.patterns) == {b"__keyevent@2__:*", b"__keyspace@2__:*"}
