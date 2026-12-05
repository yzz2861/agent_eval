"""Test-only handover of a consumer group's old name to its migrated name.

These tests cover a rolling deployment: clients that still say the old group name must meet the same group identity
(and its PEL) as clients that already say the new name. The compatibility window is a fixture-only facility, so the
whole file is fake-only; a real server has no way to alias group names.
"""

from __future__ import annotations

import threading
import time
from typing import Any, Callable

import pytest

from fakeredis._typing import ClientType
from test import testtools

pytestmark = [pytest.mark.fake_only]


STREAM, LEGACY, CURRENT = b"s", b"legacy", b"v2"


def _blocking_ids(r: ClientType, reply: Any) -> list[bytes]:
    entries = reply[0][1] if testtools.get_protocol_version(r) == 2 else reply[STREAM][0]
    return [entry[0] for entry in entries]


def test_legacy_alias_covers_reads_pending_and_acks(r: ClientType, stream_group_alias: Any) -> None:
    r.xadd(STREAM, {"f": 1}, id="1-1")
    r.xadd(STREAM, {"f": 2}, id="2-1")
    r.xgroup_create(STREAM, LEGACY, id="0")
    assert r.xreadgroup(LEGACY, b"worker", {STREAM: b">"}, count=2) is not None

    stream_group_alias.begin(STREAM, LEGACY, CURRENT)

    # There is one group, under its new name, still carrying the two legacy pendings.
    assert [group["name"] for group in r.xinfo_groups(STREAM)] == [CURRENT]
    assert r.xpending(STREAM, LEGACY) == r.xpending(STREAM, CURRENT)
    assert r.xpending(STREAM, LEGACY)["pending"] == 2
    # A history read (`0`) through the old name sees the same consumer's pending entries.
    assert _blocking_ids(r, r.xreadgroup(LEGACY, b"worker", {STREAM: b"0"}, count=1)) == [b"1-1"]

    # An old-name ACK must remove the entry from the same PEL the new name sees.
    assert r.xack(STREAM, LEGACY, b"1-1") == 1
    assert r.xpending(STREAM, CURRENT)["pending"] == 1

    # A new entry is delivered through the old name to the same group.
    r.xadd(STREAM, {"f": 3}, id="3-1")
    assert _blocking_ids(r, r.xreadgroup(LEGACY, b"worker", {STREAM: b">"})) == [b"3-1"]
    assert r.xpending(STREAM, CURRENT)["pending"] == 2


def test_blocking_read_on_legacy_name_joins_the_migrated_group(
    create_connection: Callable[..., ClientType], stream_group_alias: Any
) -> None:
    r = create_connection(db=2)
    r.delete(STREAM)
    r.xadd(STREAM, {"f": 1}, id="1-1")
    r.xgroup_create(STREAM, LEGACY, id="0")
    r.xreadgroup(LEGACY, b"worker", {STREAM: b">"})
    stream_group_alias.begin(STREAM, LEGACY, CURRENT)

    started = threading.Event()
    reply: dict[str, Any] = {}

    def blocked_read() -> None:
        other = create_connection(db=2)
        started.set()
        reply["value"] = other.xreadgroup(LEGACY, b"waiter", {STREAM: b">"}, block=2000)

    thread = threading.Thread(target=blocked_read)
    thread.start()
    assert started.wait(1)
    time.sleep(0.1)  # let the old-name read park on the group before the entry arrives
    r.xadd(STREAM, {"f": 2}, id="2-1")
    thread.join(2)
    assert not thread.is_alive()
    assert _blocking_ids(r, reply["value"]) == [b"2-1"]

    summary = r.xpending(STREAM, CURRENT)
    owners = {entry["name"]: entry["pending"] for entry in summary["consumers"]}
    assert owners == {b"worker": 1, b"waiter": 1}


def test_old_name_is_rejected_after_compatibility_window(r: ClientType, stream_group_alias: Any) -> None:
    r.xadd(STREAM, {"f": 1}, id="1-1")
    r.xgroup_create(STREAM, LEGACY, id="0")
    r.xreadgroup(LEGACY, b"worker", {STREAM: b">"})
    stream_group_alias.begin(STREAM, LEGACY, CURRENT)
    assert r.xack(STREAM, LEGACY, b"1-1") == 1
    r.xadd(STREAM, {"f": 2}, id="2-1")
    r.xreadgroup(LEGACY, b"worker", {STREAM: b">"})

    assert stream_group_alias.end(STREAM, LEGACY) is True

    with pytest.raises(testtools.RESPONSE_ERRORS, match="NOGROUP"):
        r.xreadgroup(LEGACY, b"worker", {STREAM: b">"})
    with pytest.raises(testtools.RESPONSE_ERRORS, match="NOGROUP"):
        r.xpending(STREAM, LEGACY)
    with pytest.raises(testtools.RESPONSE_ERRORS, match="NOGROUP"):
        r.xack(STREAM, LEGACY, b"2-1")
    # Ordinary missing groups keep Redis' XACK contract (0); only the retired handover name fails loudly.
    assert r.xack(STREAM, b"never-existed", b"2-1") == 0

    # The migrated group and its pending entry are untouched by the tombstone.
    assert r.xpending(STREAM, CURRENT)["pending"] == 1
    assert r.xack(STREAM, CURRENT, b"2-1") == 1
    assert r.xpending(STREAM, CURRENT)["pending"] == 0
