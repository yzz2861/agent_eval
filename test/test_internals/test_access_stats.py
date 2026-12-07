"""Simulated access statistics (OBJECT IDLETIME / OBJECT FREQ) for cold-key detection.

The FakeServer simulates redis' per-key access metadata, selected by maxmemory-policy: an LRU clock of the last
access under LRU policies, an LFU frequency counter under allkeys-lfu/volatile-lfu. These tests pin down which
operations count as an access (GET, MGET, commands a script runs) and which are diagnostic only (OBJECT
IDLETIME/FREQ themselves, SCAN), and that the markers follow the key through expiry, rename and restore.
"""

from __future__ import annotations

import random
import time

import pytest
import redis

import fakeredis
from fakeredis._core._database import LFU_INIT_VAL
from test.testtools import run_test_if_lupa

pytestmark = [pytest.mark.fake]


class FakeClock:
    """The real clock plus a manually advanced offset, so idle time passes instantly in a test."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self._real_time = time.time
        self.offset = 0.0
        monkeypatch.setattr(time, "time", self.now)

    def now(self) -> float:
        return self._real_time() + self.offset

    def advance(self, seconds: float) -> None:
        self.offset += seconds


@pytest.fixture
def clock(monkeypatch: pytest.MonkeyPatch) -> FakeClock:
    return FakeClock(monkeypatch)


@pytest.fixture
def always_increment(monkeypatch: pytest.MonkeyPatch) -> None:
    """Make every LFU increment win its dice roll, so frequency expectations are exact."""
    monkeypatch.setattr(random, "random", lambda: 0.0)


def make_client(policy: bytes | None = None) -> fakeredis.FakeRedis:
    config = {} if policy is None else {b"maxmemory-policy": policy}
    return fakeredis.FakeRedis(server=fakeredis.FakeServer(version=(8,), config=config))


@pytest.fixture
def lru_client() -> fakeredis.FakeRedis:
    return make_client()


@pytest.fixture
def lfu_client() -> fakeredis.FakeRedis:
    return make_client(b"allkeys-lfu")


def _idletime(r: fakeredis.FakeRedis, key: str) -> int | None:
    return r.object("idletime", key)


def _freq(r: fakeredis.FakeRedis, key: str) -> int | None:
    return r.object("freq", key)


def test_reads_count_as_accesses(lru_client: fakeredis.FakeRedis, clock: FakeClock) -> None:
    lru_client.set("k", "v")
    clock.advance(10)
    assert _idletime(lru_client, "k") == 10
    assert lru_client.get("k") == b"v"
    assert _idletime(lru_client, "k") == 0
    clock.advance(5)
    assert lru_client.mget("k") == [b"v"]
    assert _idletime(lru_client, "k") == 0


def test_introspection_is_diagnostic_only(lru_client: fakeredis.FakeRedis, clock: FakeClock) -> None:
    lru_client.set("k", "v")
    clock.advance(10)
    assert _idletime(lru_client, "k") == 10
    # Asking for the idle time must not itself count as an access.
    assert _idletime(lru_client, "k") == 10


def test_scan_does_not_count_as_access(lru_client: fakeredis.FakeRedis, clock: FakeClock) -> None:
    lru_client.set("k", "v")
    clock.advance(10)
    cursor, keys = lru_client.scan()
    assert cursor == 0 and keys == [b"k"]
    assert _idletime(lru_client, "k") == 10


@run_test_if_lupa
def test_script_read_counts_as_access(lru_client: fakeredis.FakeRedis, clock: FakeClock) -> None:
    lru_client.set("k", "v")
    clock.advance(10)
    assert lru_client.eval("return redis.call('GET', KEYS[1])", 1, "k") == b"v"
    assert _idletime(lru_client, "k") == 0


def test_which_steps_change_idle_time(lru_client: fakeredis.FakeRedis, clock: FakeClock) -> None:
    """Old and new data side by side: exactly the reads move the idle time, nothing else does."""
    lru_client.set("old", "v")
    clock.advance(100)
    lru_client.set("new", "v")
    assert (_idletime(lru_client, "old"), _idletime(lru_client, "new")) == (100, 0)
    # Introspection on both: no change.
    assert (_idletime(lru_client, "old"), _idletime(lru_client, "new")) == (100, 0)
    # A full scan over both: no change.
    assert sorted(lru_client.scan()[1]) == [b"new", b"old"]
    assert (_idletime(lru_client, "old"), _idletime(lru_client, "new")) == (100, 0)
    # Reading the old key resets only its own clock.
    assert lru_client.get("old") == b"v"
    assert (_idletime(lru_client, "old"), _idletime(lru_client, "new")) == (0, 0)
    clock.advance(7)
    assert (_idletime(lru_client, "old"), _idletime(lru_client, "new")) == (7, 7)
    # MGET resets only the keys it reads.
    assert lru_client.mget("new") == [b"v"]
    assert (_idletime(lru_client, "old"), _idletime(lru_client, "new")) == (7, 0)


def test_which_steps_change_frequency(
    lfu_client: fakeredis.FakeRedis, clock: FakeClock, always_increment: None
) -> None:
    """Old and new data side by side: exactly the reads bump the LFU counter, nothing else does."""
    lfu_client.set("old", "v")
    clock.advance(10)
    lfu_client.set("new", "v")
    assert (_freq(lfu_client, "old"), _freq(lfu_client, "new")) == (LFU_INIT_VAL, LFU_INIT_VAL)
    # Introspection on both: no change.
    assert (_freq(lfu_client, "old"), _freq(lfu_client, "new")) == (LFU_INIT_VAL, LFU_INIT_VAL)
    # A full scan over both: no change.
    assert sorted(lfu_client.scan()[1]) == [b"new", b"old"]
    assert (_freq(lfu_client, "old"), _freq(lfu_client, "new")) == (LFU_INIT_VAL, LFU_INIT_VAL)
    # Reads bump only the key read.
    assert lfu_client.get("old") == b"v"
    assert (_freq(lfu_client, "old"), _freq(lfu_client, "new")) == (LFU_INIT_VAL + 1, LFU_INIT_VAL)
    assert lfu_client.mget("new") == [b"v"]
    assert (_freq(lfu_client, "old"), _freq(lfu_client, "new")) == (LFU_INIT_VAL + 1, LFU_INIT_VAL + 1)


def test_lfu_counter_decays_while_idle(
    lfu_client: fakeredis.FakeRedis, clock: FakeClock, always_increment: None
) -> None:
    lfu_client.set("k", "v")
    lfu_client.get("k")
    assert _freq(lfu_client, "k") == LFU_INIT_VAL + 1
    # Two default lfu-decay-time periods (one minute each) pass untouched: the next access first decays
    # the counter by two, then increments it.
    clock.advance(120)
    lfu_client.get("k")
    assert _freq(lfu_client, "k") == LFU_INIT_VAL + 1 - 2 + 1


def test_expired_key_rebuilt_immediately_resets_idle_time(lru_client: fakeredis.FakeRedis, clock: FakeClock) -> None:
    lru_client.set("k", "v", px=1000)
    clock.advance(2)
    assert lru_client.exists("k") == 0
    lru_client.set("k", "v2")
    assert _idletime(lru_client, "k") == 0


def test_expired_key_rebuilt_immediately_resets_frequency(
    lfu_client: fakeredis.FakeRedis, clock: FakeClock, always_increment: None
) -> None:
    lfu_client.set("k", "v", px=1000)
    lfu_client.get("k")
    assert _freq(lfu_client, "k") == LFU_INIT_VAL + 1
    clock.advance(2)
    assert lfu_client.exists("k") == 0
    # The same name comes back right away, but as a new entity: nothing of the expired key's frequency survives.
    lfu_client.set("k", "v2")
    assert _freq(lfu_client, "k") == LFU_INIT_VAL


def test_rename_moves_frequency_to_the_new_name(lfu_client: fakeredis.FakeRedis, always_increment: None) -> None:
    lfu_client.set("a", "v")
    lfu_client.get("a")
    assert _freq(lfu_client, "a") == LFU_INIT_VAL + 1
    lfu_client.rename("a", "b")
    # RENAME itself looks the key up (one more increment, as in redis), and the counter moves with the value.
    assert _freq(lfu_client, "b") == LFU_INIT_VAL + 2
    assert _freq(lfu_client, "a") is None


def test_rename_counts_as_access_on_the_moved_key(lru_client: fakeredis.FakeRedis, clock: FakeClock) -> None:
    lru_client.set("a", "v")
    clock.advance(10)
    lru_client.rename("a", "b")
    # Like redis, RENAME looks the key up before moving it, so the moved value is freshly accessed.
    assert _idletime(lru_client, "b") == 0


def test_restore_starts_with_fresh_frequency(lfu_client: fakeredis.FakeRedis, always_increment: None) -> None:
    lfu_client.set("a", "v")
    lfu_client.get("a")
    lfu_client.get("a")
    assert _freq(lfu_client, "a") == LFU_INIT_VAL + 2
    payload = lfu_client.dump("a")
    assert payload is not None
    lfu_client.restore("b", 0, payload)
    assert _freq(lfu_client, "b") == LFU_INIT_VAL
    # REPLACE is delete + create: the restored key does not inherit the replaced key's counter either.
    lfu_client.restore("a", 0, payload, replace=True)
    assert _freq(lfu_client, "a") == LFU_INIT_VAL


def test_restore_resets_idle_time(lru_client: fakeredis.FakeRedis, clock: FakeClock) -> None:
    lru_client.set("a", "v")
    clock.advance(50)
    payload = lru_client.dump("a")
    assert payload is not None
    clock.advance(50)
    lru_client.restore("b", 0, payload)
    assert _idletime(lru_client, "b") == 0


def test_missing_key_has_no_stats(lru_client: fakeredis.FakeRedis, lfu_client: fakeredis.FakeRedis) -> None:
    assert _idletime(lru_client, "missing") is None
    assert _freq(lfu_client, "missing") is None


def test_maxmemory_policy_selects_the_tracked_stat() -> None:
    r = make_client()
    r.set("k", "v")
    # The default policy tracks idle time; the frequency counter is not available.
    assert _idletime(r, "k") == 0
    with pytest.raises(redis.exceptions.ResponseError, match="LFU maxmemory policy is not selected"):
        _freq(r, "k")
    # Switching the policy at runtime swaps which statistic OBJECT reports.
    r.config_set("maxmemory-policy", "allkeys-lfu")
    assert _freq(r, "k") == LFU_INIT_VAL
    with pytest.raises(redis.exceptions.ResponseError, match="idle time not tracked"):
        _idletime(r, "k")
