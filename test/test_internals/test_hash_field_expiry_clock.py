"""Hash-field and key expiry on the database's logical clock.

The fake server advances one clock for every command. These tests move that clock directly, so they assert the reply
each connection gets after the command commits rather than waiting for wall time.
"""

from dataclasses import dataclass

import pytest

import fakeredis
from test import testtools

pytestmark = [pytest.mark.fake]

T0 = 1_600_000_000.0


@dataclass
class LogicalClock:
    server: fakeredis.FakeServer
    db_index: int = 0

    @property
    def now(self) -> float:
        return self.server.dbs[self.db_index].time

    def set(self, seconds: float) -> None:
        self.server.dbs[self.db_index].time = seconds

    def advance(self, seconds: float) -> None:
        self.set(self.now + seconds)


@pytest.fixture
def venue_clock(mocker):
    """A shared fake clock plus two connections that only see committed command results."""
    server = fakeredis.FakeServer(version=(8,))
    clock = LogicalClock(server)
    clock.set(T0)
    mocker.patch("time.time", side_effect=lambda: clock.now)
    writer = fakeredis.FakeRedis(server=server, db=0)
    reader = fakeredis.FakeRedis(server=server, db=0)
    yield clock, writer, reader
    writer.close()
    reader.close()


def _set_three_kinds(writer: fakeredis.FakeRedis, key: bytes | str) -> None:
    """A hash with a stable field, a field expiring before the key, and a field outliving the key."""
    writer.hset(key, mapping={"stable": "stable", "field_first": "field", "key_first": "key"})
    testtools.raw_command(writer, "HPEXPIRE", key, 10, "FIELDS", 1, "field_first")
    testtools.raw_command(writer, "HPEXPIRE", key, 1000, "FIELDS", 1, "key_first")
    testtools.raw_command(writer, "PEXPIRE", key, 50)


def test_hgetall_and_hpttl_follow_the_logical_clock(venue_clock):
    clock, writer, reader = venue_clock
    _set_three_kinds(writer, "venue:sensors")

    assert reader.hgetall("venue:sensors") == {
        b"stable": b"stable",
        b"field_first": b"field",
        b"key_first": b"key",
    }
    assert reader.httl("venue:sensors", "stable", "field_first", "key_first") == [-1, 0, 1]
    assert reader.hpttl("venue:sensors", "stable", "field_first", "key_first") == [-1, 10, 1000]
    assert reader.pttl("venue:sensors") == 50

    clock.advance(0.020)
    assert reader.hgetall("venue:sensors") == {b"stable": b"stable", b"key_first": b"key"}
    assert reader.httl("venue:sensors", "stable", "field_first", "key_first") == [-1, -2, 0]
    assert reader.hpttl("venue:sensors", "stable", "field_first", "key_first") == [-1, -2, 980]
    assert reader.pttl("venue:sensors") == 30


def test_key_persist_leaves_field_expiries_in_force(venue_clock):
    clock, writer, reader = venue_clock
    _set_three_kinds(writer, "venue:sensors")

    clock.advance(0.020)
    assert reader.persist("venue:sensors") == 1
    assert reader.pttl("venue:sensors") == -1
    assert reader.hpttl("venue:sensors", "stable", "field_first", "key_first") == [-1, -2, 980]

    clock.advance(0.040)
    assert reader.hgetall("venue:sensors") == {b"stable": b"stable", b"key_first": b"key"}
    assert reader.pttl("venue:sensors") == -1

    clock.advance(1.040)
    assert reader.hgetall("venue:sensors") == {b"stable": b"stable"}
    assert reader.hpttl("venue:sensors", "key_first") == [-2]
    assert reader.exists("venue:sensors") == 1


def test_transaction_extends_remaining_fields_before_reading(venue_clock):
    clock, writer, reader = venue_clock
    _set_three_kinds(writer, "venue:sensors")

    clock.advance(0.020)
    assert writer.execute_command("MULTI") == b"OK"
    assert writer.execute_command("HPEXPIRE", "venue:sensors", 200, "FIELDS", 2, "stable", "key_first") == b"QUEUED"
    assert writer.execute_command("HGETALL", "venue:sensors") == b"QUEUED"

    result = writer.execute_command("EXEC")
    assert result[0] == [1, 1]
    assert result[1] == {b"stable": b"stable", b"key_first": b"key"}
    assert reader.hpttl("venue:sensors", "stable", "key_first") == [200, 200]


def test_recreating_a_parent_expired_key_does_not_restore_old_field_expiry(venue_clock):
    clock, writer, reader = venue_clock
    _set_three_kinds(writer, "venue:sensors")

    clock.advance(0.060)
    assert reader.hgetall("venue:sensors") == {}
    assert reader.exists("venue:sensors") == 0
    assert reader.dbsize() == 0
    assert reader.hpttl("venue:sensors", "stable", "field_first", "key_first") == [-2, -2, -2]
    assert reader.pttl("venue:sensors") == -2

    writer.hset("venue:sensors", mapping={"stable": "stable-2", "field_first": "field-2", "key_first": "key-2"})
    assert reader.hgetall("venue:sensors") == {
        b"stable": b"stable-2",
        b"field_first": b"field-2",
        b"key_first": b"key-2",
    }
    assert reader.hpttl("venue:sensors", "stable", "field_first", "key_first") == [-1, -1, -1]
    assert reader.pttl("venue:sensors") == -1

    clock.advance(1.0)
    assert reader.hgetall("venue:sensors") == {
        b"stable": b"stable-2",
        b"field_first": b"field-2",
        b"key_first": b"key-2",
    }


def test_last_field_expiry_removes_the_key(venue_clock):
    clock, writer, reader = venue_clock
    writer.hset("venue:sensors", mapping={"a": "1", "b": "2"})
    testtools.raw_command(writer, "HPEXPIRE", "venue:sensors", 10, "FIELDS", 2, "a", "b")

    clock.advance(0.020)
    assert reader.hgetall("venue:sensors") == {}
    assert reader.exists("venue:sensors") == 0
    assert reader.dbsize() == 0
    assert reader.keys() == []

    writer.hset("venue:sensors", "c", "3")
    assert reader.hgetall("venue:sensors") == {b"c": b"3"}
