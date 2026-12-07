"""Tests for CONFIG GET and CONFIG SET: the small set of parameters fakeredis models, each with real behavior."""

import pytest
import redis

import fakeredis
from fakeredis._typing import ClientType
from test.testtools import RESPONSE_ERRORS, raw_command

# Dragonfly models its own configuration and rejects `CONFIG SET notify-keyspace-events` altogether.
pytestmark = pytest.mark.unsupported_server_types("dragonfly")


def test_config_get_returns_defaults(r: ClientType):
    assert r.config_get("databases") == {"databases": "16"}
    assert r.config_get("notify-keyspace-events") == {"notify-keyspace-events": ""}


def test_config_get_reads_set_values(r: ClientType):
    r.config_set("notify-keyspace-events", "EA")
    try:
        assert r.config_get("notify-keyspace-events") == {"notify-keyspace-events": "EA"}
        assert r.config_get("notify-*") == {"notify-keyspace-events": "EA"}
    finally:
        r.config_set("notify-keyspace-events", "")


def test_config_get_unknown_parameter_matches_nothing(r: ClientType):
    # RESP2 gets an empty array, RESP3 an empty map.
    assert raw_command(r, "CONFIG GET", "fakeredis-no-such-param") in ([], {})


@pytest.mark.supported_server_versions(min_redis_ver="7")
def test_config_get_multiple_patterns(r: ClientType):
    res = raw_command(r, "CONFIG GET", "notify-*", "databases")
    # RESP2 gets a flat `[name, value, ...]` array, RESP3 a map.
    pairs = res if isinstance(res, dict) else dict(zip(res[::2], res[1::2]))
    assert pairs[b"notify-keyspace-events"] == b""
    assert pairs[b"databases"] == b"16"


def test_config_set_rejects_immutable_parameter(r: ClientType):
    with pytest.raises(RESPONSE_ERRORS, match="Unsupported CONFIG parameter"):
        r.config_set("databases", "32")


def test_config_set_rejects_unknown_parameter(r: ClientType):
    with pytest.raises(RESPONSE_ERRORS, match="Unsupported CONFIG parameter"):
        r.config_set("fakeredis-no-such-param", "1")


def test_config_set_validates_notify_keyspace_events(r: ClientType):
    with pytest.raises(RESPONSE_ERRORS, match="Invalid notify-keyspace-events"):
        r.config_set("notify-keyspace-events", "Q")


def test_config_set_validates_stream_node_max_entries(r: ClientType):
    with pytest.raises(RESPONSE_ERRORS, match="Invalid argument"):
        r.config_set("stream-node-max-entries", "not-a-number")
    with pytest.raises(RESPONSE_ERRORS, match="Invalid argument"):
        r.config_set("stream-node-max-entries", "-1")


@pytest.mark.supported_server_versions(min_redis_ver="7")
def test_config_set_batch_is_atomic(r: ClientType):
    r.config_set("notify-keyspace-events", "KEA")
    try:
        with pytest.raises(RESPONSE_ERRORS, match="Unsupported CONFIG parameter"):
            raw_command(r, "CONFIG SET", "notify-keyspace-events", "E", "databases", "32")
        # The bad pair rejected the whole batch: the first parameter kept its previous value.
        assert r.config_get("notify-keyspace-events") == {"notify-keyspace-events": "KEA"}
    finally:
        r.config_set("notify-keyspace-events", "")


@pytest.mark.fake_only
def test_select_bounded_by_databases_config():
    server = fakeredis.FakeServer(config={b"databases": b"2"})
    r = fakeredis.FakeRedis(server=server)
    assert r.config_get("databases") == {"databases": "2"}
    r.select(1)
    with pytest.raises(redis.ResponseError, match="DB index is out of range"):
        r.select(2)
    # `databases` is startup-only: CONFIG SET cannot raise the limit afterwards.
    with pytest.raises(redis.ResponseError, match="Unsupported CONFIG parameter"):
        r.config_set("databases", "5")
