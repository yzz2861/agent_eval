"""Acceptance tests for the offline business-partition keyspace view.

Everything here runs against fakeredis in-memory only. The module does not use the
repository conftest r / fake_server fixtures because those require a real Redis
server on localhost:6390 at session setup; this view is meant to be an offline
test view.

Run with pytest from the repository root:
    .venv/bin/python -m pytest test/test_partition_keyspace_view.py -v
Or directly with the runtime-only seed venv (no pytest installed):
    .venv/bin/python test/test_partition_keyspace_view.py
"""

from __future__ import annotations

import asyncio
import pathlib
import sys
import traceback

try:  # Full development environments provide pytest; the seed venv may not.
    import pytest
except ImportError:  # pragma: no cover - depends on the runner environment
    pytest = None

ROOT = pathlib.Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import fakeredis  # noqa: E402
from test.partition_monitor import (  # noqa: E402
    DEFAULT_SHARED_KEY,
    PARTITION_STRINGS,
    PARTITION_WINDS,
    OfflinePartitionView,
    parse_keyspace_channel,
)

SHARED_KEY = DEFAULT_SHARED_KEY
STRINGS_CHANNEL = b"__keyspace@0__:" + SHARED_KEY
WINDS_CHANNEL = b"__keyspace@1__:" + SHARED_KEY


def _mark_async(func):
    if pytest is not None:
        return pytest.mark.asyncio(func)
    return func


def _handshake(pubsub) -> None:
    message = pubsub.get_message(timeout=0.5)
    assert message is not None
    assert message["type"] in {"subscribe", "psubscribe"}


def _drain_pubsub(pubsub, timeout: float = 0.2) -> list[dict]:
    messages: list[dict] = []
    while True:
        message = pubsub.get_message(timeout=timeout)
        if message is None:
            break
        messages.append(message)
    return messages


def test_wildcard_subscription_reveals_which_db_publishes_same_key() -> None:
    """The investigative test: fakeredis channel names identify the publishing DB."""
    server = fakeredis.FakeServer()
    subscriber_db0 = fakeredis.FakeRedis(server=server, db=0)
    subscriber_db1 = fakeredis.FakeRedis(server=server, db=1)
    writer_db0 = fakeredis.FakeRedis(server=server, db=0)
    writer_db1 = fakeredis.FakeRedis(server=server, db=1)
    subscriber_db0.config_set("notify-keyspace-events", "KEA")

    wildcard = subscriber_db0.pubsub()
    wildcard.psubscribe("__keyspace@*__:*")
    exact_db0 = subscriber_db0.pubsub()
    exact_db1 = subscriber_db1.pubsub()
    exact_db0.subscribe(STRINGS_CHANNEL.decode())
    exact_db1.subscribe(WINDS_CHANNEL.decode())
    _handshake(wildcard)
    _handshake(exact_db0)
    _handshake(exact_db1)

    writer_db0.set(SHARED_KEY, b"value-in-db0")
    writer_db1.set(SHARED_KEY, b"value-in-db1")

    wildcard_messages = _drain_pubsub(wildcard)
    exact_db0_messages = _drain_pubsub(exact_db0)
    exact_db1_messages = _drain_pubsub(exact_db1)

    attributed: list[tuple[int, bytes, bytes]] = []
    for message in wildcard_messages:
        if message.get("type") == "pmessage" and message.get("data") == b"set":
            published_db, key = parse_keyspace_channel(message["channel"])
            attributed.append((published_db, key, message["channel"]))

    assert sorted((db, key) for db, key, _ in attributed) == [
        (0, SHARED_KEY),
        (1, SHARED_KEY),
    ]
    assert {channel for _, _, channel in attributed} == {STRINGS_CHANNEL, WINDS_CHANNEL}

    db0_events = [m for m in exact_db0_messages if m.get("type") == "message"]
    db1_events = [m for m in exact_db1_messages if m.get("type") == "message"]
    assert [m["channel"] for m in db0_events] == [STRINGS_CHANNEL]
    assert [m["data"] for m in db0_events] == [b"set"]
    assert [m["channel"] for m in db1_events] == [WINDS_CHANNEL]
    assert [m["data"] for m in db1_events] == [b"set"]

    assert writer_db0.get(SHARED_KEY) == b"value-in-db0"
    assert writer_db1.get(SHARED_KEY) == b"value-in-db1"

    wildcard.close()
    exact_db0.close()
    exact_db1.close()
    for client in (subscriber_db0, subscriber_db1, writer_db0, writer_db1):
        client.close()


def test_dual_db_same_key_two_subscribers_match_db_ledger_record_by_record() -> None:
    """Acceptance: mutate the same key in both DBs; each subscriber matches its DB."""
    payloads = [
        {PARTITION_STRINGS: b"strings-round-1", PARTITION_WINDS: b"winds-round-1"},
        {PARTITION_STRINGS: b"strings-round-2", PARTITION_WINDS: b"winds-round-2"},
        {PARTITION_STRINGS: b"strings-round-3", PARTITION_WINDS: b"winds-round-3"},
    ]

    with OfflinePartitionView([(PARTITION_STRINGS, 0), (PARTITION_WINDS, 1)]) as view:
        strings_writer = view.writer(PARTITION_STRINGS)
        winds_writer = view.writer(PARTITION_WINDS)

        with view.command_span("simultaneous-same-key-dual-db") as span:
            for payload in payloads:
                # Back-to-back changes to the same key name in the two logical DBs.
                strings_writer.set(SHARED_KEY, payload[PARTITION_STRINGS])
                winds_writer.set(SHARED_KEY, payload[PARTITION_WINDS])
            strings_writer.set(b"instrument:strings:ephemeral", b"keep")
            strings_writer.delete(b"instrument:strings:ephemeral")
            winds_writer.set(b"instrument:winds:ephemeral", b"drop")
            winds_writer.delete(b"instrument:winds:ephemeral")

        # The span records the event start cursor and every sequence the batch made.
        assert span.start_seq == 0
        assert span.end_seq == 10
        assert span.event_count == 10
        assert span.event_seqs == list(range(1, 11))
        assert {record.command_id for record in view.events} == {span.command_id}

        expected_event_name = {"set": b"set", "del": b"del"}
        for partition, expected_db, writer in (
            (PARTITION_STRINGS, 0, strings_writer),
            (PARTITION_WINDS, 1, winds_writer),
        ):
            records = view.records_for(partition)
            mutations = view.ledger.for_partition(partition)
            assert len(records) == len(mutations) == 5

            for record, mutation in zip(records, mutations, strict=True):
                assert record.partition == partition
                assert record.generation == 1
                assert record.db == expected_db
                assert record.key == mutation.key
                assert record.event == expected_event_name[mutation.command]
                assert record.channel == f"__keyspace@{expected_db}__:".encode("ascii") + mutation.key
                assert record.command_id == span.command_id

            shared_records = [record for record in records if record.key == SHARED_KEY]
            shared_mutations = [mutation for mutation in mutations if mutation.key == SHARED_KEY]
            assert len(shared_records) == 3
            assert [record.event for record in shared_records] == [b"set"] * 3
            assert [mutation.after_value for mutation in shared_mutations] == [
                payload[partition] for payload in payloads
            ]
            assert writer.get(SHARED_KEY) == payloads[-1][partition]

            ephemeral_key = f"instrument:{partition}:ephemeral".encode("ascii")
            ephemeral_mutations = [m for m in mutations if m.key == ephemeral_key]
            assert [m.command for m in ephemeral_mutations] == ["set", "del"]
            assert ephemeral_mutations[0].after_value in (b"keep", b"drop")
            assert ephemeral_mutations[1].after_value is None
            assert writer.get(ephemeral_key) is None

        # No event from the other logical DB ever reaches a partition inbox.
        assert all(record.db == 0 for record in view.records_for(PARTITION_STRINGS))
        assert all(record.db == 1 for record in view.records_for(PARTITION_WINDS))

        # The routing table answers who should be delivered to.
        assert view.routes_snapshot() == {PARTITION_STRINGS: 0, PARTITION_WINDS: 1}
        assert view.recipients(0, SHARED_KEY) == [PARTITION_STRINGS]
        assert view.recipients(1, SHARED_KEY) == [PARTITION_WINDS]

        # Same key name, distinct publishing DB channels, distinct DB contents.
        strings_channels = {
            record.channel for record in view.records_for(PARTITION_STRINGS) if record.key == SHARED_KEY
        }
        winds_channels = {record.channel for record in view.records_for(PARTITION_WINDS) if record.key == SHARED_KEY}
        assert strings_channels == {STRINGS_CHANNEL}
        assert winds_channels == {WINDS_CHANNEL}
        assert strings_writer.get(SHARED_KEY) != winds_writer.get(SHARED_KEY)


def test_command_span_records_event_start_checkpoint() -> None:
    """The cursor before a command batch is the recorded event start point."""
    with OfflinePartitionView([(PARTITION_STRINGS, 0)]) as view:
        writer = view.writer(PARTITION_STRINGS)

        writer.set(b"cursor:key", b"before")
        view.drain()
        assert view.checkpoint() == 1
        assert [record.seq for record in view.events] == [1]

        start = view.checkpoint()
        with view.command_span("second-batch") as span:
            writer.set(b"cursor:key", b"after-one")
            writer.set(b"cursor:other", b"after-two")

        assert span.start_seq == start == 1
        assert span.end_seq == 3
        assert span.event_seqs == [2, 3]
        new_events = view.events_since(start)
        assert [record.key for record in new_events] == [b"cursor:key", b"cursor:other"]
        assert all(record.seq > start for record in new_events)
        assert view.events_since(0) == view.events
        assert len(view.command_log) == 1
        assert view.command_log[0].label == "second-batch"


def test_reconfigure_retains_old_queue_and_reroutes_delivery() -> None:
    """After config adjustment the old queue survives; new events use new routing."""
    with OfflinePartitionView([(PARTITION_STRINGS, 0), (PARTITION_WINDS, 1)]) as view:
        strings_writer = view.writer(PARTITION_STRINGS)
        winds_writer = view.writer(PARTITION_WINDS)
        strings_writer.set(SHARED_KEY, b"old-strings-on-db0")
        winds_writer.set(SHARED_KEY, b"old-winds-on-db1")
        view.drain()

        old_strings_inbox = view.inbox(PARTITION_STRINGS)
        old_winds_inbox = view.inbox(PARTITION_WINDS)
        assert old_strings_inbox.qsize() == 1
        assert old_winds_inbox.qsize() == 1

        # Adjust the partition -> logical DB configuration (swap the two DBs).
        result = view.reconfigure({PARTITION_STRINGS: 1, PARTITION_WINDS: 0})
        assert (result.previous_generation, result.generation) == (1, 2)

        # The old queues are retained, identical objects, with old attribution.
        assert result.retained_queues[PARTITION_STRINGS] is old_strings_inbox
        assert view.legacy_queues[1][PARTITION_WINDS] is old_winds_inbox
        assert [(r.db, r.key, r.event) for r in old_strings_inbox.records] == [(0, SHARED_KEY, b"set")]
        assert [(r.db, r.key, r.event) for r in old_winds_inbox.records] == [(1, SHARED_KEY, b"set")]

        # The old pending queue is still consumable after the adjustment.
        drained_old = old_strings_inbox.take_all()
        assert len(drained_old) == 1
        assert drained_old[0].partition == PARTITION_STRINGS
        assert old_strings_inbox.qsize() == 0
        assert len(old_strings_inbox.records) == 1

        # New routing says who should receive events from each DB now.
        assert view.routes_snapshot() == {PARTITION_STRINGS: 1, PARTITION_WINDS: 0}
        assert view.recipients(0) == [PARTITION_WINDS]
        assert view.recipients(1) == [PARTITION_STRINGS]

        new_strings_writer = view.writer(PARTITION_STRINGS)
        new_winds_writer = view.writer(PARTITION_WINDS)
        assert new_strings_writer.db == 1
        assert new_winds_writer.db == 0

        new_strings_writer.set(SHARED_KEY, b"new-strings-on-db1")
        new_winds_writer.set(SHARED_KEY, b"new-winds-on-db0")
        view.drain()

        new_strings = view.records_for(PARTITION_STRINGS)
        new_winds = view.records_for(PARTITION_WINDS)
        assert [(r.generation, r.db, r.channel) for r in new_strings] == [(2, 1, b"__keyspace@1__:" + SHARED_KEY)]
        assert [(r.generation, r.db, r.channel) for r in new_winds] == [(2, 0, b"__keyspace@0__:" + SHARED_KEY)]
        assert new_strings_writer.get(SHARED_KEY) == b"new-strings-on-db1"
        assert new_winds_writer.get(SHARED_KEY) == b"new-winds-on-db0"

        # The append-only DB ledger keeps the old generation values for the record.
        old_strings_mutations = [m for m in view.ledger.for_partition(PARTITION_STRINGS) if m.generation == 1]
        assert [m.after_value for m in old_strings_mutations] == [b"old-strings-on-db0"]


@_mark_async
async def test_async_path_dual_db_same_key_streams_match() -> None:
    """The async fakeredis path gives the same DB-scoped attribution."""
    server = fakeredis.FakeServer()
    subscriber_db0 = fakeredis.FakeAsyncRedis(server=server, db=0)
    subscriber_db1 = fakeredis.FakeAsyncRedis(server=server, db=1)
    writer_db0 = fakeredis.FakeAsyncRedis(server=server, db=0)
    writer_db1 = fakeredis.FakeAsyncRedis(server=server, db=1)
    await subscriber_db0.config_set("notify-keyspace-events", "KEA")

    pubsub_db0 = subscriber_db0.pubsub()
    pubsub_db1 = subscriber_db1.pubsub()
    await pubsub_db0.subscribe(STRINGS_CHANNEL.decode())
    await pubsub_db1.subscribe(WINDS_CHANNEL.decode())
    await asyncio.sleep(0.05)
    handshake0 = await pubsub_db0.get_message(timeout=0.5)
    handshake1 = await pubsub_db1.get_message(timeout=0.5)
    assert handshake0["type"] == "subscribe"
    assert handshake1["type"] == "subscribe"

    await writer_db0.set(SHARED_KEY, b"async-db0-1")
    await writer_db1.set(SHARED_KEY, b"async-db1-1")
    await writer_db0.set(SHARED_KEY, b"async-db0-2")
    await writer_db1.set(SHARED_KEY, b"async-db1-2")
    await asyncio.sleep(0.05)

    async def drain(pubsub):
        rows: list[tuple[bytes, bytes]] = []
        while True:
            message = await pubsub.get_message(timeout=0.2)
            if message is None:
                break
            if message.get("type") == "message":
                rows.append((message["channel"], message["data"]))
        return rows

    rows_db0 = await drain(pubsub_db0)
    rows_db1 = await drain(pubsub_db1)
    assert rows_db0 == [(STRINGS_CHANNEL, b"set"), (STRINGS_CHANNEL, b"set")]
    assert rows_db1 == [(WINDS_CHANNEL, b"set"), (WINDS_CHANNEL, b"set")]
    assert await writer_db0.get(SHARED_KEY) == b"async-db0-2"
    assert await writer_db1.get(SHARED_KEY) == b"async-db1-2"

    await subscriber_db0.aclose()
    await subscriber_db1.aclose()
    await writer_db0.aclose()
    await writer_db1.aclose()


def _run_standalone() -> int:
    """Run every test_* callable without pytest (used by the runtime-only seed venv)."""
    failures: list[str] = []
    total = 0
    for name in sorted(globals()):
        if not name.startswith("test_"):
            continue
        func = globals()[name]
        if not callable(func):
            continue
        total += 1
        try:
            result = func()
            if asyncio.iscoroutine(result):
                asyncio.run(result)
            print(f"PASS {name}")
        except Exception:  # noqa: BLE001 - standalone runner reports all failures
            failures.append(name)
            print(f"FAIL {name}")
            print(traceback.format_exc())
    print()
    print(f"{total - len(failures)}/{total} test(s) passed")
    if failures:
        print("FAILED:", ", ".join(failures))
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(_run_standalone())
