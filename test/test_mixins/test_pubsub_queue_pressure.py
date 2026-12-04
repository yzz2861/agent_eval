import pytest
import redis

import fakeredis
from fakeredis import FakeServer, PubSubQueuePressureModel


def _next_message(pubsub: redis.client.PubSub) -> dict:
    message = pubsub.get_message(timeout=0.5)
    assert message is not None
    return message


@pytest.mark.fake_only
def test_message_pressure_terminates_only_the_lagging_subscriber():
    server = FakeServer(pubsub_queue_pressure=PubSubQueuePressureModel(business_message_limit=3))
    r = fakeredis.FakeRedis(server=server)
    slow = r.pubsub()
    healthy = r.pubsub()
    slow.subscribe("orders")
    healthy.subscribe("orders")

    assert _next_message(healthy)["type"] == "subscribe"

    receiver_counts = []
    for sequence in range(1, 7):
        count = r.publish("orders", sequence)
        message = _next_message(healthy)
        assert message["type"] == "message"
        assert message["data"] == str(sequence).encode()
        receiver_counts.append(count)

    # The first three messages fit the slow queue. The fourth overflows it, so from then on PUBLISH reports only the
    # healthy subscriber; that is exactly what the PUBLISH documentation counts (clients that receive the message).
    assert receiver_counts == [2, 2, 2, 1, 1, 1]
    assert r.pubsub_numsub("orders") == [(b"orders", 1)]

    with pytest.raises(redis.ConnectionError, match="queue limit"):
        slow.get_message(timeout=0.2)


@pytest.mark.fake_only
def test_acknowledgement_and_message_budgets_are_independent():
    server = FakeServer(pubsub_queue_pressure={"command_ack_limit": 2, "business_message_limit": 3})
    r = fakeredis.FakeRedis(server=server)
    slow = r.pubsub()
    healthy = r.pubsub()
    # The slow subscriber keeps both subscribe acknowledgements queued. They consume the acknowledgement budget only.
    slow.subscribe("orders", "other")
    healthy.subscribe("orders")
    assert _next_message(healthy)["type"] == "subscribe"

    for sequence in (1, 2, 3):
        assert r.publish("orders", sequence) == 2
        assert _next_message(healthy)["data"] == str(sequence).encode()
    # Two queued acknowledgements plus three queued messages must not have tripped a combined limit.
    assert slow.connection._sock.pubsub_pending_acks == 2
    assert slow.connection._sock.pubsub_pending_messages == 3

    assert r.publish("orders", 4) == 1
    assert _next_message(healthy)["data"] == b"4"
    with pytest.raises(redis.ConnectionError, match="queue limit"):
        slow.get_message(timeout=0.2)


@pytest.mark.fake_only
def test_subscription_acknowledgements_can_exhaust_their_own_budget():
    server = FakeServer(pubsub_queue_pressure={"ack": 2})
    r = fakeredis.FakeRedis(server=server)
    pubsub = r.pubsub()
    pubsub.subscribe("a", "b", "c")

    assert r.pubsub_numsub("a", "b", "c") == [(b"a", 0), (b"b", 0), (b"c", 0)]
    with pytest.raises(redis.ConnectionError, match="queue limit"):
        pubsub.get_message(timeout=0.2)


@pytest.mark.fake_only
def test_consuming_replies_releases_their_placeholders():
    server = FakeServer(pubsub_queue_pressure={"message": 2})
    r = fakeredis.FakeRedis(server=server)
    pubsub = r.pubsub()
    pubsub.subscribe("orders")
    assert _next_message(pubsub)["type"] == "subscribe"

    for sequence in range(1, 8):
        assert r.publish("orders", sequence) == 1
        message = _next_message(pubsub)
        assert message["data"] == str(sequence).encode()
        assert pubsub.connection._sock.pubsub_pending_messages == 0


@pytest.mark.fake_only
def test_no_model_keeps_unbounded_pubsub_queues():
    server = FakeServer()
    r = fakeredis.FakeRedis(server=server)
    pubsub = r.pubsub()
    pubsub.subscribe("orders")
    assert _next_message(pubsub)["type"] == "subscribe"
    for sequence in range(1, 20):
        assert r.publish("orders", sequence) == 1
    for sequence in range(1, 20):
        assert _next_message(pubsub)["data"] == str(sequence).encode()


@pytest.mark.fake_only
@pytest.mark.asyncio
async def test_async_message_pressure_terminates_the_lagging_subscriber():
    server = FakeServer(pubsub_queue_pressure={"message": 2})
    r = fakeredis.FakeAsyncRedis(server=server)
    slow = r.pubsub()
    healthy = r.pubsub()
    await slow.subscribe("orders")
    await healthy.subscribe("orders")
    assert (await healthy.get_message(timeout=0.5))["type"] == "subscribe"

    for sequence in range(1, 5):
        count = await r.publish("orders", sequence)
        message = await healthy.get_message(timeout=0.5)
        assert message["data"] == str(sequence).encode()
        assert (count == 2) if sequence <= 2 else (count == 1)

    with pytest.raises(redis.ConnectionError, match="queue limit"):
        await slow.get_message(timeout=0.2)
