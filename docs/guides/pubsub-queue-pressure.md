# Pub/Sub queue pressure (test-only)

`FakeServer` can model a bounded outbound queue for Pub/Sub subscribers. The model is off by default and is never
configured from Redis commands: it exists for tests that need to exercise a monitoring or backpressure policy without
starting a real Redis server whose socket speed and byte accounting make the outcome timing-dependent.

## Enabling the model

The two budgets are independent:

- `command_ack_limit` counts queued command acknowledgements: `subscribe`, `unsubscribe`, `psubscribe`,
  `punsubscribe`, `ssubscribe`, `sunsubscribe` and `pong` replies.
- `business_message_limit` counts queued published payloads: `message`, `pmessage` and `smessage` replies.

```python
import fakeredis

server = fakeredis.FakeServer(
    pubsub_queue_pressure={
        "command_ack_limit": 8,
        "business_message_limit": 100,
    }
)
r = fakeredis.FakeRedis(server=server)
```

The same limits can be given as `FakeServer` keywords (`pubsub_ack_limit`, `pubsub_message_limit`, or a single
`pubsub_queue_limit` for both), or installed later:

```python
from fakeredis import PubSubQueuePressureModel

server.pubsub_queue_pressure = PubSubQueuePressureModel(command_ack_limit=8, business_message_limit=100)
server.configure_pubsub_queue_pressure(command_ack_limit=8, business_message_limit=100)
```

A limit of `None` or `0` leaves that budget unbounded. Passing no model at all keeps the normal unbounded fakeredis
behaviour.

## What a placeholder means

Each queue entry occupies one placeholder in its own budget. Reading the reply from the client releases its placeholder; reading acknowledgement replies therefore does not consume the message budget, and consuming messages does not
consume the acknowledgement budget.

When adding a reply would make a queue larger than its configured limit, that reply is dropped and only the offending
subscriber is terminated:

- the subscriber is removed from the channel, pattern and shard-channel registries;
- `PUBSUB NUMSUB`, `PUBSUB CHANNELS` and the shard introspection commands no longer report it;
- the client receives a connection error whose message contains `queue limit` on its next read;
- every other subscriber of the same channel keeps its subscription and queue.

This mirrors the observable part of Redis's pub/sub output-buffer limit: a slow subscriber is disconnected rather
than allowing an unbounded queue to grow, and its disconnect does not stop other subscribers.

## Publisher result

`PUBLISH` (and `SPUBLISH`) returns the number of clients to which the message was accepted, which is what the Redis
`PUBLISH` documentation describes. A subscriber already terminated by the model is gone from the registry and is not
counted. The reply that crosses a limit is dropped rather than counted. For two subscribers where one stops consuming:

```python
slow = r.pubsub()
fast = r.pubsub()
slow.subscribe("orders")
fast.subscribe("orders")
fast.get_message(timeout=0.2)  # consume the subscribe acknowledgement

# With business_message_limit=3, the first three publishes report 2 (both queues accepted them).
# The fourth overflows the slow subscriber, so it reports 1 from then on.
```

The healthy subscriber still receives every sequence value, including those sent after the slow subscriber was
terminated.

## Non-goals

This is not Redis `client-output-buffer-limit` emulation. It does not count bytes, does not implement hard/soft limits
with a timeout, and is not exposed through `CONFIG GET`/`CONFIG SET` or `CLIENT LIST`. Use it only in tests that need a
deterministic queue-capacity contract.
