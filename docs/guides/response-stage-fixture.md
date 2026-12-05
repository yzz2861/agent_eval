# Response-stage pipeline fixtures

`ResponseStageFixture` is a test-only controller for interleaving a pipelined Redis batch with test assertions. It
records the commands accepted by a fake connection and the replies produced for them, and can hold a connection at a
deterministic boundary:

- `StageBoundary.COMMAND`: after a complete command has been parsed, before it is dispatched.
- `StageBoundary.RESPONSE`: after the command has run and its reply has been decoded, but before the reply is put in
  the client response queue.
- `StageBoundary.DELIVERED`: after the reply has been placed in the fake socket's response queue, before the parser
  advances to the next command.

The fixture is available from `fakeredis.testing` and also exported as `fakeredis.ResponseStageFixture`.

## Synchronous client

Because a synchronous pipeline writes and processes its whole batch inside `pipeline.execute()`, run that call in a
worker thread when the fixture pauses inside the batch. The main test thread can then inspect the shared server and the
fixture's observations.

```python
import threading

import fakeredis
from fakeredis import ResponseStageFixture, StageBoundary

server = fakeredis.FakeServer()
stage = ResponseStageFixture(server)
client = fakeredis.FakeRedis(server=server, protocol=2, stage_fixture=stage)
reader = fakeredis.FakeRedis(server=server, protocol=2)

hold = stage.hold_at(StageBoundary.RESPONSE, command="set", occurrence=2)

result = {}
def run_pipeline() -> None:
    with client.pipeline(transaction=False) as pipe:
        pipe.set("queue:1", "one")
        pipe.set("queue:2", "two")
        result["value"] = pipe.execute()

worker = threading.Thread(target=run_pipeline, daemon=True)
worker.start()

assert hold.wait(timeout=5)
assert hold.record.command == "set"
assert stage.server_value(b"queue:2") == b"two"
assert reader.get("queue:2") == b"two"
assert any(r.command == "set" and r.delivered for r in stage.delivered_responses)

# Resume the parser and let the pipeline return its normal result.
hold.release()
worker.join(timeout=5)
assert result["value"] == [True, True]
```

To simulate a connection that disappears before the caller receives the batch result, call `hold.drop()` instead of
`hold.release()`. The blocked pipeline raises `redis.ConnectionError`, while state already committed on the shared
`FakeServer` remains readable by another client.

## Asynchronous client

The async path suspends the parser without blocking the event loop. Use `StagePause.wait_async()` and run the pipeline
as a task:

```python
import asyncio

import fakeredis
import redis
from fakeredis import ResponseStageFixture, StageBoundary

async def example() -> None:
    server = fakeredis.FakeServer()
    stage = ResponseStageFixture(server)
    client = fakeredis.FakeAsyncRedis(server=server, protocol=2, stage_fixture=stage)
    reader = fakeredis.FakeAsyncRedis(server=server, protocol=2)

    hold = stage.hold_at(StageBoundary.RESPONSE, command="exec")
    pipe = client.pipeline(transaction=True)
    pipe.set("queue:tx", "1")
    pipe.incr("queue:tx")
    task = asyncio.create_task(pipe.execute())

    assert await hold.wait_async(timeout=5)
    assert hold.record.reply == [b"OK", 2]
    assert await reader.get("queue:tx") == b"2"

    hold.drop()
    try:
        await asyncio.wait_for(task, timeout=5)
    except redis.ConnectionError:
        pass
    finally:
        await client.connection_pool.disconnect()
        await reader.connection_pool.disconnect()
```

For a transactional pipeline, all queued commands run when `EXEC` is processed. Pausing at the `EXEC` response boundary
therefore observes the committed transaction state even though the pipeline caller has not received the `EXEC` reply.

## Querying observed facts

- `stage.commands`: every `StageCommandRecord`, including command name, raw arguments, database, client id, transaction
  state and sequence.
- `stage.responses`: every `StageResponseRecord` with the raw reply object and whether it reached the response queue.
- `stage.delivered_responses`: only records whose reply was queued for the client.
- `stage.executed_commands`: command records whose command implementation completed.
- `stage.server_value(key, db=0)` and `stage.server_facts(db=0)`: raw facts from the shared in-memory server.
- `stage.snapshot()`: a combined copy of the observations and selected database values.

The fixture only affects connections wired to it through `stage_fixture=` or `ResponseStageFixture(server)`; another
client on the same `FakeServer` can continue reading committed state. Matchers can select a boundary by boundary type,
command name, global sequence index, or nth occurrence of a command.
