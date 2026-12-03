import pytest

from starlette.background import BackgroundTask, BackgroundTasks, BackgroundTaskTrigger
from starlette.responses import Response
from starlette.types import Receive, Scope, Send
from tests.types import TestClientFactory


def test_async_task(test_client_factory: TestClientFactory) -> None:
    TASK_COMPLETE = False

    async def async_task() -> None:
        nonlocal TASK_COMPLETE
        TASK_COMPLETE = True

    task = BackgroundTask(async_task)

    async def app(scope: Scope, receive: Receive, send: Send) -> None:
        response = Response("task initiated", media_type="text/plain", background=task)
        await response(scope, receive, send)

    client = test_client_factory(app)
    response = client.get("/")
    assert response.text == "task initiated"
    assert TASK_COMPLETE


def test_sync_task(test_client_factory: TestClientFactory) -> None:
    TASK_COMPLETE = False

    def sync_task() -> None:
        nonlocal TASK_COMPLETE
        TASK_COMPLETE = True

    task = BackgroundTask(sync_task)

    async def app(scope: Scope, receive: Receive, send: Send) -> None:
        response = Response("task initiated", media_type="text/plain", background=task)
        await response(scope, receive, send)

    client = test_client_factory(app)
    response = client.get("/")
    assert response.text == "task initiated"
    assert TASK_COMPLETE


def test_multiple_tasks(test_client_factory: TestClientFactory) -> None:
    TASK_COUNTER = 0

    def increment(amount: int) -> None:
        nonlocal TASK_COUNTER
        TASK_COUNTER += amount

    async def app(scope: Scope, receive: Receive, send: Send) -> None:
        tasks = BackgroundTasks()
        tasks.add_task(increment, amount=1)
        tasks.add_task(increment, amount=2)
        tasks.add_task(increment, amount=3)
        response = Response("tasks initiated", media_type="text/plain", background=tasks)
        await response(scope, receive, send)

    client = test_client_factory(app)
    response = client.get("/")
    assert response.text == "tasks initiated"
    assert TASK_COUNTER == 1 + 2 + 3


def test_multi_tasks_failure_avoids_next_execution(
    test_client_factory: TestClientFactory,
) -> None:
    TASK_COUNTER = 0

    def increment() -> None:
        nonlocal TASK_COUNTER
        TASK_COUNTER += 1
        if TASK_COUNTER == 1:  # pragma: no branch
            raise Exception("task failed")

    async def app(scope: Scope, receive: Receive, send: Send) -> None:
        tasks = BackgroundTasks()
        tasks.add_task(increment)
        tasks.add_task(increment)
        response = Response("tasks initiated", media_type="text/plain", background=tasks)
        await response(scope, receive, send)

    client = test_client_factory(app)
    with pytest.raises(Exception):
        client.get("/")
    assert TASK_COUNTER == 1


@pytest.mark.anyio
async def test_background_task_trigger_selects_outcome() -> None:
    events: list[str] = []

    async def complete_task() -> None:
        events.append("complete")

    async def disconnect_task() -> None:
        events.append("disconnect")

    async def error_task() -> None:
        events.append("error")

    tasks = BackgroundTasks(
        [
            BackgroundTask(complete_task, trigger="complete"),
            BackgroundTask(disconnect_task, trigger="disconnect"),
            BackgroundTask(error_task, trigger="error"),
        ]
    )

    await tasks(BackgroundTaskTrigger.COMPLETE)
    await tasks(BackgroundTaskTrigger.DISCONNECT)
    await tasks(BackgroundTaskTrigger.ERROR)

    assert events == ["complete", "disconnect", "error"]


@pytest.mark.anyio
async def test_background_task_default_trigger_keeps_legacy_outcomes() -> None:
    events: list[BackgroundTaskTrigger] = []

    async def task() -> None:
        events.append(BackgroundTaskTrigger.COMPLETE)

    background = BackgroundTask(task)
    await background(BackgroundTaskTrigger.COMPLETE)
    await background(BackgroundTaskTrigger.DISCONNECT)
    await background(BackgroundTaskTrigger.ERROR)

    assert events == [BackgroundTaskTrigger.COMPLETE, BackgroundTaskTrigger.COMPLETE]


@pytest.mark.anyio
async def test_background_task_accepts_trigger_collection_and_predicate() -> None:
    events: list[str] = []

    async def task() -> None:
        events.append("ran")

    collection_task = BackgroundTask(task, trigger={"disconnect", "error"})
    predicate_task = BackgroundTask(task, trigger=lambda outcome: outcome is BackgroundTaskTrigger.ERROR)

    await collection_task(BackgroundTaskTrigger.DISCONNECT)
    await collection_task(BackgroundTaskTrigger.COMPLETE)
    await predicate_task(BackgroundTaskTrigger.ERROR)

    assert events == ["ran", "ran"]


@pytest.mark.anyio
async def test_background_task_rejects_unknown_trigger() -> None:
    async def task() -> None:  # pragma: no cover - never executed
        pass

    with pytest.raises(ValueError, match="Unknown background task trigger"):
        BackgroundTask(task, trigger="not-an-outcome")


@pytest.mark.anyio
async def test_background_task_trigger_aliases() -> None:
    async def task() -> None:  # pragma: no cover - never executed
        pass

    assert BackgroundTask(task, trigger="body_complete").trigger is BackgroundTaskTrigger.COMPLETE
    assert BackgroundTask(task, trigger="client-disconnect").trigger is BackgroundTaskTrigger.DISCONNECT
    assert BackgroundTask(task, trigger="send-error").trigger is BackgroundTaskTrigger.ERROR


@pytest.mark.anyio
async def test_background_task_always_trigger_runs_for_every_outcome() -> None:
    events: list[str] = []

    async def task() -> None:
        events.append("ran")

    background = BackgroundTask(task, trigger="always")
    await background(BackgroundTaskTrigger.COMPLETE)
    await background(BackgroundTaskTrigger.DISCONNECT)
    await background(BackgroundTaskTrigger.ERROR)

    assert events == ["ran", "ran", "ran"]


@pytest.mark.anyio
async def test_background_tasks_group_trigger_applies_to_unconfigured_tasks() -> None:
    events: list[str] = []

    async def task() -> None:
        events.append("ran")

    tasks = BackgroundTasks([BackgroundTask(task)], trigger="error")

    await tasks(BackgroundTaskTrigger.ERROR)
    await tasks(BackgroundTaskTrigger.COMPLETE)

    assert events == ["ran"]
