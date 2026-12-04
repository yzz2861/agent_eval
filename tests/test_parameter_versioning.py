from __future__ import annotations

import logging
from contextlib import AsyncExitStack
from datetime import timedelta
from decimal import Decimal
from typing import Any

import anyio
import pytest

from apscheduler import (
    AdaptationRule,
    AdapterNotInstalledError,
    AdapterRegistry,
    AsyncScheduler,
    Job,
    JobOutcome,
    ParameterAdaptationError,
    ParameterAdaptationFailed,
    ParameterAdapter,
    Scheduler,
    Task,
    TaskParameterVersioning,
    UnsupportedParameterVersionError,
    VersionedWorker,
    VersioningDeclarationError,
    function_adapter,
    get_job_parameter_version,
    poll_workers_concurrently,
    with_job_parameter_version,
)
from apscheduler import (
    task as apscheduler_task,
)
from apscheduler._decorators import get_task_params
from apscheduler.datastores.memory import MemoryDataStore
from apscheduler.eventbrokers.local import LocalEventBroker

pytestmark = pytest.mark.anyio

TASK_ID = "train_clearing"
ADAPTER_NAME = "yuan-to-cents"
PARAM_V1 = 1
PARAM_V2 = 2


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"


def yuan_to_cents(yuan: Any) -> int:
    return int((Decimal(str(yuan)) * 100).to_integral_value())


class YuanToCentsAdapter(ParameterAdapter):
    name = ADAPTER_NAME
    source_version = PARAM_V1
    target_version = PARAM_V2

    def adapt(
        self,
        args: tuple[Any, ...],
        kwargs: dict[str, Any],
    ) -> tuple[tuple[Any, ...], dict[str, Any]]:
        new_kwargs = dict(kwargs)
        new_args = tuple(args)
        if "amount_yuan" in new_kwargs:
            new_kwargs["amount_cents"] = yuan_to_cents(new_kwargs.pop("amount_yuan"))
        elif len(new_args) >= 2:
            new_args = (new_args[0], yuan_to_cents(new_args[1]), *new_args[2:])
        return new_args, new_kwargs


def v1_handler(train_id: str, amount_yuan: float) -> dict[str, Any]:
    return {"train_id": train_id, "yuan": round(float(amount_yuan), 2)}


def v2_handler(train_id: str, amount_cents: int) -> dict[str, Any]:
    assert isinstance(amount_cents, int) and not isinstance(amount_cents, bool)
    return {"train_id": train_id, "cents": amount_cents}


def legacy_job(train_id: str = "G1", amount: float = 128.5, **metadata: Any) -> Job:
    job_metadata: dict[str, Any] = {"param_version": PARAM_V1}
    job_metadata.update(metadata)
    return Job(
        task_id=TASK_ID,
        args=(train_id, amount),
        kwargs={},
        executor="threadpool",
        metadata=job_metadata,
        result_expiration_time=timedelta(minutes=15),
    )


def kwarg_legacy_job(train_id: str = "G4", amount_yuan: float = 99.99) -> Job:
    return Job(
        task_id=TASK_ID,
        args=(),
        kwargs={"train_id": train_id, "amount_yuan": amount_yuan},
        executor="threadpool",
        metadata={"param_version": PARAM_V1},
        result_expiration_time=timedelta(minutes=15),
    )


def versioning_metadata() -> dict[str, Any]:
    return TaskParameterVersioning(
        current_version=PARAM_V2,
        adaptations=[
            AdaptationRule(
                source_version=PARAM_V1,
                target_version=PARAM_V2,
                adapter=ADAPTER_NAME,
            )
        ],
    ).to_metadata()


async def started_store_broker() -> tuple[
    MemoryDataStore, LocalEventBroker, AsyncExitStack
]:
    stack = AsyncExitStack()
    await stack.__aenter__()
    broker = LocalEventBroker()
    store = MemoryDataStore()
    logger = logging.getLogger("test-parameter-versioning")
    await broker.start(stack, logger)
    await store.start(stack, broker, logger)
    return store, broker, stack


async def add_versioned_task(store: MemoryDataStore) -> Task:
    task = Task(
        id=TASK_ID,
        func=None,
        job_executor="threadpool",
        metadata=versioning_metadata(),
    )
    await store.add_task(task)
    return task


def test_declaration_metadata_roundtrip() -> None:
    declaration = TaskParameterVersioning(
        current_version=2,
        adaptations=[
            {"source_version": 1, "target_version": 2, "adapter": "adapter-a"}
        ],
    )
    metadata = declaration.to_metadata()
    assert metadata["apscheduler.parameter_versioning"] == {
        "current_version": 2,
        "adaptations": [
            {"source_version": 1, "target_version": 2, "adapter": "adapter-a"}
        ],
    }
    restored = TaskParameterVersioning.from_metadata(metadata)
    assert restored == declaration
    assert TaskParameterVersioning.from_metadata({}) is None
    assert TaskParameterVersioning.from_metadata({"unrelated": 1}) is None

    with pytest.raises(VersioningDeclarationError):
        TaskParameterVersioning.from_metadata(
            {"apscheduler.parameter_versioning": {"current_version": "not-an-int"}}
        )

    assert declaration.rule_to_current(1).adapter == "adapter-a"
    assert declaration.rule_for(1, 3) is None


def test_job_version_markers() -> None:
    job = legacy_job()
    assert get_job_parameter_version(job) == PARAM_V1

    evolved = with_job_parameter_version(job, PARAM_V2)
    assert get_job_parameter_version(evolved) == PARAM_V2
    assert get_job_parameter_version(job) == PARAM_V1

    aliased = Job(
        task_id=TASK_ID,
        args=(),
        kwargs={},
        executor="threadpool",
        metadata={"version": "3"},
    )
    assert get_job_parameter_version(aliased) == 3


def test_adapter_registry_conversion_and_validation() -> None:
    registry = AdapterRegistry()
    registry.register(YuanToCentsAdapter())
    assert registry.is_installed(ADAPTER_NAME)
    assert registry.names() == [ADAPTER_NAME]

    rule = AdaptationRule(source_version=1, target_version=2, adapter=ADAPTER_NAME)
    adapted = registry.adapt(rule, ("G1", 1.5), {})
    assert adapted.args == ("G1", 150)
    assert adapted.target_version == 2

    with pytest.raises(AdapterNotInstalledError):
        registry.adapt(
            AdaptationRule(
                source_version=1,
                target_version=2,
                adapter="missing-adapter",
            ),
            (),
            {},
        )

    with pytest.raises(VersioningDeclarationError):
        registry.adapt(
            AdaptationRule(source_version=2, target_version=3, adapter=ADAPTER_NAME),
            (),
            {},
        )


async def test_legacy_worker_processes_old_format_directly() -> None:
    store, broker, stack = await started_store_broker()
    try:
        await add_versioned_task(store)
        worker = VersionedWorker(
            identity="worker-legacy-v1",
            data_store=store,
            handlers={TASK_ID: v1_handler},
            native_versions={TASK_ID: PARAM_V1},
            event_broker=broker,
        )
        await store.add_job(legacy_job("G1", 128.5))

        records = await worker.poll_once()

        assert len(records) == 1
        record = records[0]
        assert record.outcome == "success"
        assert record.adapted is False
        assert record.adapter_name is None
        assert record.worker_id == "worker-legacy-v1"
        assert record.return_value == {"train_id": "G1", "yuan": 128.5}
        assert await store.get_jobs() == []
        assert (await store.get_task(TASK_ID)).running_jobs == 0
    finally:
        await stack.aclose()


async def test_new_worker_without_adapter_records_failure_separately() -> None:
    store, broker, stack = await started_store_broker()
    try:
        await add_versioned_task(store)
        events: list[ParameterAdaptationFailed] = []
        event_seen = anyio.Event()

        async def on_failed(event: ParameterAdaptationFailed) -> None:
            events.append(event)
            event_seen.set()

        broker.subscribe(on_failed, {ParameterAdaptationFailed})
        worker = VersionedWorker(
            identity="worker-new-v2-no-adapter",
            data_store=store,
            handlers={TASK_ID: v2_handler},
            native_versions={TASK_ID: PARAM_V2},
            event_broker=broker,
        )
        job = legacy_job("G2", 50.0)
        await store.add_job(job)

        records = await worker.poll_once()

        assert len(records) == 1
        record = records[0]
        assert record.outcome == "adaptation_failed"
        assert record.adapter_name == ADAPTER_NAME
        assert record.worker_id == "worker-new-v2-no-adapter"

        assert len(worker.failures) == 1
        failure = worker.failures.records[0]
        assert failure.stage == "adapter_missing"
        assert failure.adapter_name == ADAPTER_NAME
        assert failure.task_id == TASK_ID
        assert failure.job_id == job.id
        assert failure.error_type.endswith("AdapterNotInstalledError")

        with anyio.move_on_after(2.0):
            await event_seen.wait()
        assert len(events) == 1
        assert events[0].job_id == job.id
        assert events[0].stage == "adapter_missing"

        assert record.job_result is not None
        assert record.job_result.outcome is JobOutcome.error
        assert isinstance(record.job_result.exception, AdapterNotInstalledError)
        assert await store.get_jobs() == []
    finally:
        await stack.aclose()


async def test_prepared_new_worker_converts_old_payloads() -> None:
    store, broker, stack = await started_store_broker()
    try:
        await add_versioned_task(store)
        registry = AdapterRegistry()
        registry.register(YuanToCentsAdapter())
        worker = VersionedWorker(
            identity="worker-new-v2-adapter",
            data_store=store,
            handlers={TASK_ID: v2_handler},
            native_versions={TASK_ID: PARAM_V2},
            adapters=registry,
            event_broker=broker,
        )

        await store.add_job(legacy_job("G3", 99.99))
        positional_records = await worker.poll_once()
        assert positional_records[0].outcome == "success"
        assert positional_records[0].adapted is True
        assert positional_records[0].adapter_name == ADAPTER_NAME
        assert positional_records[0].execution_version == PARAM_V2
        assert positional_records[0].return_value == {
            "train_id": "G3",
            "cents": 9999,
        }

        await store.add_job(kwarg_legacy_job("G4", 19.9))
        kwarg_records = await worker.poll_once()
        assert kwarg_records[0].outcome == "success"
        assert kwarg_records[0].return_value == {"train_id": "G4", "cents": 1990}
        assert len(worker.failures) == 0
    finally:
        await stack.aclose()


async def test_missing_version_relation_is_recorded() -> None:
    store, broker, stack = await started_store_broker()
    try:
        await add_versioned_task(store)

        def forbidden_handler(*args: Any, **kwargs: Any) -> Any:
            raise AssertionError(
                "handler must not be called for an unsupported version"
            )

        worker = VersionedWorker(
            identity="worker-new-v3",
            data_store=store,
            handlers={TASK_ID: forbidden_handler},
            native_versions={TASK_ID: 3},
            event_broker=broker,
        )
        await store.add_job(legacy_job("G5", 1.0))

        records = await worker.poll_once()
        record = records[0]
        assert record.outcome == "adaptation_failed"
        assert len(worker.failures) == 1
        failure = worker.failures.records[0]
        assert failure.stage == "version_resolution"
        assert failure.source_version == 1
        assert failure.target_version == 3
        assert failure.error_type.endswith("UnsupportedParameterVersionError")
        assert isinstance(record.job_result.exception, UnsupportedParameterVersionError)
    finally:
        await stack.aclose()


async def test_adapter_exception_is_recorded_separately() -> None:
    store, broker, stack = await started_store_broker()
    try:
        await add_versioned_task(store)
        registry = AdapterRegistry()

        def bad_convert(
            args: tuple[Any, ...], kwargs: dict[str, Any]
        ) -> tuple[tuple[Any, ...], dict[str, Any]]:
            raise ValueError("conversion blew up")

        registry.register(
            function_adapter(ADAPTER_NAME, PARAM_V1, PARAM_V2, bad_convert)
        )
        worker = VersionedWorker(
            identity="worker-new-broken-adapter",
            data_store=store,
            handlers={TASK_ID: v2_handler},
            native_versions={TASK_ID: PARAM_V2},
            adapters=registry,
            event_broker=broker,
        )
        await store.add_job(legacy_job("G6", 1.0))

        records = await worker.poll_once()
        record = records[0]
        assert record.outcome == "adaptation_failed"
        assert worker.failures.records[0].stage == "adapter_execution"
        assert isinstance(record.job_result.exception, ParameterAdaptationError)
    finally:
        await stack.aclose()


async def test_two_workers_compete_for_one_old_job() -> None:
    store, broker, stack = await started_store_broker()
    try:
        await add_versioned_task(store)
        legacy = VersionedWorker(
            identity="worker-legacy-v1",
            data_store=store,
            handlers={TASK_ID: v1_handler},
            native_versions={TASK_ID: PARAM_V1},
            event_broker=broker,
        )
        registry = AdapterRegistry()
        registry.register(YuanToCentsAdapter())
        new = VersionedWorker(
            identity="worker-new-v2",
            data_store=store,
            handlers={TASK_ID: v2_handler},
            native_versions={TASK_ID: PARAM_V2},
            adapters=registry,
            event_broker=broker,
        )

        # The data store claim protocol excludes the second claimant.
        job = legacy_job("G-RACE", 10.0)
        await store.add_job(job)
        first_claim = await store.acquire_jobs("worker-legacy-v1", timedelta(30), 1)
        assert len(first_claim) == 1
        assert await store.acquire_jobs("worker-new-v2", timedelta(30), 1) == []
        identity_record = await legacy.process_job(first_claim[0])
        assert identity_record.outcome == "success"
        assert identity_record.worker_id == "worker-legacy-v1"

        # Concurrent polling over fresh jobs always yields exactly one processing
        # record per job, and either capability path may win.
        winners: set[str] = set()
        for round_index in range(8):
            await store.add_job(legacy_job(f"G-R{round_index}", 10 + round_index))
            outcomes = await poll_workers_concurrently([legacy, new])
            all_records = [
                record for records in outcomes.values() for record in records
            ]
            assert len(all_records) == 1
            winner = all_records[0]
            assert winner.outcome == "success"
            winners.add(winner.worker_id)

        assert winners <= {"worker-legacy-v1", "worker-new-v2"}

        # The first worker to poll claims the job; the other worker then finds
        # no job left. Both capability paths can win the competition.
        await store.add_job(legacy_job("G-ORDER-NEW", 20.0))
        new_first = await new.poll_once()
        assert len(new_first) == 1
        assert new_first[0].outcome == "success"
        assert new_first[0].adapted is True
        assert await legacy.poll_once() == []

        await store.add_job(legacy_job("G-ORDER-OLD", 30.0))
        old_first = await legacy.poll_once()
        assert len(old_first) == 1
        assert old_first[0].outcome == "success"
        assert old_first[0].adapted is False
        assert await new.poll_once() == []
        assert len(legacy.failures) == 0
        assert len(new.failures) == 0
    finally:
        await stack.aclose()


async def test_preclaimed_job_keeps_original_execution_identity() -> None:
    store, broker, stack = await started_store_broker()
    try:
        await add_versioned_task(store)
        legacy = VersionedWorker(
            identity="worker-legacy-v1",
            data_store=store,
            handlers={TASK_ID: v1_handler},
            native_versions={TASK_ID: PARAM_V1},
            event_broker=broker,
        )
        new = VersionedWorker(
            identity="worker-new-v2",
            data_store=store,
            handlers={TASK_ID: v2_handler},
            native_versions={TASK_ID: PARAM_V2},
            event_broker=broker,
        )

        job = legacy_job("G-CLAIM", 1.0)
        await store.add_job(job)
        claimed = await store.acquire_jobs("worker-legacy-v1", timedelta(minutes=5), 1)
        assert claimed[0].acquired_by == "worker-legacy-v1"

        # The new worker cannot take over a job with a valid lease.
        assert await new.poll_once() == []
        assert len(new.failures) == 0

        record = await legacy.process_job(claimed[0])
        assert record.outcome == "success"
        assert record.worker_id == "worker-legacy-v1"
        assert record.adapted is False
    finally:
        await stack.aclose()


async def test_unversioned_task_keeps_classic_behavior() -> None:
    store, broker, stack = await started_store_broker()
    try:
        await store.add_task(
            Task(id="plain-task", func=None, job_executor="threadpool")
        )
        calls: list[tuple[Any, ...]] = []

        def plain_handler(value: int) -> int:
            calls.append((value,))
            return value * 2

        worker = VersionedWorker(
            identity="plain-worker",
            data_store=store,
            handlers={"plain-task": plain_handler},
            event_broker=broker,
        )
        job = Job(
            task_id="plain-task",
            args=(21,),
            executor="threadpool",
            result_expiration_time=timedelta(minutes=15),
        )
        await store.add_job(job)

        records = await worker.poll_once()
        assert records[0].outcome == "success"
        assert records[0].return_value == 42
        assert records[0].adapted is False
        assert calls == [(21,)]
    finally:
        await stack.aclose()


async def test_async_scheduler_configure_task_declares_versioning() -> None:
    store = MemoryDataStore()
    broker = LocalEventBroker()

    async with AsyncScheduler(
        data_store=store, event_broker=broker, identity="config-scheduler"
    ) as scheduler:

        async def async_clearing(amount_cents: int) -> int:
            return amount_cents

        task = await scheduler.configure_task(
            TASK_ID,
            func=async_clearing,
            param_version=PARAM_V2,
            parameter_adapters=[
                AdaptationRule(
                    source_version=PARAM_V1,
                    target_version=PARAM_V2,
                    adapter=ADAPTER_NAME,
                )
            ],
        )
        declaration = TaskParameterVersioning.from_metadata(task.metadata)
        assert declaration is not None
        assert declaration.current_version == PARAM_V2
        assert declaration.adaptations[0].adapter == ADAPTER_NAME

        stored_task = await store.get_task(TASK_ID)
        stored_declaration = TaskParameterVersioning.from_metadata(stored_task.metadata)
        assert stored_declaration is not None
        assert stored_declaration.adaptations == declaration.adaptations


def test_task_decorator_carries_versioning_declaration() -> None:
    @apscheduler_task(
        id=TASK_ID,
        param_version=PARAM_V2,
        parameter_adapters=[
            AdaptationRule(
                source_version=PARAM_V1,
                target_version=PARAM_V2,
                adapter=ADAPTER_NAME,
            )
        ],
    )
    def decorated_clearing(amount_cents: int) -> int:
        return amount_cents

    params = get_task_params(decorated_clearing)
    assert params.param_version == PARAM_V2
    assert len(params.parameter_adapters) == 1
    assert params.parameter_adapters[0].adapter == ADAPTER_NAME


def test_sync_scheduler_configure_task_passes_versioning() -> None:
    store = MemoryDataStore()
    with Scheduler(data_store=store, identity="sync-config-scheduler") as scheduler:
        task = scheduler.configure_task(
            TASK_ID,
            func=v2_handler,
            param_version=PARAM_V2,
            parameter_adapters=[
                {
                    "source_version": PARAM_V1,
                    "target_version": PARAM_V2,
                    "adapter": ADAPTER_NAME,
                }
            ],
        )
        declaration = TaskParameterVersioning.from_metadata(task.metadata)
        assert declaration is not None
        assert declaration.current_version == PARAM_V2
        assert declaration.adaptations[0].adapter == ADAPTER_NAME
