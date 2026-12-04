"""
Train-trip clearing upgrade: yuan amounts become integer fen (cents).

This self-checking scenario demonstrates the parameter-versioning layer added
to APScheduler for the weekend release:

* the train_clearing task configuration declares the accepted parameter version
  (v2, integer cents) and the adaptation relation v1 (yuan) -> v2 (cents) via
  the adapter named 'yuan-to-cents-v1-to-v2';
* the in-memory data store still holds jobs derived by the previous release
  (v1 payloads, money in yuan);
* two worker instances compete for the same leftover job through the standard
  MemoryDataStore claim protocol: the legacy v1 worker handles the old format
  directly, while the new v2 worker can only take the job over when the named
  adapter is installed;
* adaptation failures (missing adapter / unsupported version / broken adapter)
  are recorded in a separate FailureLedger and published as
  ParameterAdaptationFailed events, independently of normal JobResult records;
* a job already claimed by a worker keeps that worker identity for its whole
  execution and is never converted or stolen by another worker.

Run with the repository environment:

    PYTHONPATH=src python examples/standalone/train_clearing_versioning.py

The script exits non-zero if any scenario assertion fails.
"""

from __future__ import annotations

import logging
from datetime import timedelta
from decimal import Decimal
from typing import Any

import anyio

from apscheduler import (
    AdaptationRule,
    AdapterRegistry,
    AsyncScheduler,
    Job,
    ParameterAdaptationFailed,
    ParameterAdapter,
    TaskParameterVersioning,
    VersionedWorker,
)
from apscheduler.datastores.memory import MemoryDataStore
from apscheduler.eventbrokers.local import LocalEventBroker

TASK_ID = "train_clearing"
ADAPTER_NAME = "yuan-to-cents-v1-to-v2"
PARAM_V1 = 1
PARAM_V2 = 2


def yuan_to_cents(yuan: Any) -> int:
    """Convert a yuan amount (float/str/Decimal) to integer fen."""
    return int((Decimal(str(yuan)) * 100).to_integral_value())


def clear_train_settlement_v1(train_id: str, amount_yuan: float) -> dict[str, Any]:
    """Previous-release clearing task: money was carried in yuan."""
    return {
        "train_id": train_id,
        "format": "yuan-v1",
        "amount_yuan": round(float(amount_yuan), 2),
        "currency": "CNY",
        "cleared": True,
    }


def clear_train_settlement_v2(train_id: str, amount_cents: int) -> dict[str, Any]:
    """New-release clearing task: money is carried as integer fen."""
    if isinstance(amount_cents, bool) or not isinstance(amount_cents, int):
        raise TypeError(
            f"amount_cents must be an integer number of fen, got {amount_cents!r}"
        )

    return {
        "train_id": train_id,
        "format": "cents-v2",
        "amount_cents": amount_cents,
        "currency": "CNY",
        "cleared": True,
    }


class YuanToCentsAdapter(ParameterAdapter):
    """Declared adapter converting v1 yuan payloads into v2 integer fen."""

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
            amount_yuan = new_kwargs.pop("amount_yuan")
            new_kwargs["amount_cents"] = yuan_to_cents(amount_yuan)
        elif len(new_args) >= 2:
            train_id, amount_yuan = new_args[0], new_args[1]
            new_args = (train_id, yuan_to_cents(amount_yuan), *new_args[2:])

        return new_args, new_kwargs


def make_legacy_job(
    train_id: str,
    amount_yuan: float,
    *,
    positional: bool = True,
) -> Job:
    """Build a v1 job as if left in the store by the previous release."""
    if positional:
        args: tuple[Any, ...] = (train_id, amount_yuan)
        kwargs: dict[str, Any] = {}
    else:
        args = ()
        kwargs = {"train_id": train_id, "amount_yuan": amount_yuan}

    return Job(
        task_id=TASK_ID,
        args=args,
        kwargs=kwargs,
        executor="threadpool",
        metadata={"param_version": PARAM_V1, "release": "previous-weekend"},
        result_expiration_time=timedelta(minutes=15),
    )


async def gated_race(
    workers: list[VersionedWorker], job: Job, store: MemoryDataStore
) -> dict[str, list]:
    """Add one job and let all workers poll concurrently behind a gate."""
    await store.add_job(job)
    gate = anyio.Event()
    outcomes: dict[str, list] = {}

    async def poll(worker: VersionedWorker) -> None:
        await gate.wait()
        outcomes[worker.identity] = await worker.poll_once()

    async with anyio.create_task_group() as task_group:
        for worker in workers:
            task_group.start_soon(poll, worker)
        await anyio.sleep(0.1)
        gate.set()

    return outcomes


async def main() -> None:
    logging.basicConfig(level=logging.ERROR)
    store = MemoryDataStore()
    broker = LocalEventBroker()

    failure_events: list[ParameterAdaptationFailed] = []
    failure_event_seen = anyio.Event()

    async def on_adaptation_failed(event: ParameterAdaptationFailed) -> None:
        failure_events.append(event)
        failure_event_seen.set()

    async with AsyncScheduler(
        data_store=store, event_broker=broker, identity="task-config-owner"
    ) as scheduler:
        broker.subscribe(on_adaptation_failed, {ParameterAdaptationFailed})

        # 1) The task configuration declares the accepted version and relations.
        task = await scheduler.configure_task(
            TASK_ID,
            func=clear_train_settlement_v2,
            job_executor="threadpool",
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
        print("[1] Task configuration declaration:")
        print(f"    task_id={task.id} current_version={declaration.current_version}")
        for rule in declaration.adaptations:
            print(
                f"    relation v{rule.source_version} -> v{rule.target_version} "
                f"adapter={rule.adapter!r}"
            )
        assert declaration.current_version == PARAM_V2
        assert declaration.rule_to_current(PARAM_V1).adapter == ADAPTER_NAME

        # Worker instances: legacy v1 handler, new v2 handler with/without adapter.
        legacy_worker = VersionedWorker(
            identity="worker-legacy-v1",
            data_store=store,
            handlers={TASK_ID: clear_train_settlement_v1},
            native_versions={TASK_ID: PARAM_V1},
            event_broker=broker,
        )
        adapter_registry = AdapterRegistry()
        adapter_registry.register(YuanToCentsAdapter())
        new_worker = VersionedWorker(
            identity="worker-new-v2-adapter",
            data_store=store,
            handlers={TASK_ID: clear_train_settlement_v2},
            native_versions={TASK_ID: PARAM_V2},
            adapters=adapter_registry,
            event_broker=broker,
        )
        new_worker_unprepared = VersionedWorker(
            identity="worker-new-v2-no-adapter",
            data_store=store,
            handlers={TASK_ID: clear_train_settlement_v2},
            native_versions={TASK_ID: PARAM_V2},
            event_broker=broker,
        )

        # 2) Two executors compete for the same leftover v1 job.
        race_outcomes = await gated_race(
            [legacy_worker, new_worker],
            make_legacy_job("G101", 128.5),
            store,
        )
        claimed = {wid: records for wid, records in race_outcomes.items() if records}
        assert len(claimed) == 1, f"expected exactly one claim, got {claimed}"
        winner_id, winner_records = next(iter(claimed.items()))
        winner_record = winner_records[0]
        assert winner_record.outcome == "success", winner_record.error
        print("[2] Race for leftover job G101:")
        print(f"    winner={winner_id} adapted={winner_record.adapted}")
        print(f"    result={winner_record.return_value}")
        if winner_id == legacy_worker.identity:
            assert winner_record.adapted is False
            assert winner_record.return_value["amount_yuan"] == 128.5
        else:
            assert winner_record.adapted is True
            assert winner_record.adapter_name == ADAPTER_NAME
            assert winner_record.return_value["amount_cents"] == 12850

        # 3) The new instance without the specified adapter cannot take over.
        unprepared_job = make_legacy_job("G202", 50.0)
        await store.add_job(unprepared_job)
        unprepared_records = await new_worker_unprepared.poll_once()
        assert len(unprepared_records) == 1
        failure_record = unprepared_records[0]
        assert failure_record.outcome == "adaptation_failed"
        assert failure_record.worker_id == new_worker_unprepared.identity
        assert len(new_worker_unprepared.failures) == 1
        ledger_entry = new_worker_unprepared.failures.records[0]
        assert ledger_entry.stage == "adapter_missing"
        assert ledger_entry.adapter_name == ADAPTER_NAME
        assert ledger_entry.job_id == unprepared_job.id
        print("[3] New worker without the adapter:")
        print(f"    outcome={failure_record.outcome} stage={ledger_entry.stage}")
        print(f"    separate failure ledger: {ledger_entry}")
        with anyio.move_on_after(2.0):
            await failure_event_seen.wait()
        assert any(
            event.job_id == unprepared_job.id
            and event.stage == "adapter_missing"
            and event.adapter_name == ADAPTER_NAME
            for event in failure_events
        )
        assert await store.get_jobs() == []
        assert failure_record.job_result is not None
        assert failure_record.job_result.outcome.name == "error"
        assert isinstance(failure_record.job_result.exception, Exception)

        # 4) The prepared new instance converts kwarg and positional payloads.
        kwarg_job = make_legacy_job("G303", 99.99, positional=False)
        await store.add_job(kwarg_job)
        kwarg_records = await new_worker.poll_once()
        assert kwarg_records[0].outcome == "success"
        assert kwarg_records[0].adapted is True
        assert kwarg_records[0].return_value["amount_cents"] == 9999
        print("[4] Prepared new worker converts kwarg payload G303:")
        print(f"    result={kwarg_records[0].return_value}")

        positional_job = make_legacy_job("G304", 19.9, positional=True)
        await store.add_job(positional_job)
        positional_records = await new_worker.poll_once()
        assert positional_records[0].outcome == "success"
        assert positional_records[0].return_value["amount_cents"] == 1990
        print("[4] Prepared new worker converts positional payload G304:")
        print(f"    result={positional_records[0].return_value}")

        # 5) A job already claimed keeps its original execution identity.
        claimed_job = make_legacy_job("G405", 7.25)
        await store.add_job(claimed_job)
        acquired = await store.acquire_jobs(
            legacy_worker.identity, timedelta(minutes=5), 1
        )
        assert len(acquired) == 1
        assert acquired[0].acquired_by == legacy_worker.identity
        stolen_attempts = await new_worker.poll_once()
        assert stolen_attempts == []
        identity_record = await legacy_worker.process_job(acquired[0])
        assert identity_record.outcome == "success"
        assert identity_record.worker_id == legacy_worker.identity
        assert identity_record.adapted is False
        assert identity_record.return_value["amount_yuan"] == 7.25
        print("[5] Pre-claimed job G405 stays on its original identity:")
        print(
            f"    executed_by={identity_record.worker_id} "
            f"result={identity_record.return_value}"
        )

        # 6) Alternating-order competition rounds always have one winner and the
        # winner always handles the old payload through its declared capability.
        winners_seen: set[str] = set()
        for round_index in range(6):
            job = make_legacy_job(f"G5{round_index:02d}", 100 + round_index * 1.5)
            workers = (
                [legacy_worker, new_worker]
                if round_index % 2 == 0
                else [new_worker, legacy_worker]
            )
            round_outcomes = await gated_race(workers, job, store)
            round_claimed = {
                wid: records for wid, records in round_outcomes.items() if records
            }
            assert len(round_claimed) == 1, round_claimed
            wid, records = next(iter(round_claimed.items()))
            record = records[0]
            assert record.outcome == "success", record.error
            winners_seen.add(wid)
            if wid == new_worker.identity:
                assert record.adapted is True
                assert record.adapter_name == ADAPTER_NAME
            else:
                assert record.adapted is False

        print(f"[6] Six alternating race rounds, winners={sorted(winners_seen)}")
        assert winners_seen <= {legacy_worker.identity, new_worker.identity}

    print()
    print("ALL TRAIN-CLEARING VERSIONING SCENARIO CHECKS PASSED")


if __name__ == "__main__":
    anyio.run(main)
