Parameter versioning and adaptation
===================================

When a task changes its argument format between releases -- for example when
the train-trip clearing task switches money amounts from yuan floats to
integer fen -- the data store can still contain jobs derived by the previous
release. The apscheduler.versioning module provides an explicit, opt-in
mechanism for declaring accepted parameter versions and adaptation
relations, installing named adapters on workers, competing for old jobs with
claim identity preserved, and recording adaptation failures separately.

The runnable, self-checking train-clearing scenario is
examples/standalone/train_clearing_versioning.py; the behavior is covered by
tests/test_parameter_versioning.py.

Declaring the version and adaptation relations
----------------------------------------------

The declaration is stored in the task metadata under the key
apscheduler.parameter_versioning. Attach it through
AsyncScheduler.configure_task (or the synchronous Scheduler wrapper, or the
apscheduler.task decorator):

.. code-block:: python

    from apscheduler import AdaptationRule

    await scheduler.configure_task(
        "train_clearing",
        func=clear_train_settlement_v2,
        param_version=2,  # the current callable accepts integer fen
        parameter_adapters=[
            AdaptationRule(
                source_version=1,  # old jobs carried yuan
                target_version=2,
                adapter="yuan-to-cents-v1-to-v2",
            )
        ],
    )

The same metadata mapping can be built with
apscheduler.parameter_versioning_metadata and passed as metadata to
configure_task or to the Task constructor.

Adapters and worker capability
------------------------------

An adapter converts (args, kwargs) from one parameter version to another.
Subclass apscheduler.ParameterAdapter or use apscheduler.function_adapter,
then register the instance in the worker AdapterRegistry:

.. code-block:: python

    class YuanToCentsAdapter(ParameterAdapter):
        name = "yuan-to-cents-v1-to-v2"
        source_version = 1
        target_version = 2

        def adapt(self, args, kwargs):
            kwargs = dict(kwargs)
            args = tuple(args)
            if "amount_yuan" in kwargs:
                kwargs["amount_cents"] = yuan_to_cents(
                    kwargs.pop("amount_yuan")
                )
            elif len(args) >= 2:
                args = (args[0], yuan_to_cents(args[1]), *args[2:])
            return args, kwargs

    registry = AdapterRegistry()
    registry.register(YuanToCentsAdapter())

A worker uses an adapter only when the task declaration references its name
and the adapter is installed in that worker registry. A new-format worker
without the specified adapter records an AdapterNotInstalledError instead of
misinterpreting the old payload.

Competing workers and claim identity
------------------------------------

VersionedWorker claims jobs through DataStore.acquire_jobs, so claim
exclusion between workers is provided by the data store (atomic for
MemoryDataStore within the event loop, transactional for the external
stores). Each worker declares its identity, its local task callables, the
parameter versions its handlers accept natively, and its installed adapters:

.. code-block:: python

    legacy_worker = VersionedWorker(
        identity="worker-legacy-v1",
        data_store=store,
        handlers={"train_clearing": clear_train_settlement_v1},
        native_versions={"train_clearing": 1},
        event_broker=broker,
    )
    new_worker = VersionedWorker(
        identity="worker-new-v2",
        data_store=store,
        handlers={"train_clearing": clear_train_settlement_v2},
        native_versions={"train_clearing": 2},
        adapters=registry,
        event_broker=broker,
    )
    records = await new_worker.poll_once()

A claimed job carries acquired_by set to the claiming worker identity and is
executed and released under that identity for its whole lifetime; adaptation
never transfers a claimed job to another worker, and jobs with a valid lease
are skipped by competing workers.

Resolution order for a claimed job:

1. A payload version equal to a natively supported version is passed to the
   handler unchanged (the legacy instance processes the old format directly).
2. Otherwise the declared relation for the version pair is used; a missing
   relation raises UnsupportedParameterVersionError.
3. A declared but uninstalled adapter raises AdapterNotInstalledError.
4. With the adapter available, the arguments are converted and the local
   handler runs with the new payload.

Separate failure records
------------------------

Adaptation failures are appended to the worker FailureLedger as
AdaptationFailureRecord entries (stage is version_resolution, adapter_missing
or adapter_execution) and published as ParameterAdaptationFailed events. The
job is still released through the normal data store path with a
JobOutcome.error JobResult, so existing scheduler observability keeps working
while migration failures can be monitored independently.

API
---

The public API is exported from the top-level apscheduler package:

* TaskParameterVersioning, AdaptationRule, parameter_versioning_metadata
* ParameterAdapter, CallableParameterAdapter, function_adapter, AdapterRegistry
* VersionedWorker, poll_workers_concurrently, WorkerJobRecord
* FailureLedger, AdaptationFailureRecord
* ParameterAdaptationFailed
* ParameterVersioningError, VersioningDeclarationError,
  UnsupportedParameterVersionError, AdapterNotInstalledError,
  ParameterAdaptationError
* get_job_parameter_version, with_job_parameter_version,
  VERSIONING_METADATA_KEY, JOB_PARAM_VERSION_KEY, LEGACY_PARAM_VERSION
