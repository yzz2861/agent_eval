from __future__ import annotations

import inspect
from abc import ABC, abstractmethod
from collections.abc import Callable, Mapping, Sequence
from datetime import UTC, datetime, timedelta
from functools import partial
from logging import Logger, getLogger
from typing import Any, Self
from uuid import UUID

import anyio
import attrs
from anyio import to_thread
from attr.validators import and_, gt, instance_of, min_len

from ._context import current_job
from ._converters import as_timedelta
from ._enums import JobOutcome
from ._events import ParameterAdaptationFailed
from ._exceptions import CallableLookupError, TaskLookupError
from ._structures import Job, JobResult, MetadataType, Task
from ._utils import qualified_name
from .abc import DataStore, EventBroker

#: Key under which the parameter versioning declaration is stored in
#: Task.metadata.
VERSIONING_METADATA_KEY = "apscheduler.parameter_versioning"

#: Key under which the payload version of a single job is stored in
#: Job.metadata.
JOB_PARAM_VERSION_KEY = "param_version"

#: Legacy alias keys accepted when reading the version marker of an old job.
JOB_PARAM_VERSION_ALIASES = ("parameter_version", "version")

#: Parameter version used by jobs that predate the versioning declaration.
LEGACY_PARAM_VERSION = 1


class ParameterVersioningError(Exception):
    """Base class for errors related to parameter versioning and adaptation."""


class VersioningDeclarationError(ParameterVersioningError):
    """The parameter versioning declaration on a task configuration is invalid."""


class UnsupportedParameterVersionError(ParameterVersioningError):
    """A worker cannot handle the parameter version carried by a job."""

    def __init__(
        self,
        *,
        task_id: str,
        worker_id: str,
        job_version: int | None,
        target_version: int | None,
    ) -> None:
        self.task_id = task_id
        self.worker_id = worker_id
        self.job_version = job_version
        self.target_version = target_version
        super().__init__(
            f"Worker {worker_id!r} cannot process task {task_id!r} job payload "
            f"version {job_version!r} (handler expects {target_version!r}) and no "
            f"adaptation relation is declared for this version pair"
        )


class AdapterNotInstalledError(ParameterVersioningError):
    """A declared adapter is not registered (installed) on the worker."""

    def __init__(
        self,
        adapter_name: str,
        *,
        task_id: str,
        worker_id: str,
        source_version: int | None,
        target_version: int | None,
    ) -> None:
        self.adapter_name = adapter_name
        self.task_id = task_id
        self.worker_id = worker_id
        self.source_version = source_version
        self.target_version = target_version
        super().__init__(
            f"Worker {worker_id!r} cannot adapt task {task_id!r} payload from "
            f"version {source_version!r} to {target_version!r}: adapter "
            f"{adapter_name!r} is declared but not installed on this worker"
        )


class ParameterAdaptationError(ParameterVersioningError):
    """An adapter raised while converting job parameters."""


@attrs.define(kw_only=True, frozen=True)
class AdaptationRule:
    """
    Declares one adaptation relation between two parameter versions.

    :ivar source_version: the payload version the adapter accepts as input
    :ivar target_version: the payload version produced by the adapter
    :ivar adapter: name of the adapter implementation that must be installed on
        the worker performing the conversion
    """

    source_version: int = attrs.field(validator=and_(instance_of(int), gt(0)))
    target_version: int = attrs.field(validator=and_(instance_of(int), gt(0)))
    adapter: str = attrs.field(validator=[instance_of(str), min_len(1)])

    def to_metadata(self) -> dict[str, Any]:
        return {
            "source_version": self.source_version,
            "target_version": self.target_version,
            "adapter": self.adapter,
        }


def coerce_adaptation_rule(
    rule: AdaptationRule | Mapping[str, Any],
) -> AdaptationRule:
    """Normalize an AdaptationRule or a mapping into a rule."""
    if isinstance(rule, AdaptationRule):
        return rule

    if not isinstance(rule, Mapping):
        raise VersioningDeclarationError(
            f"Adaptation rule must be an AdaptationRule or a mapping, got {rule!r}"
        )

    try:
        return AdaptationRule(
            source_version=int(rule["source_version"]),
            target_version=int(rule["target_version"]),
            adapter=str(rule["adapter"]),
        )
    except (KeyError, TypeError, ValueError) as exc:
        raise VersioningDeclarationError(
            f"Invalid adaptation rule {dict(rule)!r}: {exc}"
        ) from exc


def coerce_adaptation_rules(
    rules: Sequence[AdaptationRule | Mapping[str, Any]] | None,
) -> tuple[AdaptationRule, ...]:
    if not rules:
        return ()

    return tuple(coerce_adaptation_rule(rule) for rule in rules)


@attrs.define(kw_only=True, frozen=True)
class TaskParameterVersioning:
    """
    The parameter version declaration attached to a task configuration.

    A task declares the payload version its current callable accepts
    (current_version) and the adaptation relations that map older payload
    versions onto it. The declaration is stored in the task metadata under
    VERSIONING_METADATA_KEY, so it travels with the task in the data store.

    :ivar current_version: parameter version accepted natively by the task's
        current callable
    :ivar adaptations: declared adaptation relations
    """

    current_version: int = attrs.field(validator=and_(instance_of(int), gt(0)))
    adaptations: tuple[AdaptationRule, ...] = attrs.field(
        converter=coerce_adaptation_rules, factory=tuple
    )

    @classmethod
    def from_metadata(cls, metadata: Mapping[str, Any] | Task | None) -> Self | None:
        """Read the declaration from task metadata (or a Task)."""
        if isinstance(metadata, Task):
            metadata = metadata.metadata

        if not metadata:
            return None

        payload = metadata.get(VERSIONING_METADATA_KEY)
        if payload is None:
            return None

        if isinstance(payload, TaskParameterVersioning):
            return payload

        if not isinstance(payload, Mapping):
            raise VersioningDeclarationError(
                f"Invalid parameter versioning declaration in metadata: {payload!r}"
            )

        try:
            current_version = int(payload["current_version"])
            rules = coerce_adaptation_rules(payload.get("adaptations", ()))
        except (KeyError, TypeError, ValueError) as exc:
            raise VersioningDeclarationError(
                f"Invalid parameter versioning declaration {dict(payload)!r}: {exc}"
            ) from exc

        return cls(current_version=current_version, adaptations=rules)

    def to_payload(self) -> dict[str, Any]:
        return {
            "current_version": self.current_version,
            "adaptations": [rule.to_metadata() for rule in self.adaptations],
        }

    def to_metadata(self) -> MetadataType:
        """Return a metadata mapping containing this declaration."""
        return {VERSIONING_METADATA_KEY: self.to_payload()}

    def rule_for(
        self, source_version: int, target_version: int | None = None
    ) -> AdaptationRule | None:
        """Return the declared rule for the given version pair, if any."""
        for rule in self.adaptations:
            if rule.source_version != source_version:
                continue

            if target_version is None or rule.target_version == target_version:
                return rule

        return None

    def rule_to_current(self, source_version: int) -> AdaptationRule | None:
        """Return the rule adapting source_version to the current version."""
        return self.rule_for(source_version, self.current_version)


def parameter_versioning_metadata(
    current_version: int,
    adaptations: Sequence[AdaptationRule | Mapping[str, Any]] = (),
) -> MetadataType:
    """Build a metadata mapping carrying a versioning declaration."""
    return TaskParameterVersioning(
        current_version=current_version,
        adaptations=coerce_adaptation_rules(adaptations),
    ).to_metadata()


def get_job_parameter_version(job: Job) -> int | None:
    """Return the payload version marker stored on a job, if any."""
    raw_value: Any = job.metadata.get(JOB_PARAM_VERSION_KEY)
    if raw_value is None:
        for alias in JOB_PARAM_VERSION_ALIASES:
            raw_value = job.metadata.get(alias)
            if raw_value is not None:
                break

    if raw_value is None:
        return None

    try:
        return int(raw_value)
    except (TypeError, ValueError):
        return None


def with_job_parameter_version(job: Job, version: int) -> Job:
    """Return a copy of job with its payload version marker set."""
    return attrs.evolve(job, metadata={**job.metadata, JOB_PARAM_VERSION_KEY: version})


class ParameterAdapter(ABC):
    """
    Converts job parameters from one declared parameter version to another.

    Adapter implementations are registered on individual worker instances via
    AdapterRegistry; a worker only uses an adapter when its name is referenced
    by the task adaptation declaration and the adapter is installed in that
    worker registry.
    """

    #: Unique name used by adaptation rules to reference this adapter.
    name: str
    #: Payload version this adapter accepts.
    source_version: int
    #: Payload version this adapter produces.
    target_version: int

    @abstractmethod
    def adapt(
        self,
        args: tuple[Any, ...],
        kwargs: dict[str, Any],
    ) -> tuple[tuple[Any, ...], dict[str, Any]]:
        """Convert (args, kwargs) from source_version to target_version."""


@attrs.define(eq=False)
class CallableParameterAdapter(ParameterAdapter):
    """Adapter backed by a plain (args, kwargs) -> (args, kwargs) callable."""

    name: str = attrs.field(validator=[instance_of(str), min_len(1)])
    source_version: int = attrs.field(validator=and_(instance_of(int), gt(0)))
    target_version: int = attrs.field(validator=and_(instance_of(int), gt(0)))
    convert: Callable[
        [tuple[Any, ...], dict[str, Any]],
        tuple[tuple[Any, ...], dict[str, Any]],
    ] = attrs.field()

    def adapt(
        self,
        args: tuple[Any, ...],
        kwargs: dict[str, Any],
    ) -> tuple[tuple[Any, ...], dict[str, Any]]:
        try:
            result = self.convert(tuple(args), dict(kwargs))
        except ParameterVersioningError:
            raise
        except Exception as exc:
            raise ParameterAdaptationError(
                f"Adapter {self.name!r} failed while converting parameters: {exc}"
            ) from exc

        if not isinstance(result, tuple) or len(result) != 2:
            raise ParameterAdaptationError(
                f"Adapter {self.name!r} must return an (args, kwargs) tuple, got "
                f"{result!r}"
            )

        new_args, new_kwargs = result
        return tuple(new_args), dict(new_kwargs)


def function_adapter(
    name: str,
    source_version: int,
    target_version: int,
    convert: Callable[
        [tuple[Any, ...], dict[str, Any]],
        tuple[tuple[Any, ...], dict[str, Any]],
    ],
) -> CallableParameterAdapter:
    """Create a CallableParameterAdapter from a conversion function."""
    return CallableParameterAdapter(
        name=name,
        source_version=source_version,
        target_version=target_version,
        convert=convert,
    )


@attrs.define(kw_only=True, frozen=True)
class AdaptedParameters:
    """The result of applying a declared adapter to a job parameters."""

    adapter_name: str
    source_version: int
    target_version: int
    args: tuple[Any, ...]
    kwargs: dict[str, Any]


@attrs.define(eq=False)
class AdapterRegistry:
    """
    Registry of the adapters explicitly installed on one worker instance.

    A worker only takes over an old-format job when the adaptation relation
    declared on the task references an adapter present in this registry.
    """

    _adapters: dict[str, ParameterAdapter] = attrs.field(factory=dict)

    def register(self, adapter: ParameterAdapter) -> ParameterAdapter:
        """Install an adapter on this worker."""
        if not adapter.name:
            raise ValueError("An adapter must have a non-empty name")

        if adapter.name in self._adapters:
            raise ValueError(f"Adapter {adapter.name!r} is already registered")

        self._adapters[adapter.name] = adapter
        return adapter

    def unregister(self, name: str) -> None:
        """Remove an adapter (useful for testing the missing-adapter path)."""
        del self._adapters[name]

    def get(self, name: str) -> ParameterAdapter:
        try:
            return self._adapters[name]
        except KeyError:
            raise AdapterNotInstalledError(
                name,
                task_id="",
                worker_id="",
                source_version=None,
                target_version=None,
            ) from None

    def is_installed(self, name: str) -> bool:
        """Return whether an adapter with name is installed."""
        return name in self._adapters

    def names(self) -> list[str]:
        """Return the names of all installed adapters, sorted."""
        return sorted(self._adapters)

    def __contains__(self, name: object) -> bool:
        return isinstance(name, str) and name in self._adapters

    def adapt(
        self,
        rule: AdaptationRule,
        args: Sequence[Any],
        kwargs: Mapping[str, Any],
        *,
        task_id: str = "",
        worker_id: str = "",
    ) -> AdaptedParameters:
        """Apply the adapter named by rule to the given parameters."""
        try:
            adapter = self._adapters[rule.adapter]
        except KeyError:
            raise AdapterNotInstalledError(
                rule.adapter,
                task_id=task_id,
                worker_id=worker_id,
                source_version=rule.source_version,
                target_version=rule.target_version,
            ) from None

        if (
            adapter.source_version != rule.source_version
            or adapter.target_version != rule.target_version
        ):
            raise VersioningDeclarationError(
                f"Declared rule {rule.source_version}->{rule.target_version} "
                f"via {rule.adapter!r} does not match the adapter versions "
                f"{adapter.source_version}->{adapter.target_version}"
            )

        new_args, new_kwargs = adapter.adapt(tuple(args), dict(kwargs))
        return AdaptedParameters(
            adapter_name=adapter.name,
            source_version=rule.source_version,
            target_version=rule.target_version,
            args=new_args,
            kwargs=new_kwargs,
        )


@attrs.define(kw_only=True, frozen=True)
class AdaptationFailureRecord:
    """
    A separate record of a parameter adaptation failure.

    These records are kept in FailureLedger and published as
    ParameterAdaptationFailed events, independent of the ordinary JobResult
    records.
    """

    job_id: UUID
    task_id: str
    worker_id: str
    stage: str
    reason: str
    source_version: int | None = None
    target_version: int | None = None
    adapter_name: str | None = None
    error_type: str | None = None
    timestamp: datetime = attrs.field(factory=lambda: datetime.now(UTC))


@attrs.define(eq=False)
class FailureLedger:
    """Append-only ledger of parameter adaptation failures."""

    records: list[AdaptationFailureRecord] = attrs.field(factory=list)

    def add(self, record: AdaptationFailureRecord) -> AdaptationFailureRecord:
        self.records.append(record)
        return record

    def record_failure(
        self,
        *,
        job: Job,
        worker_id: str,
        stage: str,
        reason: str,
        source_version: int | None = None,
        target_version: int | None = None,
        adapter_name: str | None = None,
        exception: BaseException | None = None,
    ) -> AdaptationFailureRecord:
        record = AdaptationFailureRecord(
            job_id=job.id,
            task_id=job.task_id,
            worker_id=worker_id,
            stage=stage,
            reason=reason,
            source_version=source_version,
            target_version=target_version,
            adapter_name=adapter_name,
            error_type=qualified_name(type(exception)) if exception else None,
        )
        return self.add(record)

    def for_job(self, job_id: UUID) -> list[AdaptationFailureRecord]:
        return [record for record in self.records if record.job_id == job_id]

    def for_task(self, task_id: str) -> list[AdaptationFailureRecord]:
        return [record for record in self.records if record.task_id == task_id]

    def clear(self) -> None:
        self.records.clear()

    def __len__(self) -> int:
        return len(self.records)


@attrs.define(kw_only=True, frozen=True)
class WorkerJobRecord:
    """Outcome of one job processed by a VersionedWorker."""

    job_id: UUID
    task_id: str
    worker_id: str
    outcome: str
    parameter_version: int | None
    execution_version: int | None
    adapted: bool
    adapter_name: str | None = None
    return_value: Any = None
    error: str | None = None
    job_result: JobResult | None = None
    timestamp: datetime = attrs.field(factory=lambda: datetime.now(UTC))


@attrs.define(eq=False)
class VersionedWorker:
    """
    A worker instance that competes for jobs in a shared data store while
    enforcing parameter version compatibility.

    The worker claims jobs through the standard DataStore.acquire_jobs
    protocol, so claim exclusion between competing workers is provided
    atomically by the data store (MemoryDataStore in single-process
    deployments). A job that has been claimed carries acquired_by set to this
    worker identity and is executed under that identity for its whole
    lifetime; adaptation never moves a claimed job to another worker.

    Version handling for a claimed job:

    * if the job payload version equals a version this worker handler accepts
      natively (native_versions), the original arguments are passed to the
      handler directly;
    * otherwise the task declared adaptation relation for the version pair is
      used, but only if the named adapter is installed in this worker adapters
      registry;
    * if no relation exists or the adapter is missing or fails, the failure is
      recorded separately in failures (and a ParameterAdaptationFailed event
      is published), and the job is released with an error result.

    :param identity: unique execution identity of this worker instance
    :param data_store: the shared data store to claim jobs from
    :param handlers: mapping of task ID to the local callable that executes it
    :param native_versions: mapping of task ID to the parameter version the
        local handler accepts natively (defaults to the task declaration
        current_version)
    :param adapters: registry of adapters installed on this worker
    :param failures: separate ledger for adaptation failures
    :param event_broker: optional broker used to publish adaptation failures
    :param lease_duration: lease duration used when claiming jobs
    """

    identity: str = attrs.field(validator=[instance_of(str), min_len(1)])
    data_store: DataStore = attrs.field(validator=instance_of(DataStore))
    handlers: Mapping[str, Callable[..., Any]] = attrs.field(factory=dict)
    native_versions: Mapping[str, int] = attrs.field(factory=dict)
    adapters: AdapterRegistry = attrs.field(factory=AdapterRegistry)
    failures: FailureLedger = attrs.field(factory=FailureLedger)
    history: list[WorkerJobRecord] = attrs.field(factory=list)
    event_broker: EventBroker | None = attrs.field(default=None)
    lease_duration: timedelta = attrs.field(
        converter=as_timedelta, default=timedelta(seconds=30)
    )
    logger: Logger = attrs.field(factory=lambda: getLogger(__name__))

    async def poll_once(self, *, limit: int | None = None) -> list[WorkerJobRecord]:
        """Claim up to limit jobs and process every claimed job."""
        jobs = await self.data_store.acquire_jobs(
            self.identity, self.lease_duration, limit
        )
        return [await self.process_job(job) for job in jobs]

    async def process_job(self, job: Job) -> WorkerJobRecord:
        """Process one already-claimed job, applying the version policy."""
        worker_id = job.acquired_by or self.identity
        started_at = datetime.now(UTC)
        job_version = get_job_parameter_version(job)

        try:
            task = await self.data_store.get_task(job.task_id)
        except TaskLookupError:
            return await self._release_execution_error(
                job,
                worker_id=worker_id,
                started_at=started_at,
                job_version=job_version,
                execution_version=None,
                adapted=False,
                adapter_name=None,
                exc=CallableLookupError(
                    f"Task {job.task_id!r} is not defined in the data store"
                ),
            )

        declaration = TaskParameterVersioning.from_metadata(task.metadata)

        native_version = self.native_versions.get(job.task_id)
        if native_version is None and declaration is not None:
            native_version = declaration.current_version

        # Jobs left by the previous release predate the explicit marker; when a
        # versioning declaration exists, treat an unmarked job as legacy v1.
        effective_job_version = job_version
        if effective_job_version is None and declaration is not None:
            effective_job_version = LEGACY_PARAM_VERSION

        if (
            effective_job_version is not None
            and native_version is not None
            and effective_job_version == native_version
        ):
            return await self._execute(
                job,
                worker_id=worker_id,
                started_at=started_at,
                args=job.args,
                kwargs=job.kwargs,
                parameter_version=job_version,
                execution_version=native_version,
                adapted=False,
                adapter_name=None,
            )

        if declaration is None or native_version is None:
            # No version policy is declared: preserve classic APScheduler
            # behaviour and invoke the handler with the original arguments.
            return await self._execute(
                job,
                worker_id=worker_id,
                started_at=started_at,
                args=job.args,
                kwargs=job.kwargs,
                parameter_version=job_version,
                execution_version=native_version,
                adapted=False,
                adapter_name=None,
            )

        rule = declaration.rule_for(effective_job_version, native_version)
        if rule is None:
            exc = UnsupportedParameterVersionError(
                task_id=job.task_id,
                worker_id=worker_id,
                job_version=effective_job_version,
                target_version=native_version,
            )
            return await self._record_adaptation_failure(
                job,
                worker_id=worker_id,
                started_at=started_at,
                stage="version_resolution",
                source_version=effective_job_version,
                target_version=native_version,
                adapter_name=None,
                exc=exc,
            )

        if not self.adapters.is_installed(rule.adapter):
            exc = AdapterNotInstalledError(
                rule.adapter,
                task_id=job.task_id,
                worker_id=worker_id,
                source_version=rule.source_version,
                target_version=rule.target_version,
            )
            return await self._record_adaptation_failure(
                job,
                worker_id=worker_id,
                started_at=started_at,
                stage="adapter_missing",
                source_version=rule.source_version,
                target_version=rule.target_version,
                adapter_name=rule.adapter,
                exc=exc,
            )

        try:
            adapted = self.adapters.adapt(
                rule,
                job.args,
                job.kwargs,
                task_id=job.task_id,
                worker_id=worker_id,
            )
        except ParameterVersioningError as exc:
            stage = (
                "adapter_missing"
                if isinstance(exc, AdapterNotInstalledError)
                else "adapter_execution"
            )
            return await self._record_adaptation_failure(
                job,
                worker_id=worker_id,
                started_at=started_at,
                stage=stage,
                source_version=rule.source_version,
                target_version=rule.target_version,
                adapter_name=rule.adapter,
                exc=exc,
            )

        return await self._execute(
            job,
            worker_id=worker_id,
            started_at=started_at,
            args=adapted.args,
            kwargs=adapted.kwargs,
            parameter_version=job_version,
            execution_version=adapted.target_version,
            adapted=True,
            adapter_name=adapted.adapter_name,
        )

    async def _invoke_handler(
        self,
        func: Callable[..., Any],
        args: tuple[Any, ...],
        kwargs: dict[str, Any],
    ) -> Any:
        if inspect.iscoroutinefunction(func):
            return await func(*args, **kwargs)

        return await to_thread.run_sync(partial(func, *args, **kwargs))

    async def _execute(
        self,
        job: Job,
        *,
        worker_id: str,
        started_at: datetime,
        args: tuple[Any, ...],
        kwargs: dict[str, Any],
        parameter_version: int | None,
        execution_version: int | None,
        adapted: bool,
        adapter_name: str | None,
    ) -> WorkerJobRecord:
        try:
            func = self.handlers[job.task_id]
        except KeyError:
            exc = CallableLookupError(
                f"Worker {worker_id!r} has no local callable for task {job.task_id!r}"
            )
            return await self._release_execution_error(
                job,
                worker_id=worker_id,
                started_at=started_at,
                job_version=parameter_version,
                execution_version=execution_version,
                adapted=adapted,
                adapter_name=adapter_name,
                exc=exc,
            )

        token = current_job.set(job)
        try:
            try:
                return_value = await self._invoke_handler(func, args, kwargs)
            except Exception as exc:
                self.logger.exception(
                    "Worker %s failed to execute job %s", worker_id, job.id
                )
                result = JobResult.from_job(
                    job,
                    JobOutcome.error,
                    started_at=started_at,
                    exception=exc,
                )
                await self.data_store.release_job(worker_id, job, result)
                record = WorkerJobRecord(
                    job_id=job.id,
                    task_id=job.task_id,
                    worker_id=worker_id,
                    outcome="error",
                    parameter_version=parameter_version,
                    execution_version=execution_version,
                    adapted=adapted,
                    adapter_name=adapter_name,
                    error=str(exc),
                    job_result=result,
                )
                self.history.append(record)
                return record

            result = JobResult.from_job(
                job,
                JobOutcome.success,
                started_at=started_at,
                return_value=return_value,
            )
            await self.data_store.release_job(worker_id, job, result)
            record = WorkerJobRecord(
                job_id=job.id,
                task_id=job.task_id,
                worker_id=worker_id,
                outcome="success",
                parameter_version=parameter_version,
                execution_version=execution_version,
                adapted=adapted,
                adapter_name=adapter_name,
                return_value=return_value,
                job_result=result,
            )
            self.history.append(record)
            return record
        finally:
            current_job.reset(token)

    async def _release_execution_error(
        self,
        job: Job,
        *,
        worker_id: str,
        started_at: datetime,
        job_version: int | None,
        execution_version: int | None,
        adapted: bool,
        adapter_name: str | None,
        exc: Exception,
    ) -> WorkerJobRecord:
        result = JobResult.from_job(
            job, JobOutcome.error, started_at=started_at, exception=exc
        )
        await self.data_store.release_job(worker_id, job, result)
        record = WorkerJobRecord(
            job_id=job.id,
            task_id=job.task_id,
            worker_id=worker_id,
            outcome="error",
            parameter_version=job_version,
            execution_version=execution_version,
            adapted=adapted,
            adapter_name=adapter_name,
            error=str(exc),
            job_result=result,
        )
        self.history.append(record)
        return record

    async def _record_adaptation_failure(
        self,
        job: Job,
        *,
        worker_id: str,
        started_at: datetime,
        stage: str,
        source_version: int | None,
        target_version: int | None,
        adapter_name: str | None,
        exc: ParameterVersioningError,
    ) -> WorkerJobRecord:
        self.failures.record_failure(
            job=job,
            worker_id=worker_id,
            stage=stage,
            reason=str(exc),
            source_version=source_version,
            target_version=target_version,
            adapter_name=adapter_name,
            exception=exc,
        )

        if self.event_broker is not None:
            event = ParameterAdaptationFailed(
                job_id=job.id,
                scheduler_id=worker_id,
                task_id=job.task_id,
                stage=stage,
                source_version=source_version,
                target_version=target_version,
                adapter_name=adapter_name,
                reason=str(exc),
                error_type=qualified_name(type(exc)),
            )
            await self.event_broker.publish(event)

        result = JobResult.from_job(
            job, JobOutcome.error, started_at=started_at, exception=exc
        )
        await self.data_store.release_job(worker_id, job, result)

        record = WorkerJobRecord(
            job_id=job.id,
            task_id=job.task_id,
            worker_id=worker_id,
            outcome="adaptation_failed",
            parameter_version=get_job_parameter_version(job),
            execution_version=target_version,
            adapted=False,
            adapter_name=adapter_name,
            error=str(exc),
            job_result=result,
        )
        self.history.append(record)
        self.logger.warning(
            "Worker %s recorded adaptation failure for job %s (stage=%s): %s",
            worker_id,
            job.id,
            stage,
            exc,
        )
        return record


async def poll_workers_concurrently(
    workers: Sequence[VersionedWorker],
) -> dict[str, list[WorkerJobRecord]]:
    """Poll all workers once concurrently against their shared data store.

    The data store claim protocol guarantees that each job is returned to at
    most one worker. The returned mapping is keyed by worker identity and
    contains the processing records of the jobs each worker claimed.
    """
    outcomes: dict[str, list[WorkerJobRecord]] = {}

    async def run(worker: VersionedWorker) -> None:
        outcomes[worker.identity] = await worker.poll_once()

    async with anyio.create_task_group() as task_group:
        for worker in workers:
            task_group.start_soon(run, worker)

    return outcomes
