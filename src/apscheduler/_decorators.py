from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from datetime import timedelta
from typing import TYPE_CHECKING, Any, TypeVar

import attrs
from attr.validators import instance_of, optional

from ._converters import as_timedelta
from ._structures import MetadataType, TaskDefaults
from ._utils import UnsetValue, unset
from ._validators import if_not_unset, valid_metadata

if TYPE_CHECKING:
    from .versioning import AdaptationRule

T = TypeVar("T", bound="Callable[..., Any]")

TASK_PARAMETERS_KEY = "_apscheduler_taskdef"


@attrs.define(kw_only=True)
class TaskParameters(TaskDefaults):
    id: str | UnsetValue = attrs.field(default=unset)
    job_executor: str | UnsetValue = attrs.field(
        validator=if_not_unset(instance_of(str)), default=unset
    )
    max_running_jobs: int | None | UnsetValue = attrs.field(
        validator=if_not_unset(optional(instance_of(int))), default=unset
    )
    misfire_grace_time: timedelta | None | UnsetValue = attrs.field(
        converter=as_timedelta,
        validator=if_not_unset(optional(instance_of(timedelta))),
        default=unset,
    )
    metadata: MetadataType | UnsetValue = attrs.field(
        validator=if_not_unset(valid_metadata), default=unset
    )
    param_version: int | None | UnsetValue = attrs.field(
        validator=if_not_unset(optional(instance_of(int))), default=unset
    )
    parameter_adapters: Sequence[AdaptationRule | Mapping[str, Any]] | UnsetValue = (
        attrs.field(default=unset)
    )


def task(
    id: str | UnsetValue = unset,
    *,
    job_executor: str | UnsetValue = unset,
    max_running_jobs: int | None | UnsetValue = unset,
    misfire_grace_time: int | timedelta | None | UnsetValue = unset,
    metadata: MetadataType | UnsetValue = unset,
    param_version: int | None | UnsetValue = unset,
    parameter_adapters: (
        Sequence[AdaptationRule | Mapping[str, Any]] | UnsetValue
    ) = unset,
) -> Callable[[T], T]:
    """
    Decorate a function to have implied defaults as an APScheduler task.

    :param id: the task ID to use
    :param str job_executor: name of the job executor that will run the task
    :param int | None max_running_jobs: maximum number of instances of the task that are
        allowed to run concurrently
    :param ~datetime.timedelta | None misfire_grace_time: maximum number of seconds the
        run time of jobs created for the task are allowed to be late, compared to the
        scheduled run time
    :param metadata: key-value pairs for storing JSON compatible custom information
    :param param_version: the parameter version accepted natively by the decorated
        task callable
    :param parameter_adapters: adaptation relations as AdaptationRule instances
        or mappings with source_version, target_version and adapter keys
    """

    def wrapper(func: T) -> T:
        if not isinstance(func, Callable):
            raise ValueError("only functions can be decorated with @task")

        if hasattr(func, TASK_PARAMETERS_KEY):
            raise ValueError(
                "this function already has APScheduler task parameters set"
            )

        setattr(
            func,
            TASK_PARAMETERS_KEY,
            TaskParameters(
                id=id,
                job_executor=job_executor,
                max_running_jobs=max_running_jobs,
                misfire_grace_time=misfire_grace_time,
                metadata=metadata,
                param_version=param_version,
                parameter_adapters=parameter_adapters,
            ),
        )
        return func

    return wrapper


def get_task_params(func: Callable[..., Any]) -> TaskParameters:
    return getattr(func, TASK_PARAMETERS_KEY, None) or TaskParameters()
