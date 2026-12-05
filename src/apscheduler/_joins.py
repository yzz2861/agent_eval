from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID

import attrs

from ._converters import as_timedelta
from ._enums import JobOutcome, JoinStatus
from ._structures import JobResult

JOIN_ID_METADATA_KEY = "_apscheduler_join_id"
JOIN_MEMBER_ID_METADATA_KEY = "_apscheduler_join_member_id"
JOIN_SUCCESSOR_METADATA_KEY = "_apscheduler_join_successor"
JOIN_MEMBER_IDS_METADATA_KEY = "_apscheduler_join_member_ids"


@attrs.define(kw_only=True, frozen=True)
class JoinMember:
    """
    An archived terminal result belonging to a join dependency.

    The original :class:`~apscheduler.JobResult` is retained here even if it is later
    retrieved from the ordinary job-result store.
    """

    member_id: str
    result: JobResult
    job_id: UUID | None = None
    recorded_at: datetime = attrs.field(factory=lambda: datetime.now(UTC))

    @property
    def outcome(self) -> JobOutcome:
        return self.result.outcome

    @property
    def success(self) -> bool:
        return self.result.outcome is JobOutcome.success

    @property
    def return_value(self) -> Any:
        return self.result.return_value

    @property
    def exception(self) -> BaseException | None:
        return self.result.exception


JoinMemberRecord = JoinMember


class JoinDependency:
    """
    A declarative quorum join between member results and one successor job.

    A join waits for terminal member results. Once ``threshold`` successful results
    have been archived, the configured successor is enqueued exactly once. Results
    arriving after that transition are still archived but cannot start another
    successor.

    When ``expected_members`` is given, failures are counted against the number of
    remaining candidates. The join becomes :attr:`JoinStatus.failed` as soon as the
    failure count makes it impossible to collect ``threshold`` successes. Use
    ``failure_threshold`` or ``max_failures`` to state that rule explicitly.
    """

    def __init__(
        self,
        id: str | None = None,
        threshold: int | None = None,
        *,
        join_id: str | None = None,
        key: str | None = None,
        name: str | None = None,
        required_successes: int | None = None,
        required: int | None = None,
        min_successes: int | None = None,
        quorum: int | None = None,
        expected_members: int | None = None,
        expected_count: int | None = None,
        total_members: int | None = None,
        member_count: int | None = None,
        failure_threshold: int | None = None,
        max_failures: int | None = None,
        allowed_failures: int | None = None,
        successor: Callable[..., Any] | str | None = None,
        successor_task_id: str | None = None,
        successor_id: str | None = None,
        successor_args: Iterable[Any] | None = None,
        successor_kwargs: Mapping[str, Any] | None = None,
        args: Iterable[Any] | None = None,
        kwargs: Mapping[str, Any] | None = None,
        successor_executor: str | None = None,
        executor: str | None = None,
        successor_result_expiration_time: float | timedelta = 0,
        result_expiration_time: float | timedelta | None = None,
        metadata: Mapping[str, Any] | None = None,
    ) -> None:
        identifier = id or join_id or key or name
        if not isinstance(identifier, str) or not identifier:
            raise ValueError("A JoinDependency requires a non-empty id")

        required = _first_value(
            threshold,
            required_successes,
            required,
            min_successes,
            quorum,
            default=3,
        )
        if not isinstance(required, int) or isinstance(required, bool) or required < 1:
            raise ValueError("threshold must be a positive integer")

        expected = _first_value(
            expected_members, expected_count, total_members, member_count
        )
        if expected is not None and (
            not isinstance(expected, int) or isinstance(expected, bool) or expected < 1
        ):
            raise ValueError("expected_members must be a positive integer")
        if expected is not None and required > expected:
            raise ValueError("threshold cannot be greater than expected_members")

        failure_limit = failure_threshold
        if failure_limit is None and max_failures is not None:
            failure_limit = max_failures + 1
        elif failure_limit is None and allowed_failures is not None:
            failure_limit = allowed_failures + 1
        elif failure_limit is None and expected is not None:
            failure_limit = expected - required + 1

        if failure_limit is not None and (
            not isinstance(failure_limit, int)
            or isinstance(failure_limit, bool)
            or failure_limit < 1
        ):
            raise ValueError("failure_threshold must be a positive integer")

        self.id = identifier
        self.threshold = required
        self.expected_members = expected
        self.failure_threshold = failure_limit
        self.max_failures = failure_limit - 1 if failure_limit is not None else None

        self.successor = successor
        self.successor_task_id = (
            successor_task_id
            or successor_id
            or (successor if isinstance(successor, str) else None)
        )

        configured_args = successor_args if successor_args is not None else args
        configured_kwargs = successor_kwargs if successor_kwargs is not None else kwargs
        self.successor_args = tuple(configured_args or ())
        self.successor_kwargs = dict(configured_kwargs or {})
        self.successor_executor = successor_executor or executor
        expiration = (
            successor_result_expiration_time
            if result_expiration_time is None
            else result_expiration_time
        )
        self.successor_result_expiration_time = as_timedelta(expiration)
        self.metadata = dict(metadata or {})

        self.status = JoinStatus.waiting
        self.members: dict[str, JoinMember] = {}
        self.success_count = 0
        self.failure_count = 0
        self.successor_job_id: UUID | None = None
        self.triggered_at: datetime | None = None
        self.failed_at: datetime | None = None
        self.updated_at = datetime.now(UTC)
        self.failure_reason: str | None = None

    @property
    def is_terminal(self) -> bool:
        return self.status in (JoinStatus.triggered, JoinStatus.failed)

    @property
    def successful_members(self) -> list[JoinMember]:
        return [member for member in self.members.values() if member.success]

    @property
    def failed_members(self) -> list[JoinMember]:
        return [member for member in self.members.values() if not member.success]

    @property
    def member_job_ids(self) -> list[UUID]:
        return [
            member.job_id
            for member in self.members.values()
            if member.job_id is not None
        ]

    def record(self, member: JoinMember) -> str:
        """Record one member and return the resulting transition."""
        if member.member_id in self.members:
            return "duplicate"

        self.members[member.member_id] = member
        self.updated_at = member.recorded_at
        if member.success:
            self.success_count += 1
        else:
            self.failure_count += 1

        if self.status is not JoinStatus.waiting:
            return "archived"

        if self.success_count >= self.threshold:
            return "ready"

        if (
            self.failure_threshold is not None
            and self.failure_count >= self.failure_threshold
        ):
            self.status = JoinStatus.failed
            self.failed_at = member.recorded_at
            self.failure_reason = (
                f"{self.failure_count} member result(s) failed; at least "
                f"{self.threshold} successes are required"
            )
            return "failed"

        return "progress"

    def __repr__(self) -> str:
        return (
            "JoinDependency("
            f"id={self.id!r}, threshold={self.threshold}, "
            f"status={self.status.value!r}, successes={self.success_count}, "
            f"failures={self.failure_count}, successor_job_id={self.successor_job_id!r})"
        )


def _first_value(*values: Any, default: Any = None) -> Any:
    for value in values:
        if value is not None:
            return value

    return default
