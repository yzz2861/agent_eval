# This file is a part of Dramatiq.
#
# Copyright (C) 2017,2018 CLEARTYPE SRL <bogdan@cleartype.io>
#
# Dramatiq is free software; you can redistribute it and/or modify it
# under the terms of the GNU Lesser General Public License as published by
# the Free Software Foundation, either version 3 of the License, or (at
# your option) any later version.
#
# Dramatiq is distributed in the hope that it will be useful, but WITHOUT
# ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or
# FITNESS FOR A PARTICULAR PURPOSE. See the GNU Lesser General Public
# License for more details.
#
# You should have received a copy of the GNU Lesser General Public License
# along with this program.  If not, see <http://www.gnu.org/licenses/>.
from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Iterable, Literal
from uuid import uuid4

from .broker import get_broker
from .rate_limits import Barrier
from .results import ResultFailure, ResultMissing

if TYPE_CHECKING:
    from .message import Message

GroupResultStatus = Literal["ready", "pending", "failed"]


class _PendingGroupResult:
    """Sentinel for a group position whose result is not settled yet."""

    __slots__ = ()

    def __repr__(self) -> str:
        return "<pending group result>"


PENDING_GROUP_RESULT = _PendingGroupResult()


@dataclass(frozen=True, slots=True)
class GroupResultItem:
    """The outcome at one stable position in a :class:`group`."""

    index: int
    status: GroupResultStatus
    value: Any = PENDING_GROUP_RESULT
    error: BaseException | None = None

    @property
    def is_ready(self) -> bool:
        return self.status == "ready"

    @property
    def is_pending(self) -> bool:
        return self.status == "pending"

    @property
    def is_failed(self) -> bool:
        return self.status == "failed"


@dataclass(slots=True)
class GroupResultCursor:
    """Continuation state for a quota-bounded group result query.

    The cursor remembers terminal positions so later pages only query
    children that have not been settled yet.  ``next_position`` is the
    first position that still needs to be read.
    """

    group_id: str
    size: int
    resolved: tuple[int, ...] = ()
    values: dict[int, Any] = field(default_factory=dict)
    errors: dict[int, ResultFailure] = field(default_factory=dict)
    reads: int = 0

    @property
    def next_position(self) -> int | None:
        resolved = set(self.resolved)
        for index in range(self.size):
            if index not in resolved:
                return index
        return None

    def is_resolved(self, index: int) -> bool:
        return index in self.resolved

    def clone(self) -> GroupResultCursor:
        return GroupResultCursor(
            group_id=self.group_id,
            size=self.size,
            resolved=self.resolved,
            values=dict(self.values),
            errors=dict(self.errors),
            reads=self.reads,
        )


@dataclass(frozen=True, slots=True)
class GroupResultPage:
    """An ordered, partial snapshot of a group's results."""

    items: tuple[GroupResultItem, ...]
    cursor: GroupResultCursor
    read_quota: int | None
    reads: int
    group_id: str

    @property
    def results(self) -> tuple[Any, ...]:
        """Values in original group order; pending positions use the
        ``PENDING_GROUP_RESULT`` sentinel."""
        return tuple(item.value for item in self.items)

    @property
    def ready_results(self) -> tuple[tuple[int, Any], ...]:
        return tuple((item.index, item.value) for item in self.items if item.is_ready)

    @property
    def pending_positions(self) -> tuple[int, ...]:
        return tuple(item.index for item in self.items if item.is_pending)

    @property
    def failed_items(self) -> tuple[GroupResultItem, ...]:
        return tuple(item for item in self.items if item.is_failed)

    @property
    def completed(self) -> bool:
        return len(self.cursor.resolved) == self.cursor.size

    @property
    def next_position(self) -> int | None:
        return self.cursor.next_position

    def raise_for_failures(self) -> None:
        """Raise the first preserved task failure in stable order."""
        for item in self.items:
            if item.error is not None:
                raise item.error


class pipeline:
    """Chain actors together, passing the result of one actor to the
    next one in line.

    Parameters:
      children(Iterable[Message|pipeline]): A sequence of messages or
        pipelines.  Child pipelines are flattened into the resulting
        pipeline.
      broker(Broker): The broker to run the pipeline on.  Defaults to
        the current global broker.
    """

    messages: list[Message]

    def __init__(self, children: Iterable[Message | pipeline], *, broker=None):
        self.broker = broker or get_broker()
        messages: list[Message]
        self.messages = messages = []

        for child in children:
            if isinstance(child, pipeline):
                messages.extend(message.copy() for message in child.messages)
            else:
                messages.append(child.copy())

        for message, next_message in zip(messages, messages[1:]):
            message.options["pipe_target"] = next_message.asdict()

    def __len__(self):
        """Returns the length of the pipeline."""
        return len(self.messages)

    def __or__(self, other):
        """Returns a new pipeline with "other" added to the end."""
        return type(self)(self.messages + [other])

    def __str__(self):  # pragma: no cover
        return "pipeline([%s])" % ", ".join(str(m) for m in self.messages)

    @property
    def completed(self):
        """Returns True when all the jobs in the pipeline have been
        completed.  This will always return False if the last actor in
        the pipeline doesn't store results.

        Raises:
          RuntimeError: If your broker doesn't have a result backend
            set up.
        """
        try:
            self.messages[-1].get_result()

            return True
        except ResultMissing:
            return False

    @property
    def completed_count(self):
        """Returns the total number of jobs that have been completed.
        Actors that don't store results are not counted, meaning this
        may be inaccurate if all or some of your actors don't store
        results.

        Raises:
          RuntimeError: If your broker doesn't have a result backend
            set up.

        Returns:
          int: The total number of results.
        """
        for count, message in enumerate(self.messages, start=1):
            try:
                message.get_result()
            except ResultMissing:
                return count - 1

        return count

    def run(self, *, delay=None):
        """Run this pipeline.

        Parameters:
          delay(int): The minimum amount of time, in milliseconds, the
            pipeline should be delayed by. If both pipeline's delay and
            first message's delay are provided, the bigger value will be
            used.

        Returns:
          pipeline: Itself.
        """
        delay = max(delay or 0, self.messages[0].options.get("delay") or 0) or None
        self.broker.enqueue(self.messages[0], delay=delay)
        return self

    def get_result(self, *, block=False, timeout=None):
        """Get the result of this pipeline.

        Pipeline results are represented by the result of the last
        message in the chain.

        Parameters:
          block(bool): Whether or not to block until a result is set.
          timeout(int): The maximum amount of time, in ms, to wait for
            a result when block is True.  Defaults to 10 seconds.

        Raises:
          ResultMissing: When block is False and the result isn't set.
          ResultTimeout: When waiting for a result times out.

        Returns:
          object: The result.
        """
        last_message = self.messages[-1]

        if isinstance(last_message, (group, pipeline)):
            return last_message.get_result(block=block, timeout=timeout)

        backend = self.broker.get_results_backend()
        return last_message.get_result(backend=backend, block=block, timeout=timeout)

    def get_results(self, *, block=False, timeout=None):
        """Get the results of each job in the pipeline.

        Parameters:
          block(bool): Whether or not to block until a result is set.
          timeout(int): The maximum amount of time, in ms, to wait for
            a result when block is True.  Defaults to 10 seconds.

        Raises:
          ResultMissing: When block is False and the result isn't set.
          ResultTimeout: When waiting for a result times out.

        Returns:
          A result generator.
        """
        deadline = None
        if timeout:
            deadline = time.monotonic() + timeout / 1000

        for message in self.messages:
            if deadline:
                timeout = max(0, int((deadline - time.monotonic()) * 1000))

            if isinstance(message, (group, pipeline)):
                yield message.get_result(block=block, timeout=timeout)

            backend = self.broker.get_results_backend()
            yield message.get_result(backend=backend, block=block, timeout=timeout)


def _resolve_read_quota(*values: int | None) -> int | None:
    candidates = [value for value in values if value is not None]
    if not candidates:
        return None

    quota = candidates[0]
    if any(value != quota for value in candidates[1:]):
        raise ValueError("conflicting group result read quota values")
    if isinstance(quota, bool) or not isinstance(quota, int) or quota < 0:
        raise ValueError("group result read quota must be a non-negative integer")
    return quota


def _coerce_group_result_cursor(
    cursor: GroupResultCursor | None,
    group_id: str,
    size: int,
) -> GroupResultCursor:
    if cursor is None:
        return GroupResultCursor(group_id=group_id, size=size)
    if not isinstance(cursor, GroupResultCursor):
        raise TypeError("group result cursor must be a GroupResultCursor")
    if cursor.group_id != group_id:
        raise ValueError("group result cursor belongs to a different group")
    if cursor.size != size:
        raise ValueError("group result cursor does not match this group's size")
    return cursor.clone()


class group:
    """Run a group of actors in parallel.

    Parameters:
      children(Iterator[Message|group|pipeline]): A sequence of
        messages, groups or pipelines.
      broker(Broker): The broker to run the group on.  Defaults to the
        current global broker.
    """

    def __init__(self, children, *, broker=None):
        self.children = list(children)
        self.broker = broker or get_broker()
        self.completion_callbacks = []
        self._result_group_id = uuid4().hex

    def __len__(self):
        """Returns the size of the group."""
        return len(self.children)

    def __str__(self):  # pragma: no cover
        return "group([%s])" % ", ".join(str(c) for c in self.children)

    def add_completion_callback(self, message):
        """Adds a completion callback to run once every job in this
        group has completed successfully.  Each group may have multiple completion
        callbacks.

        Important:
          If any job in the group does not complete successfully,
          the completion callback will not be run.

        Warning:
          This functionality is dependent upon the optional |GroupCallbacks|
          middleware.  If that's not set up correctly, then calling
          run after adding a callback will raise a RuntimeError.

        Parameters:
          message(Message)
        """
        self.completion_callbacks.append(message.asdict())

    @property
    def completed(self):
        """Returns True when all the jobs in the group have been
        completed.  Actors that don't store results are not counted,
        meaning this may be inaccurate if all or some of your actors
        don't store results.

        Raises:
          RuntimeError: If your broker doesn't have a result backend
            set up.
        """
        return self.completed_count == len(self)

    @property
    def completed_count(self):
        """Returns the total number of jobs that have been completed.
        Actors that don't store results are not counted, meaning this
        may be inaccurate if all or some of your actors don't store
        results.

        Raises:
          RuntimeError: If your broker doesn't have a result backend
            set up.

        Returns:
          int: The total number of results.
        """
        count = 0
        for child in self.children:
            try:
                if isinstance(child, group):
                    child.get_results()
                else:
                    child.get_result()
                count += 1
            except ResultMissing:
                pass

        return count

    def run(self, *, delay=None):
        """Run the actors in this group.

        Parameters:
          delay(int): The minimum amount of time, in milliseconds,
            each message in the group should be delayed by.

        Returns:
          group: This same group.
        """
        if self.completion_callbacks:
            from .middleware.group_callbacks import GroupCallbacks

            for middleware in self.broker.middleware:
                if isinstance(middleware, GroupCallbacks):
                    rate_limiter_backend = middleware.rate_limiter_backend
                    barrier_ttl = middleware.barrier_ttl
                    break
            else:
                raise RuntimeError(
                    "GroupCallbacks middleware not found! Did you forget "
                    "to set it up? It is required if you want to use "
                    "group callbacks."
                )

            # Generate a new completion uuid on every run so that if a
            # group is re-run, the barriers are all separate.
            # Re-using a barrier's name is an unsafe operation.
            completion_uuid = str(uuid4())
            completion_barrier = Barrier(rate_limiter_backend, completion_uuid, ttl=barrier_ttl)
            completion_barrier.create(len(self.children))

            children = []
            for child in self.children:
                if isinstance(child, group):
                    raise NotImplementedError

                elif isinstance(child, pipeline):
                    pipeline_children = child.messages[:]
                    pipeline_children[-1] = pipeline_children[-1].copy(
                        options={
                            "group_completion_uuid": completion_uuid,
                            "group_completion_callbacks": self.completion_callbacks,
                        }
                    )

                    children.append(pipeline(pipeline_children, broker=child.broker))

                else:
                    children.append(
                        child.copy(
                            options={
                                "group_completion_uuid": completion_uuid,
                                "group_completion_callbacks": self.completion_callbacks,
                            }
                        )
                    )
        else:
            children = self.children

        for child in children:
            if isinstance(child, (group, pipeline)):
                child.run(delay=delay)
            else:
                self.broker.enqueue(child, delay=delay)

        return self

    def get_results(
        self,
        *,
        block: bool = False,
        timeout: int | None = None,
        read_quota: int | None = None,
        cursor: GroupResultCursor | None = None,
        raise_on_failure: bool = True,
    ) -> Iterable[Any] | GroupResultPage:
        """Get the results of each job in the group.

        Parameters:
          block(bool): Whether or not to block until the results are stored.
          timeout(int): The maximum amount of time, in milliseconds,
            to wait for results when block is True.  Defaults to 10
            seconds.
          read_quota(int): Maximum number of unresolved positions to read
            in this call.  When set, a :class:`GroupResultPage` is returned
            instead of a generator and the returned cursor can be passed
            to the next call.
          cursor(GroupResultCursor): Continuation state from a previous
            page.  Terminal positions recorded by the cursor are not read
            again.
          raise_on_failure(bool): When True (the default), a task failure
            raises its original :class:`~dramatiq.results.ResultFailure`.
            When False, the failure is retained on the corresponding
            :class:`GroupResultItem`.

        Raises:
          ResultMissing: When block is False and the results aren't set.
          ResultTimeout: When waiting for results times out.
          ResultFailure: When a task result contains a stored failure.

        Returns:
          A result generator for the legacy query without a quota, or a
          :class:`GroupResultPage` when ``read_quota`` or ``cursor`` is set.
        """
        if read_quota is not None or cursor is not None:
            return self.get_results_page(
                block=block,
                timeout=timeout,
                read_quota=read_quota,
                cursor=cursor,
                raise_on_failure=raise_on_failure,
            )
        return self._iter_results(block=block, timeout=timeout)

    def _iter_results(self, *, block: bool = False, timeout: int | None = None):
        """Iterate over group results in the original child order."""
        deadline = None
        if timeout:
            deadline = time.monotonic() + timeout / 1000

        for child in self.children:
            if deadline:
                timeout = max(0, int((deadline - time.monotonic()) * 1000))

            if isinstance(child, group):
                yield list(child.get_results(block=block, timeout=timeout))
            elif isinstance(child, pipeline):
                yield child.get_result(block=block, timeout=timeout)
            else:
                backend = self.broker.get_results_backend()
                yield child.get_result(backend=backend, block=block, timeout=timeout)

    def get_results_page(
        self,
        *,
        read_quota: int | None = None,
        cursor: GroupResultCursor | None = None,
        block: bool = False,
        timeout: int | None = None,
        raise_on_failure: bool = True,
        read_budget: int | None = None,
        budget: int | None = None,
        limit: int | None = None,
    ) -> GroupResultPage:
        """Read an ordered page of already available group results.

        Unlike :meth:`get_results`, this method never lets one missing or
        slow position hide results that have already been stored at other
        positions.  Each call reads at most ``read_quota`` unresolved
        positions.  The returned :class:`GroupResultCursor` records the
        terminal positions and the first position that remains open; pass
        it to the next call to continue without querying settled items.

        Parameters:
          read_quota(int): Maximum number of unresolved positions to query
            during this call.  ``None`` scans every unresolved position.
          cursor(GroupResultCursor): Cursor returned by a previous page.
          block(bool): Whether to block while reading each position.
          timeout(int): Per-call deadline in milliseconds for blocking reads.
          raise_on_failure(bool): Raise the stored task failure unchanged
            when it is encountered.  Set this to False to collect the
            failure on its ordered :class:`GroupResultItem`.
          read_budget(int): Alias for ``read_quota``.
          budget(int): Alias for ``read_quota``.
          limit(int): Alias for ``read_quota``.

        Raises:
          ValueError: If quota values conflict or are invalid.
          TypeError: If the cursor has the wrong type.
          ResultTimeout: If a blocking read reaches its timeout.
          ResultFailure: If ``raise_on_failure`` is True and a task failed.

        Returns:
          GroupResultPage: Stable ordered items, values, and continuation
            cursor.
        """
        quota = _resolve_read_quota(read_quota, read_budget, budget, limit)
        state = _coerce_group_result_cursor(
            cursor,
            self._result_group_id,
            len(self.children),
        )
        backend = self.broker.get_results_backend()

        deadline = None
        if timeout:
            deadline = time.monotonic() + timeout / 1000

        resolved = set(state.resolved)
        values = dict(state.values)
        errors = dict(state.errors)
        current_items: dict[int, GroupResultItem] = {}
        reads = 0

        for index, child in enumerate(self.children):
            if index in resolved:
                continue
            if quota is not None and reads >= quota:
                break

            if deadline is not None:
                slot_timeout = max(0, int((deadline - time.monotonic()) * 1000))
            else:
                slot_timeout = timeout

            reads += 1
            try:
                value = self._read_page_child(
                    child,
                    backend,
                    block=block,
                    timeout=slot_timeout,
                )
            except ResultMissing:
                current_items[index] = GroupResultItem(index=index, status="pending")
                continue
            except ResultFailure as error:
                if raise_on_failure:
                    raise
                resolved.add(index)
                errors[index] = error
                current_items[index] = GroupResultItem(
                    index=index,
                    status="failed",
                    error=error,
                )
                continue

            resolved.add(index)
            values[index] = value
            current_items[index] = GroupResultItem(
                index=index,
                status="ready",
                value=value,
            )

        state.resolved = tuple(sorted(resolved))
        state.values = values
        state.errors = errors
        state.reads += reads

        items: list[GroupResultItem] = []
        for index in range(len(self.children)):
            if index in current_items:
                items.append(current_items[index])
            elif index in values:
                items.append(GroupResultItem(index=index, status="ready", value=values[index]))
            elif index in errors:
                items.append(GroupResultItem(index=index, status="failed", error=errors[index]))
            else:
                items.append(GroupResultItem(index=index, status="pending"))

        return GroupResultPage(
            items=tuple(items),
            cursor=state,
            read_quota=quota,
            reads=reads,
            group_id=self._result_group_id,
        )

    def _read_page_child(self, child, backend, *, block: bool, timeout: int | None):
        if isinstance(child, group):
            return list(child.get_results(block=block, timeout=timeout))
        if isinstance(child, pipeline):
            return child.get_result(block=block, timeout=timeout)
        return child.get_result(backend=backend, block=block, timeout=timeout)

    def wait(self, *, timeout=None):
        """Block until all the jobs in the group have finished or
        until the timeout expires.

        Parameters:
          timeout(int): The maximum amount of time, in ms, to wait.
            Defaults to 10 seconds.

        Raises:
          ResultTimeout: When waiting times out.
        """
        for _ in self.get_results(block=True, timeout=timeout):  # pragma: no cover
            pass
