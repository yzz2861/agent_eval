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
from typing import TYPE_CHECKING, Iterable
from uuid import uuid4

from .broker import get_broker
from .rate_limits import Barrier
from .results import ResultMissing

if TYPE_CHECKING:
    from .message import Message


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
        self._last_group_id = None
        self._run_group_ids = []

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
    def group_id(self):
        """The id of the most recently run generation of this group."""
        return self._last_group_id

    @property
    def run_ids(self):
        """The ids of every generation this group has run."""
        return list(self._run_group_ids)

    @property
    def group_ids(self):
        """Alias for :attr:`run_ids`."""
        return self.run_ids

    @property
    def cancelled(self):
        """Whether the most recent run of this group was cancelled."""
        return self.broker.is_group_cancelled(self._last_group_id)

    @property
    def cancel_reason(self):
        """The reason attached to the most recent cancellation, if any."""
        return self.broker.get_group_cancellation_reason(self._last_group_id)

    @property
    def cancellation_reason(self):
        """Alias for :attr:`cancel_reason`."""
        return self.cancel_reason

    @property
    def reason(self):
        """Alias for :attr:`cancel_reason`."""
        return self.cancel_reason

    @property
    def cancellation(self):
        """A snapshot of the most recent run's cancellation record."""
        return self.get_cancellation()

    @property
    def calls(self):
        """The actor call table for the most recent run."""
        return self.get_actor_calls()

    @property
    def actor_calls(self):
        """Alias for :attr:`calls`."""
        return self.calls

    @property
    def call_table(self):
        """Alias for :attr:`calls`."""
        return self.calls

    @property
    def execution_table(self):
        """Alias for :attr:`calls`."""
        return self.calls

    @property
    def actor_call_table(self):
        """Alias for :attr:`calls`."""
        return self.calls

    def cancel(self, reason=None):
        """Cancel the most recent run of this group.

        Cancellation is idempotent.  Actors that have already started are
        allowed to finish and record their results; queued messages, retries
        and pipeline successors are prevented from starting and carry the
        same ``reason`` in the cancellation record.

        Returns:
          dict: A snapshot of the cancellation record, or ``None`` when
          the group has not been run yet.
        """
        return self.broker.cancel_group(self._last_group_id, reason)

    # Convenience aliases for withdrawal/revocation terminology.
    revoke = cancel
    withdraw = cancel

    def is_cancelled(self):
        """Whether the most recent run of this group was cancelled."""
        return self.cancelled

    def get_cancellation(self, group_id=None):
        """Get the cancellation record for this group run."""
        group_id = group_id or self._last_group_id
        return self.broker.get_group_cancellation(group_id)

    def get_cancellations(self):
        """Get cancellation records for every run of this group."""
        return {run_id: self.broker.get_group_cancellation(run_id) for run_id in self._run_group_ids}

    def get_actor_calls(self, group_id=None):
        """Get the actual actor call table for this group run."""
        group_id = group_id or self._last_group_id
        return self.broker.get_actor_calls(group_id)

    def get_calls(self, group_id=None):
        """Alias for :meth:`get_actor_calls`."""
        return self.get_actor_calls(group_id)

    def get_cancel_reason(self, group_id=None):
        """Get the cancellation reason for this group run."""
        group_id = group_id or self._last_group_id
        return self.broker.get_group_cancellation_reason(group_id)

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
        group_id = str(uuid4())
        self._last_group_id = group_id
        self._run_group_ids.append(group_id)
        return self._run(group_id, delay=delay)

    def _run(self, group_id, *, delay=None):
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

            # Each run gets a new group id, so re-running a group never
            # re-uses a barrier name or inheritance cancellation state.
            completion_barrier = Barrier(rate_limiter_backend, group_id, ttl=barrier_ttl)
            completion_barrier.create(len(self.children))

            children = []
            for child in self.children:
                if isinstance(child, group):
                    raise NotImplementedError

                elif isinstance(child, pipeline):
                    pipeline_children = [
                        message.copy(
                            options={
                                "group_id": group_id,
                                "group_completion_uuid": group_id,
                            }
                        )
                        for message in child.messages
                    ]
                    pipeline_children[-1] = pipeline_children[-1].copy(
                        options={
                            "group_completion_uuid": group_id,
                            "group_completion_callbacks": self.completion_callbacks,
                        }
                    )

                    children.append(pipeline(pipeline_children, broker=child.broker))

                else:
                    children.append(
                        child.copy(
                            options={
                                "group_id": group_id,
                                "group_completion_uuid": group_id,
                                "group_completion_callbacks": self.completion_callbacks,
                            }
                        )
                    )
        else:
            children = []
            for child in self.children:
                if isinstance(child, group):
                    children.append(child)
                elif isinstance(child, pipeline):
                    children.append(
                        pipeline(
                            [
                                message.copy(
                                    options={
                                        "group_id": group_id,
                                        "group_completion_uuid": group_id,
                                    }
                                )
                                for message in child.messages
                            ],
                            broker=child.broker,
                        )
                    )
                else:
                    children.append(
                        child.copy(
                            options={
                                "group_id": group_id,
                                "group_completion_uuid": group_id,
                            }
                        )
                    )

        self.broker.register_group_run(group_id, _iter_group_messages(children))

        for child in children:
            if self.broker.is_group_cancelled(group_id):
                reason = self.broker.get_group_cancellation_reason(group_id)
                for message in _iter_group_messages([child]):
                    if message.options.get("group_id"):
                        self.broker.record_group_message_not_emitted(message, kind="group", reason=reason)
                continue

            if isinstance(child, group):
                child._last_group_id = group_id
                child._run(group_id, delay=delay)
            elif isinstance(child, pipeline):
                child.run(delay=delay)
                if child.messages:
                    self.broker.record_group_message_emitted(child.messages[0])
            else:
                self.broker.enqueue(child, delay=delay)
                self.broker.record_group_message_emitted(child)

        return self

    def get_results(self, *, block=False, timeout=None):
        """Get the results of each job in the group.

        Parameters:
          block(bool): Whether or not to block until the results are stored.
          timeout(int): The maximum amount of time, in milliseconds,
            to wait for results when block is True.  Defaults to 10
            seconds.

        Raises:
          ResultMissing: When block is False and the results aren't set.
          ResultTimeout: When waiting for results times out.

        Returns:
          A result generator.
        """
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


def _iter_group_messages(children):
    """Yield every message that will be part of a prepared group run."""
    for child in children:
        if isinstance(child, group):
            yield from _iter_group_messages(child.children)
        elif isinstance(child, pipeline):
            yield from child.messages
        else:
            yield child
