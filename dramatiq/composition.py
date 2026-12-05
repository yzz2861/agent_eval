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

import dataclasses
import time
from typing import TYPE_CHECKING, Any, Callable, Iterable, Optional
from uuid import uuid4

from .broker import get_broker
from .rate_limits import Barrier
from .results import ResultFailure, ResultMissing, ResultValidationError

if TYPE_CHECKING:
    from .message import Message

    SlotValidator = Callable[[Any], bool]
else:
    SlotValidator = Callable

_UNSET = object()


@dataclasses.dataclass
class ResultSlot:
    """An explicitly positioned message result in a group.

    Parameters:
      position: The logical result position. Tuples are preserved and
        integers are treated as a one-dimensional position.
      message: The message, group or pipeline that produces the result.
      validator: An optional predicate that must accept a completed
        result before it is exposed as a completed slot value.
      expected_version: An optional application-level result version.
        Results carrying a different ``result_version`` option are
        rejected even when the replacing message has completed.
    """

    position: Any
    message: Any
    validator: Optional[SlotValidator] = None
    expected_version: Any = None
    attempt: int = dataclasses.field(default=0, compare=False)

    def __post_init__(self):
        if not isinstance(self.position, tuple):
            self.position = (self.position,)

    def copy(self):
        return dataclasses.replace(self)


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

    Plain children retain Dramatiq's ordered group behavior. Children
    wrapped in :class:`ResultSlot` additionally get stable positions,
    application-level version checks, per-slot validation and partial
    reads.

    Parameters:
      children(Iterator[Message|group|pipeline|ResultSlot]): A sequence
        of messages, groups, pipelines or result slots.
      broker(Broker): The broker to run the group on.  Defaults to the
        current global broker.
      validators(Callable|dict[Any, Callable]): An optional validator
        for all slots, or a mapping from slot position to validator.
    """

    def __init__(self, children, *, broker=None, validators=None):
        self.children = []
        self.broker = broker or get_broker()
        self.completion_callbacks = []
        self.slots = {}
        self.slot_mode = False

        children = list(children)
        explicit_slots = [isinstance(child, ResultSlot) for child in children]
        has_explicit_slots = any(explicit_slots)
        all_are_explicit_slots = all(explicit_slots) if explicit_slots else False
        if has_explicit_slots and not all_are_explicit_slots:
            raise TypeError("Groups cannot mix ResultSlot and non-slot children.")

        if validators is not None and not callable(validators):
            validators = dict(validators)

        if has_explicit_slots:
            self.slot_mode = True
            for index, child in enumerate(children):
                slot = child.copy()
                validator = self._lookup_validator(validators, slot.position)
                if validator is not None:
                    slot.validator = validator
                self._set_slot(slot, index, slot.message)
        elif validators is not None:
            self.slot_mode = True
            for index, child in enumerate(children):
                slot = ResultSlot((index,), child, self._lookup_validator(validators, (index,)))
                self._set_slot(slot, index, child)
        else:
            self.children = children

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

    @staticmethod
    def _lookup_validator(validators, position):
        if validators is None:
            return None
        if callable(validators):
            return validators
        if position in validators:
            return validators[position]
        if len(position) == 1 and position[0] in validators:
            return validators[position[0]]
        return None

    def _set_slot(self, slot, index, child):
        if slot.position in self.slots:
            raise ValueError("Duplicate result slot position: %r" % (slot.position,))
        self.slots[slot.position] = slot
        self.children.insert(index, child)

    @staticmethod
    def _deadline_timeout(deadline):
        if deadline is None:
            return None
        return max(0, int((deadline - time.monotonic()) * 1000))

    @staticmethod
    def _mark_slot_message(message, slot):
        marked_version = message.options.get(
            "result_version",
            message.options.get("group_slot_version", slot.expected_version),
        )
        return message.copy(
            options={
                "group_slot_position": slot.position,
                "group_slot_attempt": slot.attempt,
                "group_slot_version": marked_version,
                "result_version": marked_version,
            }
        )

    def _mark_slot_child(self, child, slot):
        if isinstance(child, pipeline):
            marked_messages = []
            for message in child.messages:
                if message is child.messages[-1]:
                    marked_messages.append(self._mark_slot_message(message, slot))
                else:
                    marked_messages.append(message)
            return pipeline(marked_messages, broker=child.broker)
        if isinstance(child, group):
            marked_group = group(
                [self._mark_slot_child(inner_child, slot) for inner_child in child.children],
                broker=child.broker,
            )
            marked_group.slot_mode = child.slot_mode
            return marked_group
        return self._mark_slot_message(child, slot)

    def _prepared_children(self):
        if not self.slot_mode:
            return self.children

        prepared = []
        for child in self.children:
            slot = next(slot for slot in self.slots.values() if slot.message is child)
            prepared.append(self._mark_slot_child(child, slot))
        return prepared

    def _terminal_messages(self, child):
        if isinstance(child, pipeline):
            yield from self._terminal_messages(child.messages[-1])
        elif isinstance(child, group):
            for inner_child in child.children:
                yield from self._terminal_messages(inner_child)
        else:
            yield child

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
        if self.slot_mode:
            return len(self.get_partial_results())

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

    def _get_slot_result(self, slot, *, block=False, timeout=None):
        child = self._mark_slot_child(slot.message, slot)
        backend = self.broker.get_results_backend()

        if isinstance(child, (group, pipeline)):
            result = child.get_result(block=block, timeout=timeout)
        else:
            result = child.get_result(backend=backend, block=block, timeout=timeout)

        for terminal_message in self._terminal_messages(child):
            slot_attempt = terminal_message.options.get("group_slot_attempt")
            if slot_attempt != slot.attempt:
                raise ResultValidationError(
                    "Result for slot %r is from attempt %r but attempt %r is current."
                    % (slot.position, slot_attempt, slot.attempt),
                    slot=slot,
                    result=None,
                )

            message_version = terminal_message.options.get(
                "result_version",
                terminal_message.options.get("group_slot_version"),
            )
            if slot.expected_version is not None and message_version != slot.expected_version:
                error = ResultValidationError(
                    "Result for slot %r has version %r but %r was expected."
                    % (slot.position, message_version, slot.expected_version),
                    slot=slot,
                    result=result,
                )
                raise error

        if slot.validator is not None and not slot.validator(result):
            raise ResultValidationError(
                "Result for slot %r failed validation." % (slot.position,),
                slot=slot,
                result=result,
            )

        return result

    def get_slot_result(self, position, *, block=False, timeout=None):
        """Get the validated result for one explicitly declared slot.

        Missing, failed, stale and invalid results are never returned
        as a completed value. Non-blocking reads raise
        :class:`ResultMissing` for slots without an accepted result.
        """
        if not self.slot_mode:
            raise RuntimeError("This group does not use result slots.")
        if not isinstance(position, tuple):
            position = (position,)
        return self._get_slot_result(self.slots[position], block=block, timeout=timeout)

    def get_partial_results(self):
        """Return a mapping of position to every currently accepted result.

        Slots that are missing, failed, stale or invalid are omitted,
        so pending intermediate values are not exposed as completed
        values.
        """
        results = {}
        if not self.slot_mode:
            return results

        for position, slot in self.slots.items():
            try:
                results[position] = self._get_slot_result(slot)
            except (ResultFailure, ResultMissing, ResultValidationError):
                continue
        return results

    def get_slot_statuses(self):
        """Return the current status of each explicitly declared slot."""
        statuses = {}
        for position, slot in self.slots.items():
            try:
                self._get_slot_result(slot)
            except ResultValidationError:
                statuses[position] = "invalid"
            except ResultMissing:
                statuses[position] = "missing"
            except Exception as exception:
                statuses[position] = "failed: " + type(exception).__name__
            else:
                statuses[position] = "complete"
        return statuses

    def get_slots(self):
        """Return a copy of the current slots keyed by declared position."""
        return dict(self.slots)

    def get_missing_slots(self):
        """Return positions whose current attempt has no readable result."""
        return [position for position, status in self.get_slot_statuses().items() if status == "missing"]

    def get_invalid_slots(self):
        """Return positions whose latest result failed version or format checks."""
        return [position for position, status in self.get_slot_statuses().items() if status == "invalid"]

    def get_incomplete_slots(self):
        """Return positions without an accepted completed result."""
        return [position for position, status in self.get_slot_statuses().items() if status != "complete"]

    def update_slot(
        self,
        position,
        message,
        *,
        validator=_UNSET,
        expected_version=_UNSET,
        run=False,
        delay=None,
    ):
        """Replace one slot without changing or clearing other slots."""
        if not self.slot_mode:
            raise RuntimeError("This group does not use result slots.")
        if not isinstance(position, tuple):
            position = (position,)

        old_slot = self.slots[position]
        new_slot = ResultSlot(
            position,
            message,
            old_slot.validator if validator is _UNSET else validator,
            old_slot.expected_version if expected_version is _UNSET else expected_version,
            old_slot.attempt + 1,
        )
        self.slots[position] = new_slot

        index = self.children.index(old_slot.message)
        self.children[index] = message

        marked_message = self._mark_slot_child(message, new_slot)
        if run:
            if isinstance(marked_message, (group, pipeline)):
                marked_message.run(delay=delay)
            else:
                self.broker.enqueue(marked_message, delay=delay)
        return self

    replace_slot = update_slot

    def run(self, *, delay=None):
        """Run the actors in this group.

        Parameters:
          delay(int): The minimum amount of time, in milliseconds,
            each message in the group should be delayed by.

        Returns:
          group: This same group.
        """
        children = self._prepared_children()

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

            callback_children = []
            for child in children:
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

                    callback_children.append(pipeline(pipeline_children, broker=child.broker))

                else:
                    callback_children.append(
                        child.copy(
                            options={
                                "group_completion_uuid": completion_uuid,
                                "group_completion_callbacks": self.completion_callbacks,
                            }
                        )
                    )
            children = callback_children

        for child in children:
            if isinstance(child, (group, pipeline)):
                child.run(delay=delay)
            else:
                self.broker.enqueue(child, delay=delay)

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
        if self.slot_mode:
            yield from self._get_slot_results(block=block, timeout=timeout)
            return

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

    def get_result(self, *, block=False, timeout=None):
        """Get all group results in their declared logical shape."""
        results = list(self.get_results(block=block, timeout=timeout))
        if not self.slot_mode:
            return results
        return self._shape_results(dict(zip(self.slots.keys(), results)))

    def _get_slot_results(self, *, block=False, timeout=None):
        deadline = None
        if timeout:
            deadline = time.monotonic() + timeout / 1000

        for slot in self.slots.values():
            slot_timeout = self._deadline_timeout(deadline)
            yield self._get_slot_result(slot, block=block, timeout=slot_timeout)

    @staticmethod
    def _shape_results(values):
        positions = list(values)
        if all(len(position) == 1 for position in positions):
            return [values[position] for position in sorted(positions)]

        row_indices = sorted({position[0] for position in positions})
        shaped = []
        for row_index in row_indices:
            row_positions = sorted(position for position in positions if position[0] == row_index)
            if all(len(position) == 2 for position in row_positions):
                shaped.append([values[position] for position in row_positions])
            else:
                shaped.append({position[1:]: values[position] for position in row_positions})
        return shaped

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
