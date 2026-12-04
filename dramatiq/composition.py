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

import inspect
import time
from collections.abc import Iterable as IterableABC
from collections.abc import Mapping
from typing import TYPE_CHECKING, Any, Iterable
from uuid import uuid4

from .broker import get_broker
from .rate_limits import Barrier
from .results import ResultMissing

if TYPE_CHECKING:
    from .message import Message


_MISSING = object()


class BranchRule:
    """A named rule that selects one branch of a composition.

    Rules may either be given an explicit case mapping, or a callable
    that returns the case key.  Callables are invoked with a
    :class:`BranchContext` when they accept an argument.
    """

    def __init__(self, name: str | None, cases=None, *, select=None, default: Any = _MISSING):
        self.name = name
        self.cases = cases
        self.select = select
        self.default = default

    def resolve_key(self, context: BranchContext) -> str:
        if self.select is None:
            raise ValueError("Branch rule %r does not define a selection callable." % (self.name,))
        if not callable(self.select):
            return self.select
        return _call_selector(self.select, context)


class BranchContext:
    """Information made available to a branch rule's selector."""

    def __init__(self, rule: BranchRule | None, message: Message | None, messages: list[Message]):
        self.rule = rule
        self.message = message
        self.messages = messages

    @property
    def previous(self) -> Message | None:
        return self.message

    def __getitem__(self, name: str) -> Any:
        if self.message is None:
            raise KeyError(name)
        return self.message.options[name]

    def __getattr__(self, name: str) -> Any:
        message = self.__dict__.get("message")
        if message is None:
            raise AttributeError(name)
        return getattr(message, name)


#: Registered, named branch rules.  Branch descriptors look their rule
#: up at composition time so that changes made afterwards cannot affect
#: messages that have already been composed.
branch_rules: dict[str, BranchRule] = {}


def register_branch(
    name: str | BranchRule,
    cases=None,
    *args,
    select=None,
    selector=None,
    branches=None,
    default: Any = _MISSING,
) -> BranchRule:
    """Register a branch rule under ``name`` and return it.

    Parameters:
      name(str): The name used to refer to this rule.
      cases(Mapping[str, Composition]): The compositions keyed by case
        name.  A callable may be passed instead, in which case it is
        used as the selector.
      select(callable): A callable that returns the selected case key.
      default(Composition): The composition to use when the selected
        key is not present in ``cases``.
    """
    if isinstance(name, BranchRule):
        registered = name
        name = registered.name
        if cases is None:
            cases = registered.cases
        if select is None:
            select = registered.select
        if default is _MISSING:
            default = registered.default

    if not isinstance(name, str):
        raise TypeError("Branch rule names must be strings.")

    if branches is not None:
        cases = branches
    for arg in args:
        if callable(arg) and select is None and selector is None:
            select = arg
        elif isinstance(arg, Mapping) and cases is None:
            cases = arg
        else:
            raise TypeError("Unexpected positional branch rule argument: %r" % (arg,))

    if selector is not None and select is None:
        select = selector

    if cases is not None and callable(cases) and select is None:
        select, cases = cases, None
    if cases is not None and not isinstance(cases, Mapping) and not callable(cases):
        cases = {name: cases}

    rule = BranchRule(name, cases, select=select, default=default)
    branch_rules[name] = rule
    return rule


def unregister_branch(name: str) -> None:
    """Remove a previously-registered branch rule."""
    branch_rules.pop(name, None)


def get_branch_rule(name: str) -> BranchRule:
    """Look up a registered branch rule by name."""
    try:
        return branch_rules[name]
    except KeyError:
        raise KeyError("No branch rule named %r is registered." % (name,)) from None


def clear_branch_rules() -> None:
    """Remove all registered branch rules."""
    branch_rules.clear()


# Common aliases so the feature is easy to discover.
register_branch_rule = register_branch
unregister_branch_rule = unregister_branch


def _call_selector(selector, context: BranchContext):
    """Invoke a selector with as much of the branch context as it wants."""
    try:
        signature = inspect.signature(selector)
    except (TypeError, ValueError):
        return selector(context)

    positional = [
        parameter
        for parameter in signature.parameters.values()
        if parameter.kind in (parameter.POSITIONAL_ONLY, parameter.POSITIONAL_OR_KEYWORD)
    ]
    has_varargs = any(parameter.kind is parameter.VAR_POSITIONAL for parameter in signature.parameters.values())

    if not positional and not has_varargs:
        return selector()
    if len(positional) == 1 or has_varargs:
        return selector(context)
    if len(positional) == 2:
        return selector(context.message, context.messages)
    return selector(context, context.messages)


def _flatten_composition(composition, messages: list[Message] | None = None) -> list[Message]:
    """Return copies of all messages described by ``composition``."""
    from .message import Message

    messages = messages if messages is not None else []
    if isinstance(composition, Message):
        return [composition.copy()]
    if isinstance(composition, pipeline):
        return [message.copy() for message in composition.messages]
    if isinstance(composition, branch):
        _, selected = composition.resolve(messages)
        return [message.copy() for message in selected]
    if isinstance(composition, (str, bytes)):
        raise TypeError("Branch cases must be messages, pipelines, branches, or iterables of those.")
    if isinstance(composition, IterableABC):
        flattened = []
        for child in composition:
            flattened.extend(_flatten_composition(child, messages + flattened))
        return flattened
    raise TypeError("Unsupported branch case %r." % (composition,))


def _expand_pipe_target(target: dict[str, Any]) -> list[Message]:
    """Reconstruct a message chain from a persisted ``pipe_target``."""
    from .message import Message

    messages = []
    seen = set()
    while target is not None:
        message = Message(**target)
        if message.message_id in seen:
            break
        seen.add(message.message_id)
        messages.append(message.copy())
        target = message.options.get("pipe_target")

    return messages


class branch:
    """Select one of several continuation compositions.

    A branch can be placed anywhere a message or pipeline can be placed
    inside a :class:`pipeline`.  The selected path is resolved while the
    pipeline is being composed and is stored in the preceding message's
    options, alongside ``pipe_target``.  Later changes to the registered
    rule therefore cannot change messages that have already been
    composed.

    Parameters:
      rule(str|BranchRule|Mapping): A registered rule name, a
        :class:`BranchRule` instance, or a case mapping.  When a mapping
        is given, the mapping *is* the case mapping.
      key(str): Explicitly select a case.  When omitted, the rule's
        selector is used.
      cases(Mapping[str, Composition]): An explicit case mapping that
        overrides the one registered with the rule.
      default(Composition): The composition to use when the selected
        key has no case.  Defaults to raising an error.
      option(str): Read the selected key from this option on the
        preceding message when no explicit key or selector is set.
      select(callable): An explicit selector for this descriptor.
    """

    def __init__(
        self,
        rule=None,
        *args,
        key: str | None = None,
        cases=None,
        default: Any = _MISSING,
        option: str | None = None,
        select=None,
        **kwargs,
    ):
        if cases is None and "branches" in kwargs:
            cases = kwargs.pop("branches")
        if key is None and "value" in kwargs:
            key = kwargs.pop("value")
        if select is None and "selector" in kwargs:
            select = kwargs.pop("selector")
        if "name" in kwargs:
            name = kwargs.pop("name")
            if name is not None:
                rule = name if rule is None else rule

        for arg in args:
            if isinstance(arg, str):
                if key is None:
                    key = arg
            elif isinstance(arg, Mapping):
                if cases is None:
                    cases = arg
            elif isinstance(arg, BranchRule):
                rule = arg
            else:
                kwargs.setdefault("case", arg)

        if kwargs:
            unexpected = ", ".join(sorted(kwargs))
            raise TypeError("Unexpected branch argument(s): %s" % unexpected)

        self.rule: BranchRule | None = None
        self.name: str | None = None
        if isinstance(rule, BranchRule):
            self.rule = rule
            self.name = rule.name
        elif isinstance(rule, str):
            self.name = rule
        elif isinstance(rule, Mapping):
            if cases is None:
                cases = rule
            self.rule = BranchRule(None, cases)
        elif rule is not None:
            self.rule = BranchRule(None, cases, select=rule)
        elif cases is not None:
            self.rule = BranchRule(None, cases)

        if self.rule is not None and self.name is None:
            self.name = self.rule.name

        self.key = key
        self.cases = cases if cases is not None else (self.rule.cases if self.rule else None)
        self.default = default
        self.option = option
        self.select = select if select is not None else (self.rule.select if self.rule else None)

    def __len__(self):
        return 1

    def __or__(self, other):
        """Append another composition after the selected branch."""
        return pipeline([self, other])

    def resolve(self, messages: list[Message], *, message: Message | None = None) -> tuple[Any, list[Message]]:
        """Resolve this branch to ``(selected_key, messages)``."""
        rule = self.rule
        if rule is None and self.name is not None:
            rule = branch_rules.get(self.name)

        cases = self.cases
        if cases is None and rule is not None:
            cases = rule.cases
        if cases is None:
            raise ValueError("Branch %r does not define any cases." % (self.name,))

        context_message = message if message is not None else (messages[-1] if messages else None)
        selected = self.key
        if selected is None and self.option is not None and context_message is not None:
            selected = _lookup_option(context_message, self.option)
        if selected is None and callable(self.select):
            selected = _call_selector(self.select, BranchContext(rule, context_message, messages))
        elif selected is None and self.select is not None:
            selected = self.select
        elif selected is None and rule is not None and rule.select is not None:
            selected = rule.resolve_key(BranchContext(rule, context_message, messages))
        if selected is None and context_message is not None:
            selected = _lookup_branch_option(context_message)
        if selected is None:
            if len(cases) == 1:
                selected = next(iter(cases))
            else:
                raise ValueError("Branch %r did not select a case." % (self.name,))

        default = self.default
        if default is _MISSING and rule is not None:
            default = rule.default
        if selected in cases:
            case = cases[selected]
        elif default is not _MISSING:
            case = default
        else:
            raise KeyError("Branch %r has no case %r." % (self.name, selected))

        return selected, _flatten_composition(case, messages)


def _lookup_option(message: Message, name: str):
    if name in message.options:
        return message.options[name]
    if name in message.kwargs:
        return message.kwargs[name]
    return None


def _lookup_branch_option(message: Message):
    for name in ("pipe_branch_key", "branch_key", "branch"):
        value = message.options.get(name)
        if isinstance(value, str):
            return value
    return None


class pipeline:
    """Chain actors together, passing the result of one actor to the
    next one in line.

    Parameters:
      children(Iterable[Message|pipeline|branch]): A sequence of
        messages, pipelines, or branches.  Child pipelines are
        flattened into the resulting pipeline and branches are resolved
        against their registered rules.
      broker(Broker): The broker to run the pipeline on.  Defaults to
        the current global broker.
    """

    messages: list[Message]

    def __init__(self, children: Iterable[Message | pipeline | branch], *, broker=None):
        self.broker = broker or get_broker()
        messages: list[Message]
        self.messages = messages = []

        for child in children:
            if isinstance(child, branch):
                previous = messages[-1] if messages else None

                # If this message was composed before, it already carries
                # the path that was selected for it.  Never replace that
                # selection with one computed from current rules.
                held = (
                    previous is not None
                    and "pipe_target" in previous.options
                    and previous.options.get("pipe_branch_key") is not None
                )
                if held:
                    selected_key = previous.options["pipe_branch_key"]
                    selected_messages = _expand_pipe_target(previous.options["pipe_target"])
                else:
                    selected_key, selected_messages = child.resolve(messages)

                if previous is not None:
                    if held:
                        previous.options.setdefault("pipe_branch", child.name)
                        previous.options.setdefault("pipe_branch_key", selected_key)
                        previous.options.setdefault("pipe_branch_selection", selected_key)
                    else:
                        previous.options["pipe_branch"] = child.name
                        previous.options["pipe_branch_key"] = selected_key
                        previous.options["pipe_branch_selection"] = selected_key

                messages.extend(message.copy() for message in selected_messages)
            elif isinstance(child, pipeline):
                messages.extend(message.copy() for message in child.messages)
            else:
                messages.append(child.copy())

        for message, next_message in zip(messages, messages[1:]):
            if "pipe_target" in message.options and "pipe_branch_key" in message.options:
                continue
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

    def resume(self, message=None, *, delay=None):
        """Continue a pipeline from an already-held message.

        Messages that have already been composed keep their persisted
        ``pipe_target`` (and branch selection), even if the registered
        branch rule has changed since then.

        Parameters:
          message(Message): The message to enqueue.  Defaults to the
            first message in this pipeline.
          delay(int): The minimum amount of time, in milliseconds, to
            delay the message by.

        Returns:
          pipeline: Itself.
        """
        if message is None:
            message = self.messages[0]

        delay = max(delay or 0, message.options.get("delay") or 0) or None
        self.broker.enqueue(message, delay=delay)
        return self

    continue_from = resume
    resume_from = resume
    run_from = resume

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


# Alternate spellings for callers that prefer class-style composition names.
Branch = branch
branch_rule = branch
branch_registry = branch_rules
route = branch
select = branch
switch = branch
