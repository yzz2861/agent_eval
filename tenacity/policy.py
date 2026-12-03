# Copyright 2016-2021 Julien Danjou
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
# http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
"""Declarative retry policy groups and switching.

A :class:`RetryPolicy` bundles the three strategies that describe one retry
behaviour: whether a failure is retryable, when to stop, and how long to wait.
A :class:`PolicySwitch` routes a failure to one of those policies and records
the routing decision on the :class:`~tenacity.RetryCallState`.
"""

import copy
import inspect
import typing
from datetime import timedelta

from tenacity._utils import override
from tenacity.retry import (
    RetryBaseT,
    retry_base,
    retry_if_exception_type,
)
from tenacity.stop import StopBaseT, stop_after_attempt, stop_never
from tenacity.wait import WaitBaseT, wait_fixed, wait_none

if typing.TYPE_CHECKING:
    from tenacity import RetryCallState


_unset = object()

#: Reasons exposed through ``RetryCallState.stop_reason``.
STOP_REASON_STOP_CONDITION = "stop_condition"
STOP_REASON_NOT_RETRYABLE = "not_retryable"
STOP_REASON_NO_POLICY = "no_policy"
STOP_REASON_SUCCESS = "success"
STOP_REASON_RETRY = "retry"


class RetryPolicy:
    """One declarative retry policy.

    A policy does not have to be tied to a name, but names are required when a
    policy switch is configured with a mapping or when transitions refer to a
    policy by name.

    ``retry`` decides whether a failure belongs to this policy.  ``stop`` and
    ``wait`` are evaluated against a state whose ``attempt_number`` is local to
    this policy, so time spent under another policy does not consume this
    policy's business attempt budget.

    ``next`` (also accepted as ``next_policy`` / ``switch_to``) can be a policy
    name, a :class:`RetryPolicy`, or a callable returning either.  It records
    which policy the next attempt will use; by default the policy selected for
    the current failure remains selected.
    """

    def __init__(
        self,
        name: str | None = None,
        retry: RetryBaseT | object = _unset,
        stop: StopBaseT | object = _unset,
        wait: WaitBaseT | object = _unset,
        before: typing.Callable[["RetryCallState"], typing.Any] | None = None,
        after: typing.Callable[["RetryCallState"], typing.Any] | None = None,
        before_sleep: typing.Callable[["RetryCallState"], typing.Any] | None = None,
        next: object = _unset,
        next_policy: object = _unset,
        switch_to: object = _unset,
        reason: str | None = None,
        stop_reason: str | None = None,
        **extra: typing.Any,
    ) -> None:
        if isinstance(name, dict):
            values = dict(name)
            name = typing.cast("str | None", values.pop("name", None))
            for key, value in values.items():
                if key == "retry" or key in (
                    "retry_if",
                    "retry_when",
                    "when",
                    "match",
                    "predicate",
                ):
                    retry = value
                elif key == "stop" or key in (
                    "stop_when",
                    "stop_condition",
                    "stop_if",
                ):
                    stop = value
                elif key in ("attempts", "max_attempts"):
                    stop = stop_after_attempt(int(value))
                elif key == "wait" or key in ("wait_for", "wait_seconds", "delay"):
                    wait = (
                        wait_fixed(value)
                        if isinstance(value, (int, float, timedelta))
                        else value
                    )
                elif key in ("next", "next_policy", "switch_to"):
                    next = value
                elif key in ("reason", "stop_reason"):
                    if key == "reason":
                        reason = value
                    else:
                        stop_reason = value
                elif key in ("before", "after", "before_sleep"):
                    extra.setdefault(key, value)
                else:
                    extra.setdefault(key, value)

        if retry is _unset:
            for alias in ("retry_if", "retry_when", "when", "match", "predicate"):
                if alias in extra:
                    retry = extra.pop(alias)
                    break
        if stop is _unset:
            for alias in ("attempts", "max_attempts"):
                if alias in extra:
                    stop = stop_after_attempt(int(extra.pop(alias)))
                    break
        if wait is _unset:
            for alias in ("wait_for", "delay", "wait_seconds"):
                if alias in extra:
                    value = extra.pop(alias)
                    wait = (
                        wait_fixed(value)
                        if isinstance(value, (int, float, timedelta))
                        else value
                    )
                    break

        self.name = name
        self._retry_set = retry is not _unset
        self._stop_set = stop is not _unset
        self._wait_set = wait is not _unset
        self.retry: RetryBaseT = (
            retry_if_exception_type()
            if retry is _unset
            else typing.cast("RetryBaseT", retry)
        )
        self.stop: StopBaseT = (
            stop_never if stop is _unset else typing.cast("StopBaseT", stop)
        )
        self.wait: WaitBaseT = (
            wait_none() if wait is _unset else typing.cast("WaitBaseT", wait)
        )
        self.before = before if before is not None else extra.get("before")
        self.after = after if after is not None else extra.get("after")
        self.before_sleep = (
            before_sleep if before_sleep is not None else extra.get("before_sleep")
        )

        if next is _unset and next_policy is not _unset:
            next = next_policy
        if next is _unset and switch_to is not _unset:
            next = switch_to
        self.next = None if next is _unset else next
        self.stop_reason = stop_reason if stop_reason is not None else reason

        for key in extra:
            if key not in ("before", "after", "before_sleep"):
                raise TypeError(
                    f"RetryPolicy() got an unexpected keyword argument {key!r}"
                )

    @property
    def label(self) -> str:
        """Stable name used in diagnostics."""
        if self.name is not None:
            return self.name
        return f"policy-{id(self):x}"

    @property
    def retry_configured(self) -> bool:
        return self._retry_set

    @property
    def stop_configured(self) -> bool:
        return self._stop_set

    @property
    def wait_configured(self) -> bool:
        return self._wait_set

    def __str__(self) -> str:
        return self.label

    def __repr__(self) -> str:
        return (
            f"RetryPolicy(name={self.name!r}, retry={self.retry!r}, "
            f"stop={self.stop!r}, wait={self.wait!r})"
        )

    # Comparing a policy with its name makes the common "current_policy ==
    # 'slow'" assertion work without forcing callers to go through .name.
    def __eq__(self, other: object) -> bool:
        if isinstance(other, str):
            return self.name == other or self.label == other
        return self is other

    def __hash__(self) -> int:
        return id(self)

    @classmethod
    def from_value(cls, value: "PolicyValue", name: str | None = None) -> "RetryPolicy":
        """Build a policy from a mapping, a strategy trio, or a policy."""
        if isinstance(value, cls):
            if value.name is None and name is not None:
                value.name = name
            return value
        if isinstance(value, dict):
            values = dict(value)
            if name is not None and "name" not in values:
                values["name"] = name
            return cls(values)
        # A bare callable/strategy is treated as the ``retry`` predicate.
        retry = value
        return cls(name=name, retry=typing.cast("RetryBaseT", retry))


PolicyValue = RetryPolicy | dict[str, typing.Any] | RetryBaseT


class PolicyCollection(list[RetryPolicy]):
    """An ordered policy list that also supports lookup by policy name."""

    def __getitem__(self, key: int | slice | str) -> RetryPolicy | list[RetryPolicy]:
        if isinstance(key, str):
            for policy in self:
                if policy.label == key or policy.name == key:
                    return policy
            raise KeyError(key)
        return super().__getitem__(key)

    def get(self, key: str, default: RetryPolicy | None = None) -> RetryPolicy | None:
        try:
            return typing.cast("RetryPolicy", self[key])
        except KeyError:
            return default

    def keys(self) -> list[str]:
        return [policy.label for policy in self]

    def values(self) -> list[RetryPolicy]:
        return list(self)

    def items(self) -> list[tuple[str, RetryPolicy]]:
        return [(policy.label, policy) for policy in self]


class PolicyDecision(typing.NamedTuple):
    """The outcome of routing one failed attempt."""

    policy: RetryPolicy | None
    next_policy: RetryPolicy | None
    retry: bool
    stop_reason: str | None

    @property
    def current_policy(self) -> RetryPolicy | None:
        return self.policy


def _call_with_state(
    callback: typing.Callable[..., typing.Any], retry_state: "RetryCallState"
) -> typing.Any:
    """Call a user callback that may accept either one or two arguments."""
    try:
        signature = inspect.signature(callback)
    except (TypeError, ValueError):
        return callback(retry_state)

    try:
        signature.bind(retry_state)
    except TypeError:
        return callback(retry_state, getattr(retry_state, "policy", None))
    return callback(retry_state)


def _selection_parts(value: typing.Any) -> tuple[typing.Any, typing.Any]:
    """Split a selector result into ``(current, next)``.

    A selector may return just the current policy, or a pair where the second
    item names the policy that should handle the next attempt.
    """
    if isinstance(value, tuple):
        if len(value) == 2:
            return value[0], value[1]
        if len(value) == 1:
            return value[0], None
        if len(value) == 0:
            return None, None
    return value, None


class PolicySwitch(retry_base):
    """Route attempts between named declarative policies.

    Selection is either explicit (``select=``/``selector=``) or implicit: the
    most specific policy whose ``retry`` predicate matches the current
    failure is used (declaration order breaks ties).  A selected policy
    contributes its own ``retry``/``stop``/``wait`` strategies.  Policies keep
    independent attempt counters; the global ``attempt_number`` still counts
    every call to the wrapped function.

    The switch can be passed directly as ``retry=``, or through any of the
    ``policies=``/``policy=``/``policy_switch=`` keywords on ``Retrying`` and
    ``AsyncRetrying``.
    """

    def __init__(
        self,
        *policy_args: PolicyValue | typing.Sequence[PolicyValue],
        policies: typing.Mapping[str, PolicyValue]
        | typing.Sequence[PolicyValue]
        | None = None,
        select: typing.Callable[["RetryCallState"], typing.Any] | None = None,
        selector: typing.Callable[["RetryCallState"], typing.Any] | None = None,
        default: str | RetryPolicy | None = None,
        next: typing.Callable[["RetryCallState"], typing.Any] | None = None,
        switch: typing.Callable[["RetryCallState"], typing.Any] | None = None,
        transition: typing.Callable[["RetryCallState"], typing.Any] | None = None,
        name: str | None = None,
        **named_policies: PolicyValue,
    ) -> None:
        named = dict(named_policies)
        if select is None and selector is None:
            for alias in ("when", "on", "match", "route", "decide", "mapper"):
                if alias in named:
                    select = named.pop(alias)  # type: ignore[assignment]
                    break
        if default is None:
            for alias in ("otherwise", "fallback", "default_policy"):
                if alias in named:
                    default = named.pop(alias)  # type: ignore[assignment]
                    break

        self.name = name
        self._policies: PolicyCollection = PolicyCollection()
        self._by_name: dict[str, RetryPolicy] = {}

        if select is not None and selector is not None:
            raise TypeError(
                "policy switch takes either 'select' or 'selector', not both"
            )
        self.selector = select if select is not None else selector

        configured: typing.Any = policy_args
        if policy_args:
            if len(policy_args) == 1:
                configured = policy_args[0]
            else:
                configured = list(policy_args)
        if policies is not None:
            configured = policies

        self._load_policies(configured)
        for policy_name, value in named.items():
            self._add(RetryPolicy.from_value(value, policy_name))

        self.default = self._resolve(default) if default is not None else None
        self._next = next if next is not None else switch or transition
        if self._next is None and transition is not None:
            self._next = transition

        if not self._policies and self.default is None:
            raise ValueError("PolicySwitch() requires at least one policy")

    def _load_policies(self, configured: typing.Any) -> None:
        if configured is None:
            return
        if isinstance(configured, RetryPolicy):
            self._add(configured)
            return
        if isinstance(configured, dict):
            for policy_name, value in configured.items():
                self._add(RetryPolicy.from_value(value, str(policy_name)))
            return
        if isinstance(configured, (str, bytes)):
            raise TypeError("PolicySwitch() policies must be policies, not strings")
        try:
            iterator = iter(typing.cast("typing.Iterable[PolicyValue]", configured))
        except TypeError as exc:
            raise TypeError(
                "PolicySwitch() policies must be a mapping or an iterable of policies"
            ) from exc
        for value in iterator:
            self._add(RetryPolicy.from_value(value))

    def _add(self, policy: RetryPolicy) -> None:
        label = policy.label
        if label in self._by_name:
            raise ValueError(f"duplicate retry policy name {label!r}")
        self._by_name[label] = policy
        self._policies.append(policy)

    @property
    def policies(self) -> PolicyCollection:
        return self._policies

    @property
    def policy_map(self) -> dict[str, RetryPolicy]:
        return dict(self._by_name)

    def __getitem__(self, key: str) -> RetryPolicy:
        return typing.cast("RetryPolicy", self._policies[key])

    def get_policy(self, name: str) -> RetryPolicy | None:
        return self._by_name.get(name)

    @property
    def policy_names(self) -> list[str]:
        return [policy.label for policy in self._policies]

    def _resolve(self, value: typing.Any) -> RetryPolicy | None:
        if value is None:
            return None
        if isinstance(value, RetryPolicy):
            return value
        if isinstance(value, dict):
            policy = RetryPolicy.from_value(value)
            if policy.label not in self._by_name:
                self._add(policy)
            return policy
        if isinstance(value, int) and not isinstance(value, bool):
            try:
                return self._policies[value]
            except IndexError as exc:
                raise ValueError(f"no retry policy at index {value}") from exc
        if isinstance(value, str):
            try:
                return self._by_name[value]
            except KeyError as exc:
                raise ValueError(f"unknown retry policy {value!r}") from exc
        raise TypeError(f"cannot resolve retry policy from {value!r}")

    def _local_state(
        self, retry_state: "RetryCallState", policy: RetryPolicy, number: int
    ) -> "RetryCallState":
        state = copy.copy(retry_state)
        state.attempt_number = number
        state.total_attempt_number = retry_state.attempt_number
        state.policy_attempt_number = number
        state.current_policy_attempt_number = number
        state.policy = policy
        state.current_policy = policy
        state.policy_name = policy.label
        state.current_policy_name = policy.label
        return state

    def _matching_policy(
        self, retry_state: "RetryCallState"
    ) -> tuple[RetryPolicy | None, bool]:
        candidates: list[tuple[int, int, RetryPolicy, bool]] = []
        for index, policy in enumerate(self._policies):
            number = retry_state.policy_attempts.get(policy.label, 0) + 1
            state = self._local_state(retry_state, policy, number)
            matched = bool(policy.retry(state))
            if matched:
                candidates.append(
                    (self._specificity(policy, state), index, policy, matched)
                )
        if candidates:
            _, _, policy, matched = max(
                candidates, key=lambda item: (item[0], -item[1])
            )
            return policy, matched
        if self.default is not None:
            number = retry_state.policy_attempts.get(self.default.label, 0) + 1
            state = self._local_state(retry_state, self.default, number)
            return self.default, bool(self.default.retry(state))
        return None, False

    async def _matching_policy_async(
        self, retry_state: "RetryCallState"
    ) -> tuple[RetryPolicy | None, bool]:
        candidates: list[tuple[int, int, RetryPolicy, bool]] = []
        for index, policy in enumerate(self._policies):
            number = retry_state.policy_attempts.get(policy.label, 0) + 1
            state = self._local_state(retry_state, policy, number)
            result = policy.retry(state)
            if inspect.isawaitable(result):
                result = await result
            matched = bool(result)
            if matched:
                candidates.append(
                    (self._specificity(policy, state), index, policy, matched)
                )
        if candidates:
            _, _, policy, matched = max(
                candidates, key=lambda item: (item[0], -item[1])
            )
            return policy, matched
        if self.default is not None:
            number = retry_state.policy_attempts.get(self.default.label, 0) + 1
            state = self._local_state(retry_state, self.default, number)
            result = self.default.retry(state)
            if inspect.isawaitable(result):
                result = await result
            return self.default, bool(result)
        return None, False

    @staticmethod
    def _specificity(policy: RetryPolicy, retry_state: "RetryCallState") -> int:
        """Prefer policies naming a more specific exception class.

        A catch-all ``retry_if_exception_type(Exception)`` and a policy for
        ``RateLimitError`` both match a rate-limit failure.  The latter is the
        more precise declaration and should win, regardless of declaration
        order.
        """
        outcome = retry_state.outcome
        if outcome is None or not outcome.failed:
            return 0
        exception = outcome.exception()
        if exception is None or not isinstance(policy.retry, retry_if_exception_type):
            return 0

        exception_types = policy.retry.exception_types
        if not isinstance(exception_types, tuple):
            exception_types = (exception_types,)
        mro = type(exception).__mro__
        distances = [
            mro.index(exception_type)
            for exception_type in exception_types
            if exception_type in mro
        ]
        if not distances:
            return 0
        # Smaller MRO distance means a more specific declaration.
        return 1000 - min(distances)

    def _selected_policy(
        self, retry_state: "RetryCallState", value: typing.Any
    ) -> RetryPolicy | None:
        if value is None:
            return None
        policy = self._resolve(value)
        if policy is None:
            return None
        # A selector may hand back a policy object that was created inline
        # instead of declared in ``policies``. Register it so counters and
        # reporting remain consistent.
        if policy.label not in self._by_name:
            self._add(policy)
        return policy

    async def _selected_policy_async(
        self, retry_state: "RetryCallState", value: typing.Any
    ) -> RetryPolicy | None:
        if inspect.isawaitable(value):
            value = await value
        return self._selected_policy(retry_state, value)

    def _increment(self, retry_state: "RetryCallState", policy: RetryPolicy) -> int:
        counts = retry_state.policy_attempts
        number = counts.get(policy.label, 0) + 1
        counts[policy.label] = number
        retry_state.policy = policy
        retry_state.current_policy = policy
        retry_state.policy_name = policy.label
        retry_state.current_policy_name = policy.label
        retry_state.policy_attempt_number = number
        retry_state.current_policy_attempt_number = number
        return number

    def _next_policy(
        self,
        retry_state: "RetryCallState",
        policy: RetryPolicy,
        retry: bool,
    ) -> RetryPolicy | None:
        if not retry:
            return None

        target: typing.Any = policy.next
        if target is None and self._next is not None:
            if isinstance(self._next, dict):
                target = self._next.get(policy.label)
            else:
                target = _call_with_state(self._next, retry_state)

        if target is not None and not isinstance(target, (str, RetryPolicy)):
            target = _call_with_state(target, retry_state)
        if target is None:
            return policy
        return self._resolve(target)

    def _record(
        self,
        retry_state: "RetryCallState",
        policy: RetryPolicy | None,
        next_policy: RetryPolicy | None,
        retry: bool,
        stop_reason: str | None,
    ) -> PolicyDecision:
        retry_state.next_policy = next_policy
        retry_state.next_policy_name = (
            None if next_policy is None else next_policy.label
        )
        retry_state.current_policy_name = None if policy is None else policy.label
        retry_state.stop_reason = stop_reason
        retry_state.termination_reason = stop_reason
        retry_state.retry_reason = (
            None if stop_reason is not None else (STOP_REASON_RETRY if retry else None)
        )
        return PolicyDecision(policy, next_policy, retry, stop_reason)

    def select(self, retry_state: "RetryCallState") -> PolicyDecision:
        """Route the failure held by ``retry_state`` (synchronous policies)."""
        selector_next: typing.Any = None
        if self.selector is not None:
            value, selector_next = _selection_parts(
                _call_with_state(self.selector, retry_state)
            )
            policy = self._selected_policy(retry_state, value)
            matched = policy is not None
        else:
            policy, matched = self._matching_policy(retry_state)

        if policy is None:
            return self._record(retry_state, None, None, False, STOP_REASON_NO_POLICY)

        retry = bool(matched)
        if self.selector is not None:
            state = self._local_state(
                retry_state,
                policy,
                retry_state.policy_attempts.get(policy.label, 0) + 1,
            )
            retry = bool(policy.retry(state))

        if not retry:
            retry_state.policy = policy
            retry_state.current_policy = policy
            retry_state.policy_name = policy.label
            retry_state.current_policy_name = policy.label
            retry_state.policy_attempt_number = retry_state.policy_attempts.get(
                policy.label, 0
            )
            retry_state.current_policy_attempt_number = (
                retry_state.policy_attempt_number
            )
            return self._record(
                retry_state, policy, None, False, STOP_REASON_NOT_RETRYABLE
            )

        self._increment(retry_state, policy)
        if selector_next is not None:
            next_policy = self._selected_policy(retry_state, selector_next)
        else:
            next_policy = self._next_policy(retry_state, policy, retry)
        return self._record(retry_state, policy, next_policy, True, None)

    async def select_async(self, retry_state: "RetryCallState") -> PolicyDecision:
        """Async counterpart of :meth:`select`."""
        selector_next: typing.Any = None
        if self.selector is not None:
            value = _call_with_state(self.selector, retry_state)
            if inspect.isawaitable(value):
                value = await value
            value, selector_next = _selection_parts(value)
            policy = await self._selected_policy_async(retry_state, value)
            matched = policy is not None
        else:
            policy, matched = await self._matching_policy_async(retry_state)

        if policy is None:
            return self._record(retry_state, None, None, False, STOP_REASON_NO_POLICY)

        retry = bool(matched)
        if self.selector is not None:
            state = self._local_state(
                retry_state,
                policy,
                retry_state.policy_attempts.get(policy.label, 0) + 1,
            )
            result = policy.retry(state)
            if inspect.isawaitable(result):
                result = await result
            retry = bool(result)

        if not retry:
            retry_state.policy = policy
            retry_state.current_policy = policy
            retry_state.policy_name = policy.label
            retry_state.current_policy_name = policy.label
            retry_state.policy_attempt_number = retry_state.policy_attempts.get(
                policy.label, 0
            )
            retry_state.current_policy_attempt_number = (
                retry_state.policy_attempt_number
            )
            return self._record(
                retry_state, policy, None, False, STOP_REASON_NOT_RETRYABLE
            )

        self._increment(retry_state, policy)
        if selector_next is not None:
            next_policy = await self._selected_policy_async(retry_state, selector_next)
        else:
            next_policy = self._next_policy(retry_state, policy, retry)
        return self._record(retry_state, policy, next_policy, True, None)

    @override
    def __call__(self, retry_state: "RetryCallState") -> bool:
        return self.select(retry_state).retry

    def wait_strategy(self, retry_state: "RetryCallState") -> WaitBaseT:
        policy = retry_state.current_policy
        if policy is None or not policy.wait_configured:
            return retry_state.retry_object.wait
        return policy.wait

    def stop_strategy(self, retry_state: "RetryCallState") -> StopBaseT:
        policy = retry_state.current_policy
        if policy is None or not policy.stop_configured:
            return retry_state.retry_object.stop
        return policy.stop

    def wait(self, retry_state: "RetryCallState") -> float:
        strategy = self.wait_strategy(retry_state)
        state = self.attempt_state(retry_state)
        result = strategy(state)
        if inspect.isawaitable(result):
            raise TypeError("async wait strategy used with PolicySwitch.wait()")
        return float(result)

    async def wait_async(self, retry_state: "RetryCallState") -> float:
        strategy = self.wait_strategy(retry_state)
        state = self.attempt_state(retry_state)
        result = strategy(state)
        if inspect.isawaitable(result):
            result = await result
        return float(result)

    def stop(self, retry_state: "RetryCallState") -> bool:
        strategy = self.stop_strategy(retry_state)
        result = bool(strategy(self.attempt_state(retry_state)))
        if result:
            self._record_stop(retry_state, strategy)
        return result

    async def stop_async(self, retry_state: "RetryCallState") -> bool:
        strategy = self.stop_strategy(retry_state)
        result = strategy(self.attempt_state(retry_state))
        if inspect.isawaitable(result):
            result = await result
        result = bool(result)
        if result:
            self._record_stop(retry_state, strategy)
        return result

    @staticmethod
    def _record_stop(retry_state: "RetryCallState", strategy: StopBaseT) -> None:
        policy = retry_state.current_policy
        if retry_state.stop_reason is None:
            retry_state.stop_reason = (
                policy.stop_reason if policy is not None else None
            ) or STOP_REASON_STOP_CONDITION
        retry_state.termination_reason = retry_state.stop_reason
        retry_state.stop_reason_policy = None if policy is None else policy.label
        retry_state.stop_reason_strategy = type(strategy).__name__

    def attempt_state(self, retry_state: "RetryCallState") -> "RetryCallState":
        """Return a state view whose ``attempt_number`` is policy-local."""
        policy = retry_state.current_policy
        if policy is None:
            return retry_state
        number = retry_state.policy_attempts.get(
            policy.label, retry_state.policy_attempt_number
        )
        return self._local_state(retry_state, policy, max(number, 1))


# Descriptive aliases.  The plural/object forms are the canonical public names;
# the preposition form mirrors the ``retry_if_*``/``stop_after_*`` style.
RetryPolicySwitch = PolicySwitch
RetryPolicySet = PolicySwitch
RetryPolicyGroup = PolicySwitch
RetryPolicySwitcher = PolicySwitch
RetryPolicyRouter = PolicySwitch
PolicySwitcher = PolicySwitch
PolicyRouter = PolicySwitch
PolicySet = PolicySwitch
PolicyTransition = PolicySwitch
SwitchPolicy = PolicySwitch
StrategySwitch = PolicySwitch
RetryStrategySwitch = PolicySwitch
RetryStrategySwitcher = PolicySwitch
Policy = RetryPolicy
RetryPolicyConfig = RetryPolicy
RetryPolicySpec = RetryPolicy
PolicyRule = RetryPolicy

policy_switch = PolicySwitch
retry_policy_switch = PolicySwitch
retry_switch = PolicySwitch
retry_strategy_switch = PolicySwitch
retry_policy_switcher = PolicySwitch
retry_policy_router = PolicySwitch
policy_router = PolicySwitch
policy_transition = PolicySwitch
switch = PolicySwitch
switch_retry_policy = PolicySwitch
switch_retry_strategy = PolicySwitch
switch_policy = PolicySwitch
switch_policies = PolicySwitch


__all__ = [
    "STOP_REASON_NOT_RETRYABLE",
    "STOP_REASON_NO_POLICY",
    "STOP_REASON_RETRY",
    "STOP_REASON_STOP_CONDITION",
    "STOP_REASON_SUCCESS",
    "Policy",
    "PolicyDecision",
    "PolicyRouter",
    "PolicyRule",
    "PolicySet",
    "PolicySwitch",
    "PolicySwitcher",
    "PolicyTransition",
    "RetryPolicy",
    "RetryPolicyConfig",
    "RetryPolicyGroup",
    "RetryPolicyRouter",
    "RetryPolicySet",
    "RetryPolicySpec",
    "RetryPolicySwitch",
    "RetryPolicySwitcher",
    "RetryStrategySwitch",
    "RetryStrategySwitcher",
    "StrategySwitch",
    "SwitchPolicy",
    "policy_router",
    "policy_switch",
    "policy_transition",
    "retry_policy_router",
    "retry_policy_switch",
    "retry_policy_switcher",
    "retry_strategy_switch",
    "retry_switch",
    "switch",
    "switch_policies",
    "switch_policy",
    "switch_retry_policy",
    "switch_retry_strategy",
]
