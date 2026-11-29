#!/usr/bin/env python

#    This file is part of python-registry.
#
#   Licensed under the Apache License, Version 2.0 (the "License");
#   you may not use this file except in compliance with the License.
#   You may obtain a copy of the License at
#
#       http://www.apache.org/licenses/LICENSE-2.0
#
#   Unless required by applicable law or agreed to in writing, software
#   distributed under the License is distributed on an "AS IS" BASIS,
#   WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
#   See the License for the specific language governing permissions and
#   limitations under the License.

import re


SYSTEM_ENVIRONMENT = "system"
USER_ENVIRONMENT = "user"
PROCESS_ENVIRONMENT = "process"

DEFAULT_SOURCE_ORDER = (
    PROCESS_ENVIRONMENT,
    USER_ENVIRONMENT,
    SYSTEM_ENVIRONMENT,
)

VARIABLE_PATTERN = re.compile("%([^%]+)%|%")


class EnvironmentExpansionError(ValueError):
    pass


class EnvironmentExpansionBudgetExceeded(EnvironmentExpansionError):
    pass


class EnvironmentObservation(object):
    """One explicitly supplied environment variable observation."""

    def __init__(self, name, value, source, evidence=None):
        if not isinstance(name, str) or not name:
            raise ValueError("Environment variable names must be non-empty strings")
        if not isinstance(value, str):
            raise ValueError("Environment variable values must be strings")
        if source not in (SYSTEM_ENVIRONMENT, USER_ENVIRONMENT, PROCESS_ENVIRONMENT):
            raise ValueError("Unknown environment source: %s" % source)
        self.name = name
        self.value = value
        self.source = source
        self.evidence = evidence

    def as_dict(self):
        return {
            "name": self.name,
            "value": self.value,
            "source": self.source,
            "evidence": self.evidence,
        }


class VariableReference(object):
    """A variable encountered while interpreting one configuration value."""

    def __init__(self, name, start, end, observation=None, undefined=False):
        self.name = name
        self.start = start
        self.end = end
        self.observation = observation
        self.undefined = undefined
        self.source = None if observation is None else observation.source
        self.value = None if observation is None else observation.value
        self.evidence = None if observation is None else observation.evidence

    def as_dict(self):
        return {
            "name": self.name,
            "start": self.start,
            "end": self.end,
            "source": self.source,
            "value": self.value,
            "evidence": self.evidence,
            "undefined": self.undefined,
        }


class ExpansionResult(object):
    """Traceable interpretation of a single configuration string."""

    def __init__(self, original_value, expanded_value, references, unresolved_variables,
                 cycle_variables, budget_exceeded, budget, expansions_used, complete,
                 source_order, environment_observations):
        self.original_value = original_value
        self.expanded_value = expanded_value
        self.references = references
        self.unresolved_variables = unresolved_variables
        self.cycle_variables = cycle_variables
        self.budget_exceeded = budget_exceeded
        self.budget = budget
        self.expansions_used = expansions_used
        self.complete = complete
        self.source_order = source_order
        self.environment_observations = environment_observations
        self.interpretation_notice = (
            "Configuration interpretation only; this does not establish program execution."
        )

    def as_dict(self):
        return {
            "original_value": self.original_value,
            "expanded_value": self.expanded_value,
            "references": [reference.as_dict() for reference in self.references],
            "unresolved_variables": list(self.unresolved_variables),
            "cycle_variables": list(self.cycle_variables),
            "budget_exceeded": self.budget_exceeded,
            "budget": self.budget,
            "expansions_used": self.expansions_used,
            "complete": self.complete,
            "source_order": list(self.source_order),
            "environment_observations": [
                observation.as_dict() for observation in self.environment_observations
            ],
            "interpretation_notice": self.interpretation_notice,
        }


class OfflineEnvironment(object):
    """Expand Windows-style variables using only supplied observations."""

    def __init__(self, system=None, user=None, process=None, source_order=None,
                 max_expansions=128):
        self._observations = []
        self._index = {}
        self._source_keys = {}
        self.source_order = tuple(source_order or DEFAULT_SOURCE_ORDER)
        if sorted(self.source_order) != sorted(DEFAULT_SOURCE_ORDER):
            raise ValueError("source_order must contain process, user, and system exactly once")
        if (isinstance(max_expansions, bool)
                or not isinstance(max_expansions, int)
                or max_expansions < 1):
            raise ValueError("max_expansions must be a positive integer")
        self.max_expansions = max_expansions
        self._add_observations(system or {}, SYSTEM_ENVIRONMENT)
        self._add_observations(user or {}, USER_ENVIRONMENT)
        self._add_observations(process or {}, PROCESS_ENVIRONMENT)

    def _add_observations(self, values, source):
        if isinstance(values, dict):
            iterable = values.items()
        else:
            iterable = values
        for item in iterable:
            if isinstance(item, EnvironmentObservation):
                observation = item
                if observation.source != source:
                    raise ValueError("Observation source does not match environment collection")
            else:
                name, value = item
                observation = EnvironmentObservation(name, value, source)
            source_keys = self._source_keys.setdefault(source, set())
            observation_key = observation.name.lower()
            if observation_key in source_keys:
                raise ValueError(
                    "Duplicate %s environment variable: %s" % (source, observation.name))
            source_keys.add(observation_key)
            self._observations.append(observation)
            self._index.setdefault(observation_key, []).append(observation)

    def observations(self):
        """Return every supplied observation, including shadowed values."""
        return list(self._observations)

    def lookup(self, name):
        """Return the selected observation according to the explicit source order."""
        candidates = self._index.get(name.lower(), [])
        by_source = {observation.source: observation for observation in candidates}
        for source in self.source_order:
            if source in by_source:
                return by_source[source]
        return None

    def expand(self, value, raise_on_budget=False):
        """Expand a string without reading the host process environment."""
        if not isinstance(value, str):
            raise ValueError("Only string values can be expanded")

        original_value = value
        references = []
        unresolved = set()
        cycles = set()
        expansions_used = 0
        budget_exceeded = False
        root_frame = _ExpansionFrame(value, frozenset(), {}, None)
        stack = [root_frame]

        while stack:
            frame = stack[-1]
            match = VARIABLE_PATTERN.search(frame.text_value, frame.cursor)
            if match is None:
                frame.parts.append(frame.text_value[frame.cursor:])
                completed = stack.pop()
                rendered = "".join(completed.parts)
                if completed.parent is not None:
                    completed.parent.parts.append(rendered)
                else:
                    expanded_value = rendered
                continue

            frame.parts.append(frame.text_value[frame.cursor:match.start()])
            frame.cursor = match.end()
            variable_name = match.group(1)
            if variable_name is None:
                frame.parts.append("%")
                continue

            observation = self.lookup(variable_name)
            if observation is None:
                unresolved.add(variable_name)
                references.append(VariableReference(
                    variable_name, match.start(), match.end(), undefined=True))
                frame.parts.append(match.group(0))
                continue

            references.append(VariableReference(
                variable_name, match.start(), match.end(), observation))
            variable_key = variable_name.lower()
            if variable_key in frame.active_variables:
                cycles.update(frame.active_names.values())
                frame.parts.append(match.group(0))
                continue

            if expansions_used >= self.max_expansions:
                budget_exceeded = True
                frame.parts.append(match.group(0))
                continue

            expansions_used += 1
            next_active_names = dict(frame.active_names)
            next_active_names.setdefault(variable_key, variable_name)
            stack.append(_ExpansionFrame(
                observation.value,
                frame.active_variables | frozenset([variable_key]),
                next_active_names,
                frame))
        complete = not unresolved and not cycles and not budget_exceeded
        result = ExpansionResult(
            original_value, expanded_value, references, sorted(unresolved),
            sorted(cycles), budget_exceeded, self.max_expansions,
            expansions_used, complete, self.source_order, self.observations())
        if raise_on_budget and budget_exceeded:
            raise EnvironmentExpansionBudgetExceeded(result.as_dict())
        return result


class _ExpansionFrame(object):
    def __init__(self, text_value, active_variables, active_names, parent):
        self.text_value = text_value
        self.active_variables = active_variables
        self.active_names = active_names
        self.parent = parent
        self.parts = []
        self.cursor = 0


def command_path_candidates(command_line):
    """Return fully resolved path-like tokens from an interpreted command line."""
    if not isinstance(command_line, str):
        raise ValueError("Command line must be a string")
    parts = _split_command_line(command_line)
    if not parts:
        return []
    candidates = [parts[0]] if "%" not in parts[0] else []
    if parts[0].lower() in ("cmd", "cmd.exe"):
        for index, part in enumerate(parts):
            if part.lower() in ("/c", "/k") and index + 1 < len(parts):
                if _looks_like_path(parts[index + 1]):
                    candidates.append(parts[index + 1])
                break
    candidates.extend(part for part in parts if _looks_like_path(part))
    result = []
    for candidate in candidates:
        if "%" not in candidate and candidate not in result:
            result.append(candidate)
    return result


def _split_command_line(command_line):
    parts = []
    current = []
    quoted = False
    for character in command_line:
        if character == '"':
            quoted = not quoted
        elif character.isspace() and not quoted:
            if current:
                parts.append("".join(current))
                current = []
        else:
            current.append(character)
    if current:
        parts.append("".join(current))
    return parts


def _looks_like_path(value):
    if not value or "%" in value:
        return False
    if value.startswith("\\\\"):
        return True
    if len(value) >= 3 and value[1] == ":" and value[2] in ("\\", "/"):
        return True
    return "\\" in value
