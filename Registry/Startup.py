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

from . import Registry
from .EnvironmentExpansion import command_path_candidates


RUN_KEY_PATHS = (
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
    r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
    r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce",
)

INTERPRETATION_NOTICE = (
    "This report is a configuration interpretation only. It does not establish "
    "that the referenced program was executed."
)


class DictionaryHiveView(object):
    """In-memory hive test double keyed by registry path."""

    def __init__(self, values_by_key):
        self._values_by_key = {path.lower(): values for path, values in values_by_key.items()}

    def open(self, path):
        try:
            values = self._values_by_key[path.lower()]
        except KeyError:
            raise Registry.RegistryKeyNotFoundException(path)
        return DictionaryKeyView(values, path)


class DictionaryKeyView(object):
    def __init__(self, values, path):
        self._values = values
        self._path = path

    def path(self):
        return self._path

    def values(self):
        return [DictionaryValueView(name, value) for name, value in self._values.items()]


class DictionaryValueView(object):
    def __init__(self, name, value):
        self._name = name
        self._value = value

    def name(self):
        return self._name

    def value(self):
        return self._value

    def value_type(self):
        return Registry.RegExpandSZ if isinstance(self._value, str) and "%" in self._value \
            else Registry.RegSZ


class StartupEntryReport(object):
    """Traceable interpretation of one Run or RunOnce configuration value."""

    def __init__(self, key_path, value_name, value_type, original_value, expansion):
        self.key_path = key_path
        self.value_name = value_name
        self.value_type = value_type
        self.original_value = original_value
        self.expansion = expansion

    def path_candidates(self):
        """Return candidates that contain no unresolved variable references."""
        candidates = []
        for candidate in command_path_candidates(self.expansion.expanded_value):
            if "%" not in candidate and candidate not in candidates:
                candidates.append(candidate)
        return candidates

    def as_dict(self):
        """Return a serializable report containing the original value."""
        return {
            "key_path": self.key_path,
            "value_name": self.value_name,
            "value_type": self.value_type,
            "original_value": self.original_value,
            "expansion": self.expansion.as_dict(),
            "path_candidates": self.path_candidates(),
            "interpretation_notice": INTERPRETATION_NOTICE,
        }


def startup_reports(hive_view, environment, key_paths=None):
    """Read startup values and interpret them with an offline environment."""
    reports = []
    for key_path in key_paths or RUN_KEY_PATHS:
        try:
            key = hive_view.open(key_path)
        except Registry.RegistryKeyNotFoundException:
            continue
        for value in key.values():
            command_line = value.value()
            if not isinstance(command_line, str):
                continue
            reports.append(StartupEntryReport(
                key_path, value.name(), value.value_type(), command_line,
                environment.expand(command_line)))
    return reports


def startup_report_dicts(hive_view, environment, key_paths=None):
    """Return startup reports as serializable dictionaries."""
    return [report.as_dict() for report in startup_reports(hive_view, environment, key_paths)]
