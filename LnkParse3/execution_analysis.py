"""
Offline execution-evidence analysis for parsed LNK files.

A ShellLinkHeader carries fields that merely *declare* how the target
would be presented if the shortcut were activated (ShowCommand window
state) and which keystrokes are *registered* to activate it (HotKey).
Neither field records that a launch ever happened, so offline analysis
must not treat them as execution evidence.

This module keeps three things strictly separate:

* declared display parameters (ShowCommand / window style),
* declared application flags (HotKey),
* observed events supplied by the caller (e.g. Prefetch, Event Log,
  USN journal hits) that may be linked as multiple candidates under the
  same identifier.

Only caller-provided observed events can support an execution finding;
declared fields never manufacture run evidence on their own.
"""

import hashlib
from collections import defaultdict
from dataclasses import dataclass
from dataclasses import field


DECLARED_BY_FILE = "declared_by_file"
CALLER_PROVIDED = "caller_provided"

VERDICT_NO_OBSERVED_EVENTS = "no_observed_execution_evidence"
VERDICT_OBSERVED_EVENTS = "execution_supported_by_observed_events"


@dataclass(frozen=True)
class ObservedEvent:
    """A single execution-related observation supplied by the caller.

    The parser never fabricates these; they come from external sources
    (Prefetch, Event Log, USN journal, EDR telemetry, ...).
    """

    source: str
    summary: str
    timestamp: str | None = None
    details: dict = field(default_factory=dict)
    origin: str = CALLER_PROVIDED

    def as_dict(self):
        return {
            "origin": self.origin,
            "source": self.source,
            "summary": self.summary,
            "timestamp": self.timestamp,
            "details": dict(self.details),
        }


class ExecutionEvidenceRegistry:
    """Links caller-provided observed events to analysis identifiers.

    Several candidate events may be linked under the same identifier,
    e.g. independent artefacts that all refer to one shortcut exhibit.
    """

    def __init__(self):
        self._events = defaultdict(list)

    def link(self, identifier, event):
        if not isinstance(event, ObservedEvent):
            raise TypeError("event must be an ObservedEvent")
        self._events[identifier].append(event)
        return event

    def candidates(self, identifier):
        return list(self._events.get(identifier, []))


class ExecutionAnalysis:
    """Offline assessment of one parsed LNK file.

    Declared header fields and caller-provided observed events are
    recorded in separate buckets so a report can never silently promote
    a declaration into evidence of execution.
    """

    def __init__(self, lnk_file, identifier=None, registry=None):
        self.lnk_file = lnk_file
        self.identifier = identifier or self._default_identifier()
        self.registry = registry if registry is not None else ExecutionEvidenceRegistry()

    def _default_identifier(self):
        digest = hashlib.sha256(self.lnk_file.indata).hexdigest()
        return "lnk-sha256:" + digest

    def add_observed_event(self, event=None, **kwargs):
        """Link a caller-provided observed event to this identifier."""
        if event is None:
            event = ObservedEvent(**kwargs)
        return self.registry.link(self.identifier, event)

    def declared_display(self):
        """Declared display parameters (ShowCommand).

        Declared by the file only; says nothing about any real launch.
        """
        header = self.lnk_file.header
        return {
            "role": DECLARED_BY_FILE,
            "is_execution_evidence": False,
            "show_command": {
                "window_style": header.window_style(),
            },
        }

    def declared_application_flags(self):
        """Declared application flags (HotKey).

        Declared by the file only; says nothing about any real launch.
        """
        header = self.lnk_file.header
        return {
            "role": DECLARED_BY_FILE,
            "is_execution_evidence": False,
            "hotkey": {
                "decoded": header.hot_key(),
                "raw": header.raw_hot_key(),
            },
        }

    def observed_events(self):
        """Caller-provided observed events linked to this identifier."""
        return [event.as_dict() for event in self.registry.candidates(self.identifier)]

    def assess(self):
        events = self.observed_events()
        if events:
            verdict = VERDICT_OBSERVED_EVENTS
            rationale = (
                "Execution finding rests solely on caller-provided observed "
                "events; declared ShowCommand/HotKey fields are not evidence."
            )
        else:
            verdict = VERDICT_NO_OBSERVED_EVENTS
            rationale = (
                "No caller-provided observed events are linked; declared "
                "ShowCommand/HotKey fields alone cannot establish a launch."
            )
        return {
            "verdict": verdict,
            "observed_event_count": len(events),
            "declared_fields_are_execution_evidence": False,
            "rationale": rationale,
        }

    def report(self):
        return {
            "identifier": self.identifier,
            "declared": {
                "display": self.declared_display(),
                "application_flags": self.declared_application_flags(),
            },
            "observed_events": self.observed_events(),
            "assessment": self.assess(),
        }
