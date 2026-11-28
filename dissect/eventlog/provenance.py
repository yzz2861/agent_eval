"""Field-level provenance and disclosure for offline Windows event exports.

Windows event records are not flat key/value pairs.  A rendered field can come
from the event header (``System``), from a template (tag and attribute names) or
from a substitution value.  Some fields are only produced after combining those
parts (for example ``Provider_Name`` or a duplicate ``Data`` name such as
``Foo_1``).  This module keeps that distinction next to the parsed values so a
diagnostic citation can be traced back to the parts of the record that were
actually used.

The same model is used for binary EVTX records, legacy EVT records and XML
exports produced by ``wevtutil qe /f:xml``.  That makes it possible to compare
two independent representations of the same field and to report conflicting
sources instead of silently picking one of them.
"""

from __future__ import annotations

import argparse
import json
import re
from collections.abc import Mapping
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import TYPE_CHECKING, Any

from defusedxml import ElementTree as ET

if TYPE_CHECKING:
    from collections.abc import Iterable, Iterator
    from io import BufferedIOBase
    from xml.etree.ElementTree import Element

    from dissect.eventlog.utils import KeyValueCollection


class FieldKind(str, Enum):
    """The part of a Windows event record a field or value originates from."""

    HEADER = "header"
    TEMPLATE = "template"
    SUBSTITUTION = "substitution"
    DERIVED = "derived"


class _Unset:
    def __repr__(self) -> str:
        return "UNSET"


UNSET = _Unset()


@dataclass(frozen=True)
class FieldSource:
    """A single contributing location for a rendered event field.

    ``has_value`` distinguishes supporting metadata (a tag or attribute name)
    from a source that actually carries the rendered value.  Only value-carrying
    sources can corroborate or contradict each other.
    """

    kind: FieldKind
    location: str
    value: Any = None
    has_value: bool = False
    route: str = ""
    sub_id: int | None = None
    source_format: str | None = None
    record: Any = None
    note: str = ""

    @property
    def origin(self) -> FieldKind:
        """Alias for :attr:`kind`."""
        return self.kind

    @property
    def path(self) -> str:
        """Alias for :attr:`location`."""
        return self.location

    @property
    def source_type(self) -> str:
        """Return the source kind as a plain string."""
        return self.kind.value

    def to_dict(self, redact: bool = False) -> dict[str, Any]:
        """Return a JSON-friendly representation."""
        return _source_to_dict(self, redact=redact)


@dataclass
class FieldDependency:
    """The sources and derived-field dependencies for one rendered field."""

    field: str
    sources: list[FieldSource] = field(default_factory=list)
    depends_on: list[str] = field(default_factory=list)
    derived: bool = False
    synthetic: bool = False
    logical_name: str | None = None

    def add_source(self, source: FieldSource) -> None:
        """Add a source while keeping duplicate locations out of the report."""
        if source not in self.sources:
            self.sources.append(source)

    def add_dependency(self, name: str) -> None:
        """Add an upstream rendered field needed to derive this field."""
        if name != self.field and name not in self.depends_on:
            self.depends_on.append(name)

    @property
    def kinds(self) -> tuple[FieldKind, ...]:
        """Return the distinct source kinds used by this field."""
        seen: list[FieldKind] = []
        for source in self.sources:
            if source.kind not in seen:
                seen.append(source.kind)
        return tuple(seen)

    @property
    def value_sources(self) -> tuple[FieldSource, ...]:
        """Return the sources that carry a value."""
        return tuple(source for source in self.sources if source.has_value)

    @property
    def source(self) -> FieldSource | None:
        """Return the first source, for callers that only need one."""
        return self.sources[0] if self.sources else None

    @property
    def evidence(self) -> tuple[EvidenceSet, ...]:
        """Alias for :meth:`evidence_sets`."""
        return self.evidence_sets()

    def evidence_sets(self) -> tuple[EvidenceSet, ...]:
        """Group sources into independent evidence routes."""
        return _group_sources(self, self.field)

    def copy(self, **changes: Any) -> FieldDependency:
        """Return a copy with fresh source and dependency lists."""
        copied = replace(self, sources=list(self.sources), depends_on=list(self.depends_on))
        for key, value in changes.items():
            setattr(copied, key, value)
        return copied

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-friendly representation."""
        return {
            "field": self.field,
            "logical_name": self.logical_name or self.field,
            "derived": self.derived,
            "synthetic": self.synthetic,
            "depends_on": list(self.depends_on),
            "kinds": [kind.value for kind in self.kinds],
            "sources": [source.to_dict() for source in self.sources],
        }


class FieldDependencyMap(dict[str, FieldDependency]):
    """A mapping of rendered field names to their dependency information."""


@dataclass(frozen=True)
class EvidenceSet:
    """One independent route that supports or carries a field value."""

    field: str
    route: str
    value: Any
    sources: tuple[FieldSource, ...]
    has_value: bool = True

    @property
    def kinds(self) -> tuple[FieldKind, ...]:
        """Return the distinct source kinds in this evidence set."""
        return tuple(dict.fromkeys(source.kind for source in self.sources))

    def to_dict(self, visible_fields: set[str] | None = None) -> dict[str, Any]:
        """Return a JSON-friendly representation."""
        redacted = visible_fields is not None and self.field not in visible_fields
        sources = [_source_to_dict(source, redact=redacted) for source in self.sources]
        return {
            "field": self.field,
            "route": self.route,
            "value": _json_value(self.value) if self.has_value and not redacted else None,
            "has_value": self.has_value,
            "redacted": redacted,
            "kinds": [kind.value for kind in self.kinds],
            "sources": sources,
        }


@dataclass(frozen=True)
class Conflict:
    """Two or more evidence routes that disagree about a field value."""

    field: str
    values: tuple[Any, ...]
    evidence: tuple[EvidenceSet, ...]
    reason: str = "value_mismatch"

    @property
    def sources(self) -> tuple[FieldSource, ...]:
        """Return every source involved in the disagreement."""
        return tuple(source for evidence_set in self.evidence for source in evidence_set.sources)

    def to_dict(self, visible_fields: set[str] | None = None) -> dict[str, Any]:
        """Return a JSON-friendly representation."""
        evidence = [item.to_dict(visible_fields=visible_fields) for item in self.evidence]
        values = []
        seen = set()
        for item in self.evidence:
            if visible_fields is not None and item.field not in visible_fields:
                continue
            key = _value_key(item.value)
            if key not in seen:
                seen.add(key)
                values.append(item.value)
        return {
            "field": self.field,
            "values": [_json_value(value) for value in values],
            "redacted": any(visible_fields is not None and item.field not in visible_fields for item in self.evidence),
            "reason": self.reason,
            "sources": [
                _source_to_dict(source, redact=visible_fields is not None and item.field not in visible_fields)
                for item in self.evidence
                for source in item.sources
            ],
            "evidence": evidence,
        }


@dataclass
class EvidenceResolution:
    """The usable evidence for a field and any conflicting alternatives."""

    field: str
    value: Any = None
    found: bool = False
    selected: EvidenceSet | None = None
    usable: tuple[EvidenceSet, ...] = ()
    supporting: tuple[EvidenceSet, ...] = ()
    alternatives: tuple[EvidenceSet, ...] = ()
    conflicts: tuple[Conflict, ...] = ()

    @property
    def evidence(self) -> tuple[EvidenceSet, ...]:
        """Alias for :attr:`usable`."""
        return self.usable

    @property
    def available(self) -> tuple[EvidenceSet, ...]:
        """Alias for :attr:`usable`."""
        return self.usable

    @property
    def conflicting(self) -> tuple[Conflict, ...]:
        """Alias for :attr:`conflicts`."""
        return self.conflicts

    @property
    def corroborated(self) -> bool:
        """Whether more than one independent route agrees on the value."""
        return self.selected is not None and len([item for item in self.usable if item.has_value]) > 1

    @property
    def conflicting_sources(self) -> tuple[FieldSource, ...]:
        """Return all sources that participate in a conflict."""
        return tuple(source for conflict in self.conflicts for source in conflict.sources)

    def to_dict(self, visible_fields: set[str] | None = None) -> dict[str, Any]:
        """Return a JSON-friendly representation."""
        redacted = visible_fields is not None and (self.selected is None or self.selected.field not in visible_fields)
        return {
            "field": self.field,
            "value": None if redacted else _json_value(self.value),
            "found": self.found,
            "redacted": redacted,
            "selected": self.selected.to_dict(visible_fields=visible_fields) if self.selected else None,
            "usable": [item.to_dict(visible_fields=visible_fields) for item in self.usable],
            "supporting": [item.to_dict(visible_fields=visible_fields) for item in self.supporting],
            "alternatives": [item.to_dict(visible_fields=visible_fields) for item in self.alternatives],
            "conflicts": [conflict.to_dict(visible_fields=visible_fields) for conflict in self.conflicts],
            "corroborated": self.corroborated,
        }


@dataclass(frozen=True)
class DisclosureRule:
    """The fields a reviewer is allowed to see.

    Derived fields are first-class citizens of the rule.  When
    ``require_dependencies`` is set (the default), disclosing a derived field
    also discloses the fields it was derived from, and the total number of
    visible fields must stay within ``max_fields``.
    """

    fields: frozenset[str]
    max_fields: int | None = 3
    include_derived: bool = True
    require_dependencies: bool = True

    def __post_init__(self) -> None:
        fields = frozenset({self.fields}) if isinstance(self.fields, str) else frozenset(self.fields)
        object.__setattr__(self, "fields", fields)
        if self.max_fields is not None and self.max_fields < 0:
            raise ValueError("max_fields must be zero or greater")

    @property
    def allowed_fields(self) -> frozenset[str]:
        """Return the explicitly allowed fields."""
        return self.fields

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-friendly representation."""
        return {
            "fields": sorted(self.fields),
            "max_fields": self.max_fields,
            "include_derived": self.include_derived,
            "require_dependencies": self.require_dependencies,
        }

    @classmethod
    def only(cls, *fields: str, max_fields: int | None = 3, **kwargs: Any) -> DisclosureRule:
        """Create a rule from an explicit collection of fields."""
        if len(fields) == 1 and not isinstance(fields[0], str):
            fields = tuple(fields[0])
        return cls(frozenset(fields), max_fields=max_fields, **kwargs)

    @classmethod
    def three(cls, *fields: str, **kwargs: Any) -> DisclosureRule:
        """Create a rule with the default three-field reviewer limit."""
        return cls.only(*fields, max_fields=REVIEW_FIELD_LIMIT, **kwargs)

    @classmethod
    def reviewer_default(cls) -> DisclosureRule:
        """Return the default three-field reviewer rule."""
        return cls(DEFAULT_REVIEW_FIELDS, max_fields=REVIEW_FIELD_LIMIT)


@dataclass
class Disclosure:
    """The result of applying a disclosure rule to one event."""

    rule: DisclosureRule
    visible: dict[str, Any]
    hidden: dict[str, str]
    dependencies: dict[str, tuple[str, ...]]

    @property
    def fields(self) -> tuple[str, ...]:
        """Return the visible field names."""
        return tuple(self.visible)

    @property
    def denied(self) -> dict[str, str]:
        """Return fields that were requested by the rule but could not be shown."""
        return {field: reason for field, reason in self.hidden.items() if field in self.rule.fields}

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-friendly representation."""
        return {
            "visible": {key: _json_value(value) for key, value in self.visible.items()},
            "hidden": dict(self.hidden),
            "dependencies": {key: list(value) for key, value in self.dependencies.items()},
        }


@dataclass(frozen=True)
class DiagnosticReference:
    """A field value cited in an analyst's diagnostic statement."""

    field: str
    value: Any = UNSET
    statement: str = ""
    event: int | str | None = None

    @property
    def has_value(self) -> bool:
        """Whether the citation includes an expected value."""
        return self.value is not UNSET


@dataclass
class Proof:
    """The evidence behind a diagnostic reference."""

    reference: DiagnosticReference
    resolution: EvidenceResolution
    disclosed: bool
    used_fields: tuple[str, ...]
    reasons: tuple[str, ...] = ()
    conflicts: tuple[Conflict, ...] = ()
    visible_fields: tuple[str, ...] | None = None
    strict: bool = False

    @property
    def proven(self) -> bool:
        """Whether the cited value is backed by a single usable evidence set."""
        if not self.resolution.found or self.resolution.selected is None:
            return False
        if self.strict and self.conflicts:
            return False
        return not (self.reference.has_value and not _values_equal(self.resolution.value, self.reference.value))

    @property
    def conflicted(self) -> bool:
        """Whether another occurrence of the same logical field disagrees."""
        return bool(self.conflicts)

    @property
    def public_value(self) -> Any:
        """Return the value only when the reviewer is allowed to see it."""
        return self.resolution.value if self.disclosed else None

    def to_dict(self, include_hidden: bool = False) -> dict[str, Any]:
        """Return a JSON-friendly, reviewer-safe representation.

        Set ``include_hidden`` for the analyst view.  By default values from
        fields outside the disclosure rule are redacted, including values that
        appear in conflicting evidence.
        """
        visible = (
            None
            if include_hidden
            else set(self.visible_fields if self.visible_fields is not None else self.used_fields)
        )
        return {
            "field": self.reference.field,
            "statement": self.reference.statement,
            "event": self.reference.event,
            "proven": self.proven,
            "disclosed": self.disclosed,
            "value": _json_value(self.public_value),
            "used_fields": list(self.used_fields),
            "reasons": list(self.reasons),
            "conflicts": [conflict.to_dict(visible_fields=visible) for conflict in self.conflicts],
            "evidence": self.resolution.to_dict(visible_fields=visible),
        }


DEFAULT_REVIEW_FIELDS = frozenset({"Provider_Name", "EventID", "Computer"})
REVIEW_FIELD_LIMIT = 3


def _coerce_rule(rule: Any) -> DisclosureRule:
    if rule is None:
        return DisclosureRule.reviewer_default()
    if isinstance(rule, DisclosureRule):
        return rule
    if isinstance(rule, str):
        return DisclosureRule.only(rule)
    return DisclosureRule.only(*rule)


class ProvenanceEvent:
    """A parsed event together with per-field provenance and evidence."""

    def __init__(
        self,
        dependencies: Mapping[str, FieldDependency],
        values: Mapping[str, Any] | None = None,
        source: str | None = None,
        index: int | str | None = None,
        source_format: str | None = None,
    ):
        self.dependencies: FieldDependencyMap = FieldDependencyMap(dependencies)
        self.values: dict[str, Any] = (
            dict(values)
            if values is not None
            else {name: (dep.sources[0].value if dep.sources else None) for name, dep in dependencies.items()}
        )
        self.source = source
        self.index = index
        self.source_format = source_format
        if source is not None or source_format is not None:
            for dependency in self.dependencies.values():
                dependency.sources = [
                    replace(
                        item,
                        record=item.record if item.record is not None else source,
                        source_format=item.source_format or source_format,
                    )
                    for item in dependency.sources
                ]
        self._logical: dict[str, list[str]] = {}
        for name, dependency in self.dependencies.items():
            logical = dependency.logical_name or name
            self._logical.setdefault(logical, []).append(name)

    @property
    def fields(self) -> dict[str, FieldDependency]:
        """Return the field dependency map."""
        return self.dependencies

    @property
    def field_dependencies(self) -> dict[str, FieldDependency]:
        """Return the field dependency map."""
        return self.dependencies

    @property
    def provenance(self) -> dict[str, FieldDependency]:
        """Return the field dependency map."""
        return self.dependencies

    @property
    def header(self) -> dict[str, Any]:
        """Return fields that have an event-header source."""
        return {
            name: self.values.get(name)
            for name, dependency in self.dependencies.items()
            if FieldKind.HEADER in dependency.kinds
        }

    @property
    def template(self) -> dict[str, tuple[str, ...]]:
        """Return fields that have a template source and the template locations."""
        result = {}
        for name, dependency in self.dependencies.items():
            locations = tuple(source.location for source in dependency.sources if source.kind == FieldKind.TEMPLATE)
            if locations:
                result[name] = locations
        return result

    @property
    def substitutions(self) -> dict[str, tuple[Any, ...]]:
        """Return fields that have substitution values."""
        result = {}
        for name, dependency in self.dependencies.items():
            values = tuple(
                source.value
                for source in dependency.sources
                if source.kind == FieldKind.SUBSTITUTION and source.has_value
            )
            if values:
                result[name] = values
        return result

    @property
    def derived_fields(self) -> dict[str, FieldDependency]:
        """Return fields whose name or value was derived from other parts."""
        return {name: dependency for name, dependency in self.dependencies.items() if dependency.derived}

    @property
    def synthetic_fields(self) -> dict[str, FieldDependency]:
        """Return fields whose rendered key was synthesized from other parts."""
        return {name: dependency for name, dependency in self.dependencies.items() if dependency.synthetic}

    header_fields = header
    template_fields = template
    substitution_fields = substitutions

    def __getitem__(self, name: str) -> Any:
        return self.values[name]

    def __iter__(self) -> Iterator[str]:
        return iter(self.values)

    def __len__(self) -> int:
        return len(self.values)

    def __contains__(self, name: object) -> bool:
        return name in self.values

    def get(self, name: str, default: Any = None) -> Any:
        """Return a field value like a mapping."""
        return self.values.get(name, default)

    def keys(self) -> tuple[str, ...]:
        """Return the rendered field names."""
        return tuple(self.values)

    def items(self) -> tuple[tuple[str, Any], ...]:
        """Return rendered field/value pairs."""
        return tuple(self.values.items())

    def evidence_for(self, name: str, expected: Any = UNSET, logical: bool = True) -> EvidenceResolution:
        """Resolve evidence for an exact field or for all occurrences of a logical name."""
        fields = self._fields_for(name, logical=logical)
        dependencies = [self.dependencies[field_name] for field_name in fields]
        if not dependencies:
            return EvidenceResolution(field=name, found=False)

        resolution = _resolve_dependencies(dependencies, name, expected)
        resolution.found = True
        return resolution

    resolve = evidence_for

    def evidence_for_logical(self, name: str, expected: Any = UNSET) -> EvidenceResolution:
        """Resolve evidence across every field occurrence with the same logical name."""
        return self.evidence_for(name, expected=expected, logical=True)

    def disclose(self, rule: DisclosureRule | None = None) -> Disclosure:
        """Apply a disclosure rule, including derived-field dependencies."""
        rule = _coerce_rule(rule)
        visible: set[str] = set()
        reasons: dict[str, str] = {}

        for requested in sorted(rule.fields):
            dependency = self.dependencies.get(requested)
            if dependency is None:
                reasons[requested] = "unknown_field"
                continue
            if dependency.derived and not rule.include_derived:
                reasons[requested] = "derived_not_allowed"
                continue

            closure = (
                self._dependency_closure(requested) if dependency.derived and rule.require_dependencies else {requested}
            )
            if any(name not in self.dependencies for name in closure):
                reasons[requested] = "missing_dependency"
                continue
            if rule.max_fields is not None and len(visible | closure) > rule.max_fields:
                reasons[requested] = "exceeds_max_fields"
                continue
            visible.update(closure)

        visible_values = {name: self.values.get(name) for name in sorted(visible)}
        hidden = dict(reasons)
        for name in sorted(self.dependencies):
            if name not in visible and name not in hidden:
                hidden[name] = "not_disclosed"

        dependencies = {
            name: tuple(self.dependencies[name].depends_on) for name in sorted(self.dependencies) if name in visible
        }
        return Disclosure(rule=rule, visible=visible_values, hidden=hidden, dependencies=dependencies)

    def prove(self, reference: DiagnosticReference, rule: DisclosureRule | None = None, strict: bool = False) -> Proof:
        """Prove a diagnostic reference without exposing non-disclosed fields."""
        rule = _coerce_rule(rule)
        disclosure = self.disclose(rule)
        exact = self.evidence_for(reference.field, expected=reference.value, logical=False)
        logical = self.evidence_for(reference.field, expected=reference.value, logical=True)
        resolution = exact if exact.found else logical
        conflicts = logical.conflicts

        used = set()
        for evidence_set in (*resolution.usable, *([resolution.selected] if resolution.selected else [])):
            used.add(evidence_set.field)
        if not exact.found:
            for name in self._fields_for(reference.field, logical=True):
                used.add(name)

        reasons: list[str] = []
        if not resolution.found:
            reasons.append("unknown_field")
        if conflicts:
            reasons.append("conflicting_sources")
        if resolution.found and resolution.selected is None:
            reasons.append("no_usable_evidence")
        if (
            reference.has_value
            and resolution.selected is not None
            and not _values_equal(resolution.value, reference.value)
        ):
            reasons.append("value_mismatch")

        disclosed = all(name in disclosure.visible for name in used)
        if not disclosed:
            reasons.append("not_disclosed")

        return Proof(
            reference=reference,
            resolution=resolution,
            disclosed=disclosed,
            used_fields=tuple(sorted(used)),
            reasons=tuple(reasons),
            conflicts=conflicts,
            visible_fields=tuple(disclosure.visible),
            strict=strict,
        )

    def _fields_for(self, name: str, logical: bool) -> list[str]:
        fields: list[str] = []
        if name in self.dependencies:
            fields.append(name)
        if logical:
            for field_name in self._logical.get(name, []):
                if field_name not in fields:
                    fields.append(field_name)
        return fields

    def _dependency_closure(self, name: str) -> set[str]:
        closure: set[str] = set()
        pending = [name]
        while pending:
            current = pending.pop()
            if current in closure:
                continue
            closure.add(current)
            dependency = self.dependencies.get(current)
            if dependency:
                pending.extend(dependency.depends_on)
        return closure

    def to_dict(self, include_evidence: bool = False, visible_fields: set[str] | None = None) -> dict[str, Any]:
        """Return a JSON-friendly representation of the event.

        ``visible_fields`` limits both values and dependency details to fields a
        reviewer is allowed to see.
        """
        names = [name for name in self.dependencies if visible_fields is None or name in visible_fields]
        result = {
            "source": self.source,
            "source_format": self.source_format,
            "index": self.index,
            "values": {key: _json_value(self.values.get(key)) for key in names},
            "fields": {
                name: {
                    "logical_name": dependency.logical_name or name,
                    "derived": dependency.derived,
                    "synthetic": dependency.synthetic,
                    "depends_on": list(dependency.depends_on),
                    "kinds": [kind.value for kind in dependency.kinds],
                    "sources": [_source_to_dict(source) for source in dependency.sources],
                }
                for name, dependency in self.dependencies.items()
                if name in names
            },
        }
        if include_evidence:
            result["evidence"] = {
                name: self.evidence_for(name, logical=False).to_dict(visible_fields=visible_fields) for name in names
            }
        return result


class OfflineExport:
    """A collection of events from an offline export."""

    def __init__(self, events: Iterable[ProvenanceEvent] | str | bytes | Path, source: str | None = None):
        if isinstance(events, Path) or (isinstance(events, str) and "<" not in events):
            parsed = type(self).from_file(events)
            self.events = parsed.events
            self.source = source or parsed.source
        elif isinstance(events, (bytes, bytearray)):
            parsed = type(self).from_xml(bytes(events), source=source)
            self.events = parsed.events
            self.source = source
        elif hasattr(events, "read"):
            parsed = type(self).from_xml(events.read(), source=source)
            self.events = parsed.events
            self.source = source
        elif isinstance(events, str):
            parsed = type(self).from_xml(events, source=source)
            self.events = parsed.events
            self.source = source
        else:
            self.events = list(events)
            self.source = source

    def __iter__(self) -> Iterator[ProvenanceEvent]:
        return iter(self.events)

    def __len__(self) -> int:
        return len(self.events)

    def __getitem__(self, index: int) -> ProvenanceEvent:
        return self.events[index]

    @classmethod
    def from_xml(cls, data: str | bytes | Path, source: str | None = None) -> OfflineExport:
        """Parse an XML export produced by ``wevtutil qe /f:xml``."""
        events = parse_xml_export(data, source=source)
        return cls(events, source=source)

    @classmethod
    def from_evtx(cls, fh: BufferedIOBase, source: str | None = None) -> OfflineExport:
        """Parse a binary EVTX file."""
        from dissect.eventlog.evtx import Evtx

        events = []
        for index, record in enumerate(Evtx(fh, path=Path(source) if source else None)):
            events.append(
                ProvenanceEvent(
                    getattr(record, "field_dependencies", {}),
                    values=record,
                    source=source,
                    index=index,
                    source_format="evtx",
                )
            )
        return cls(events, source=source)

    @classmethod
    def from_evt(cls, fh: BufferedIOBase, source: str | None = None) -> OfflineExport:
        """Parse a legacy EVT file."""
        from dissect.eventlog.evt.evt import Evt

        events = [evt_record_to_provenance(record, source=source, index=index) for index, record in enumerate(Evt(fh))]
        return cls(events, source=source)

    @classmethod
    def from_file(cls, path: str | Path) -> OfflineExport:
        """Parse an XML, EVT or EVTX file based on its signature."""
        path = Path(path)
        with path.open("rb") as fh:
            magic = fh.read(8)
            fh.seek(0)
            if magic.startswith(b"LfLe"):
                return cls.from_evt(fh, source=str(path))
            if magic.startswith(b"ElfFile"):
                return cls.from_evtx(fh, source=str(path))
            return cls.from_xml(fh.read(), source=str(path))

    from_export = from_file

    def disclose(self, rule: DisclosureRule | None = None) -> list[Disclosure]:
        """Apply a disclosure rule to every event."""
        return [event.disclose(rule) for event in self.events]

    def evidence_for(
        self, field: str, event: int | str | None = None, expected: Any = UNSET
    ) -> list[EvidenceResolution]:
        """Resolve a field across the export, optionally limited to one event."""
        events = self._select(event)
        return [item.evidence_for(field, expected=expected) for item in events]

    resolve = evidence_for

    def corroborate(self, field: str, expected: Any = UNSET) -> EvidenceResolution:
        """Resolve one field across every event in the export."""
        return corroborate(*self.events, field_name=field, expected=expected)

    def prove(
        self, references: Iterable[DiagnosticReference], rule: DisclosureRule | None = None, strict: bool = False
    ) -> list[Proof]:
        """Prove a collection of diagnostic references."""
        proofs: list[Proof] = []
        for reference in references:
            if reference.event is None:
                proofs.extend(event.prove(reference, rule, strict=strict) for event in self.events)
                continue
            proofs.extend(event.prove(reference, rule, strict=strict) for event in self._select(reference.event))
        return proofs

    def conflicts(self, field: str | None = None) -> list[Conflict]:
        """Return conflicts for one field or for every field in the export."""
        results: list[Conflict] = []
        for event in self.events:
            names = [field] if field else list(event.dependencies)
            for name in names:
                results.extend(event.evidence_for(name, logical=True).conflicts)
        return results

    def _select(self, event: int | str | None) -> list[ProvenanceEvent]:
        if event is None:
            return self.events
        selected = [item for item in self.events if item.index == event]
        if not selected:
            raise KeyError(f"Unknown event {event!r}")
        return selected


def _group_sources(dependency: FieldDependency, field_name: str) -> tuple[EvidenceSet, ...]:
    by_route: dict[str, list[FieldSource]] = {}
    for source in dependency.sources:
        route = source.route or _default_route(source.kind)
        by_route.setdefault(route, []).append(source)

    result: list[EvidenceSet] = []
    for route, sources in by_route.items():
        value_sources = [source for source in sources if source.has_value]
        supporting = [source for source in sources if not source.has_value]
        if not value_sources:
            result.append(EvidenceSet(field_name, route, None, tuple(sources), has_value=False))
            continue

        grouped: dict[Any, list[FieldSource]] = {}
        for source in value_sources:
            grouped.setdefault(_value_key(source.value), []).append(source)
        result.extend(
            EvidenceSet(field_name, route, group[0].value, (*supporting, *group)) for group in grouped.values()
        )
    return tuple(result)


def _resolve_dependencies(
    dependencies: Iterable[FieldDependency], field_name: str, expected: Any = UNSET
) -> EvidenceResolution:
    sets: list[EvidenceSet] = []
    for dependency in dependencies:
        sets.extend(dependency.evidence_sets())

    supporting = tuple(item for item in sets if not item.has_value)
    value_sets = [item for item in sets if item.has_value]
    if not value_sets:
        return EvidenceResolution(field=field_name, found=bool(sets), supporting=supporting, alternatives=tuple(sets))

    groups: dict[Any, list[EvidenceSet]] = {}
    for item in value_sets:
        groups.setdefault(_value_key(item.value), []).append(item)

    values = tuple(group[0].value for group in groups.values())
    if len(groups) == 1:
        usable = tuple(value_sets)
        selected = _select_evidence(usable, expected)
        if selected is None:
            selected = usable[0]
        alternatives = tuple(item for item in sets if item not in usable)
        return EvidenceResolution(
            field=field_name,
            value=selected.value,
            found=True,
            selected=selected,
            usable=usable,
            supporting=supporting,
            alternatives=alternatives,
        )

    conflicts = (Conflict(field=field_name, values=values, evidence=tuple(value_sets)),)
    if expected is UNSET:
        selected = None
        usable = tuple(value_sets)
    else:
        selected = _select_evidence(value_sets, expected)
        usable = tuple(
            item for item in value_sets if selected is not None and _values_equal(item.value, selected.value)
        )
    return EvidenceResolution(
        field=field_name,
        value=selected.value if selected else None,
        found=True,
        selected=selected,
        usable=usable,
        supporting=supporting,
        alternatives=tuple(item for item in sets if item not in usable),
        conflicts=conflicts,
    )


def _select_evidence(evidence: Iterable[EvidenceSet], expected: Any) -> EvidenceSet | None:
    candidates = list(evidence)
    if expected is not UNSET:
        for candidate in candidates:
            if _values_equal(candidate.value, expected):
                return candidate
    if not candidates:
        return None
    return sorted(candidates, key=lambda item: _route_priority(item.route))[0]


def _route_priority(route: str) -> int:
    priority = {"header": 0, "substitution": 1, "mapping": 2, "template": 3, "structure": 4}
    return priority.get(route, 10)


def _default_route(kind: FieldKind) -> str:
    return {
        FieldKind.HEADER: "header",
        FieldKind.TEMPLATE: "template",
        FieldKind.SUBSTITUTION: "substitution",
        FieldKind.DERIVED: "structure",
    }[kind]


def _value_key(value: Any) -> Any:
    normalized = _comparison_value(value)
    if isinstance(normalized, bool):
        return ("bool", normalized)
    if isinstance(normalized, int):
        return ("int", int(normalized))
    if isinstance(normalized, float):
        return ("float", float(normalized))
    if isinstance(normalized, str):
        return ("str", str(normalized))
    try:
        hash(normalized)
    except TypeError:
        return (type(normalized).__name__, repr(normalized))
    return (type(normalized).__name__, normalized)


def _comparison_value(value: Any) -> Any:
    normalized = normalize_value(value)
    if isinstance(normalized, str):
        text = normalized.strip()
        if re.fullmatch(r"-?\d+", text):
            return int(text)
        if re.fullmatch(r"\d{4}-\d{2}-\d{2}T.*", text):
            try:
                return datetime.fromisoformat(text.replace("Z", "+00:00"))
            except ValueError:
                pass
    return normalized


def _values_equal(left: Any, right: Any) -> bool:
    return _value_key(left) == _value_key(right)


def normalize_value(value: Any) -> Any:
    """Unwrap parser-specific wrappers and make values comparable."""
    if value is None:
        return None
    if value.__class__.__name__ == "BxmlSub" and hasattr(value, "get"):
        return normalize_value(value.get())
    if isinstance(value, (list, tuple)):
        return tuple(normalize_value(item) for item in value)
    if isinstance(value, dict):
        return tuple(sorted((str(key), normalize_value(item)) for key, item in value.items()))
    if isinstance(value, bytes):
        return value.hex()
    if isinstance(value, datetime):
        if value.tzinfo is None:
            value = value.replace(tzinfo=timezone.utc)
        return value.isoformat()
    return value


def _source_to_dict(source: FieldSource, redact: bool = False) -> dict[str, Any]:
    return {
        "kind": source.kind.value,
        "location": source.location,
        "route": source.route or _default_route(source.kind),
        "value": _json_value(source.value) if source.has_value and not redact else None,
        "has_value": source.has_value,
        "redacted": redact and source.has_value,
        "sub_id": source.sub_id,
        "format": source.source_format,
        "record": source.record,
        "note": source.note,
    }


def _json_value(value: Any) -> Any:
    value = normalize_value(value)
    if isinstance(value, tuple):
        return [_json_value(item) for item in value]
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return str(value)


def _local_name(tag: str) -> str:
    if tag.startswith("{") and "}" in tag:
        return tag.split("}", 1)[1]
    return tag


def _section_from_path(path: Iterable[Element]) -> str | None:
    for element in path:
        name = _local_name(element.tag)
        if name in ("System", "EventData", "UserData"):
            return name
    return None


def _tag_path(path: Iterable[Element], element: Element) -> str:
    return "/".join(_local_name(item.tag) for item in [*path, element])


def map_xml_element(
    element: Element, path: list[Element], collection: KeyValueCollection, source: str | None = None
) -> None:
    """Map an XML event node into ``collection`` and record field provenance."""
    for child in list(element):
        map_xml_element(child, [*path, element], collection, source=source)

    tag = _local_name(element.tag)
    if tag == "Event" and not path:
        return

    section = _section_from_path(path)
    location = _tag_path(path, element)
    text = element.text
    if text is not None and text.strip():
        field_name = _xml_text_field(element, path, tag, section)
        logical_name = tag if field_name == tag else field_name
        is_data_name = tag == "Data" and "Name" in element.attrib and section == "EventData"
        synthetic = field_name != tag and not is_data_name
        dependency = FieldDependency(
            field=field_name, logical_name=logical_name, derived=synthetic, synthetic=synthetic
        )
        dependency.add_source(
            FieldSource(FieldKind.TEMPLATE, location, route="template", source_format="xml", record=source)
        )
        if section == "System":
            dependency.add_source(
                FieldSource(FieldKind.HEADER, location, value=text, has_value=True, route="header", source_format="xml")
            )
        dependency.add_source(
            FieldSource(
                FieldKind.SUBSTITUTION,
                location,
                value=text,
                has_value=True,
                route="substitution",
                source_format="xml",
            )
        )
        if synthetic:
            dependency.add_source(
                FieldSource(FieldKind.DERIVED, f"joined:{location}", route="structure", source_format="xml")
            )
        collection.set_with_provenance(field_name, text, dependency)

    for key, value in element.attrib.items():
        key = _local_name(key)
        if key in ("xmlns", "Name") and tag == "Data":
            continue
        if key == "xmlns":
            continue

        field_name = "_".join([*(_local_name(item.tag) for item in path[2:]), tag, key])
        dependency = FieldDependency(field=field_name, logical_name=field_name, derived=True, synthetic=True)
        dependency.add_source(
            FieldSource(
                FieldKind.TEMPLATE,
                f"{location}/@{key}",
                route="template",
                source_format="xml",
            )
        )
        if section == "System":
            dependency.add_source(
                FieldSource(
                    FieldKind.HEADER,
                    f"{location}/@{key}",
                    value=value,
                    has_value=True,
                    route="header",
                    source_format="xml",
                )
            )
            dependency.add_source(
                FieldSource(
                    FieldKind.SUBSTITUTION,
                    f"{location}/@{key}",
                    value=value,
                    has_value=True,
                    route="substitution",
                    source_format="xml",
                )
            )
            dependency.add_source(
                FieldSource(
                    FieldKind.TEMPLATE,
                    f"{location}/@{key}",
                    value=value,
                    has_value=True,
                    route="template",
                    source_format="xml",
                )
            )
        else:
            dependency.add_source(
                FieldSource(
                    FieldKind.TEMPLATE,
                    f"{location}/@{key}",
                    value=value,
                    has_value=True,
                    route="template",
                    source_format="xml",
                )
            )
        dependency.add_source(
            FieldSource(FieldKind.DERIVED, f"joined:{location}/@{key}", route="structure", source_format="xml")
        )
        collection.set_with_provenance(field_name, value, dependency)


def _xml_text_field(element: Element, path: list[Element], tag: str, section: str | None) -> str:
    if tag == "Data" and "Name" in element.attrib and section == "EventData":
        return str(element.attrib["Name"])
    return "_".join([*(_local_name(item.tag) for item in path[2:]), tag])


def xml_event_to_collection(element: Element, source: str | None = None) -> KeyValueCollection:
    """Convert one XML ``Event`` element into a collection with provenance."""
    from dissect.eventlog.utils import KeyValueCollection

    collection = KeyValueCollection()
    collection.source = source
    map_xml_element(element, [], collection, source=source)
    return collection


def parse_xml_export(data: str | bytes | Path, source: str | None = None) -> list[ProvenanceEvent]:
    """Parse one or more XML event records from an offline export."""
    if isinstance(data, Path) and source is None:
        source = str(data)
    if isinstance(data, str) and "<" not in data and source is None:
        source = data
    elements = xml_event_elements(data)
    events = []
    for index, element in enumerate(elements):
        collection = xml_event_to_collection(element, source=source)
        events.append(
            ProvenanceEvent(
                collection.field_dependencies,
                values=collection,
                source=source,
                index=index,
                source_format="xml",
            )
        )
    return events


def xml_event_elements(data: str | bytes | Path) -> list[Element]:
    """Return the ``Event`` elements from an XML export."""
    if isinstance(data, Path):
        raw = data.read_bytes()
    elif isinstance(data, str) and "<" not in data:
        try:
            path = Path(data)
            raw = path.read_bytes() if path.exists() else data
        except OSError:
            raw = data
    elif hasattr(data, "read"):
        raw = data.read()
    else:
        raw = data

    if isinstance(raw, str):
        raw_text = raw
        raw_bytes = raw.encode("utf-8")
    else:
        raw_bytes = raw
        try:
            raw_text = raw.decode("utf-8-sig")
        except UnicodeDecodeError:
            raw_text = raw.decode("windows-1252", errors="replace")

    try:
        root = ET.fromstring(raw_bytes)
    except ET.ParseError:
        # ``wevtutil`` can emit a bare sequence of Event elements.
        stripped = raw_text.lstrip()
        if stripped.startswith("<?xml"):
            stripped = stripped.split("?>", 1)[-1]
        raw_text = stripped
        root = ET.fromstring(f"<Events>{raw_text}</Events>".encode())

    if _local_name(root.tag) == "Event":
        return [root]
    return [element for element in root.iter() if _local_name(element.tag) == "Event"]


def evt_record_to_provenance(record: Any, source: str | None = None, index: int | str | None = None) -> ProvenanceEvent:
    """Build provenance for a parsed legacy EVT record.

    The legacy EVT layout stores a record header, a provider-supplied template
    and a list of substitution strings.  The template itself is not embedded in
    the log; it lives in the provider's message file.  We therefore keep the
    header fields and the positional substitution values separate and mark the
    bit-mask fields as derived from ``EventID``.
    """
    header = record.record
    dependencies: dict[str, FieldDependency] = {}
    values: dict[str, Any] = {}

    def add_header(name: str, value: Any) -> None:
        dependency = FieldDependency(field=name, logical_name=name)
        dependency.add_source(
            FieldSource(FieldKind.HEADER, f"EVENTLOGRECORD/{name}", value=value, has_value=True, route="header")
        )
        dependencies[name] = dependency
        values[name] = value

    for name in (
        "RecordNumber",
        "TimeGenerated",
        "TimeWritten",
        "EventID",
        "EventType",
        "EventCategory",
        "SourceName",
        "Computername",
        "UserSid",
    ):
        add_header(name, getattr(record, name))

    for name, mask in (
        ("EventCode", 0x0000FFFF),
        ("EventFacility", 0x0FFF0000),
        ("EventCustomerFlag", 0x20000000),
        ("EventSeverity", 0xC0000000),
    ):
        dependency = FieldDependency(field=name, logical_name=name, derived=True, depends_on=["EventID"])
        dependency.add_source(
            FieldSource(
                FieldKind.HEADER,
                "EVENTLOGRECORD/EventID",
                value=record.EventID,
                has_value=True,
                route="header",
            )
        )
        dependency.add_source(
            FieldSource(
                FieldKind.DERIVED,
                f"EVENTLOGRECORD/EventID & 0x{mask:08x}",
                value=record.EventID & mask,
                has_value=True,
                route="derived",
                note=f"bit mask 0x{mask:08x}",
            )
        )
        dependencies[name] = dependency
        values[name] = getattr(record, name)

    strings = FieldDependency(field="Strings", logical_name="Strings", derived=True)
    strings.add_source(
        FieldSource(
            FieldKind.SUBSTITUTION,
            "Strings",
            value=record.Strings,
            has_value=True,
            route="substitution",
            note="legacy EVT substitution strings",
        )
    )
    for position, value in enumerate(record.Strings):
        strings.add_source(
            FieldSource(
                FieldKind.SUBSTITUTION,
                f"Strings[{position}]",
                value=value,
                has_value=False,
                route="substitution",
                sub_id=position,
                note="legacy EVT substitution string",
            )
        )
        strings.add_source(
            FieldSource(FieldKind.TEMPLATE, f"Template/position[{position}]", route="template", note="unresolved")
        )
    dependencies["Strings"] = strings
    values["Strings"] = record.Strings

    data = FieldDependency(field="Data", logical_name="Data")
    data.add_source(
        FieldSource(FieldKind.SUBSTITUTION, "Data", value=record.Data, has_value=True, route="substitution")
    )
    dependencies["Data"] = data
    values["Data"] = record.Data

    if header is not None:
        for name in ("Length", "Reserved", "RecordNumber", "TimeGenerated", "TimeWritten", "EventID"):
            if name in dependencies and name == "RecordNumber" and hasattr(header, name):
                dependencies[name].add_source(
                    FieldSource(
                        FieldKind.HEADER,
                        f"EVENTLOGRECORD/{name}",
                        value=getattr(header, name),
                        has_value=True,
                        route="header_raw",
                    )
                )

    return ProvenanceEvent(dependencies, values=values, source=source, index=index, source_format="evt")


def build_field_dependencies(value: Any) -> dict[str, FieldDependency]:
    """Build a field dependency map from a supported parsed object."""
    from dissect.eventlog.utils import KeyValueCollection

    if isinstance(value, ProvenanceEvent):
        return value.dependencies
    if isinstance(value, KeyValueCollection):
        return value.field_dependencies
    if isinstance(value, Mapping):
        return FieldDependencyMap(
            {str(name): FieldDependency(field=str(name), logical_name=str(name), sources=[]) for name in value}
        )
    field_dependencies = getattr(value, "field_dependencies", None)
    if field_dependencies is not None:
        return FieldDependencyMap(dict(field_dependencies))
    raise TypeError(f"Unsupported value for field dependency extraction: {type(value).__name__}")


def field_dependencies(value: Any) -> dict[str, FieldDependency]:
    """Alias for :func:`build_field_dependencies`."""
    return build_field_dependencies(value)


def resolve_evidence(value: Any, field_name: str, expected: Any = UNSET) -> EvidenceResolution:
    """Resolve evidence for a field from any supported parsed object."""
    if isinstance(value, ProvenanceEvent):
        return value.evidence_for(field_name, expected=expected)
    event = ProvenanceEvent(build_field_dependencies(value), values=value if isinstance(value, Mapping) else None)
    return event.evidence_for(field_name, expected=expected)


def disclose(value: Any, rule: DisclosureRule | None = None) -> Disclosure:
    """Apply a disclosure rule to any supported parsed object."""
    if isinstance(value, ProvenanceEvent):
        return value.disclose(rule)
    event = ProvenanceEvent(build_field_dependencies(value), values=value if isinstance(value, Mapping) else None)
    return event.disclose(rule)


def corroborate(*values: Any, field_name: str, expected: Any = UNSET) -> EvidenceResolution:
    """Resolve a field across two or more representations or events."""
    dependencies: list[FieldDependency] = []
    for value in values:
        if isinstance(value, ProvenanceEvent):
            dependencies.extend(
                [dep for dep in value.dependencies.values() if (dep.logical_name or dep.field) == field_name]
            )
            continue
        dependencies.extend(
            dep
            for dep in build_field_dependencies(value).values()
            if (dep.logical_name or dep.field) == field_name or dep.field == field_name
        )

    resolution = _resolve_dependencies(dependencies, field_name, expected)
    resolution.found = bool(dependencies)
    return resolution


def _parse_reference(value: str) -> DiagnosticReference:
    if "=" in value:
        field_name, expected = value.split("=", 1)
        return DiagnosticReference(field_name.strip(), expected)
    return DiagnosticReference(value.strip())


def analyze_offline_export(
    source: OfflineExport | str | bytes | Path,
    fields: Iterable[str] | None = None,
    references: Iterable[DiagnosticReference | str] = (),
    rule: DisclosureRule | None = None,
    include_hidden: bool = False,
) -> list[dict[str, Any]]:
    """Build a reviewer-safe provenance report for an offline export.

    The default rule exposes the three reviewer fields
    (:data:`DEFAULT_REVIEW_FIELDS`).  Values from fields outside the rule are
    redacted unless ``include_hidden`` is set for an analyst-only report.
    """
    export = source if isinstance(source, OfflineExport) else OfflineExport(source)
    rule = rule or DisclosureRule.only(*(fields if fields is not None else DEFAULT_REVIEW_FIELDS))
    parsed_references = [
        reference if isinstance(reference, DiagnosticReference) else _parse_reference(reference)
        for reference in references
    ]

    report = []
    for event in export:
        disclosure = event.disclose(rule)
        visible = None if include_hidden else set(disclosure.visible)
        item: dict[str, Any] = {
            "event": event.to_dict(include_evidence=include_hidden, visible_fields=visible),
            "disclosure": disclosure.to_dict(),
        }
        if parsed_references:
            item["proofs"] = [
                event.prove(reference, rule).to_dict(include_hidden=include_hidden) for reference in parsed_references
            ]
        report.append(item)
    return report


analyze_export = analyze_offline_export


FieldOrigin = FieldSource
Evidence = EvidenceSet
DisclosurePolicy = DisclosureRule
DiagnosticCitation = DiagnosticReference
OfflineEvent = ProvenanceEvent
build_dependency_graph = build_field_dependencies


def main(argv: list[str] | None = None) -> int:
    """Command line entry point for a field dependency report."""
    parser = argparse.ArgumentParser(description="Report field-level provenance for an offline Windows event export")
    parser.add_argument("export", type=Path, help="XML, EVT or EVTX export to inspect")
    parser.add_argument(
        "--field",
        action="append",
        default=[],
        help="Reviewer field to disclose (defaults to Provider_Name, EventID, Computer)",
    )
    parser.add_argument("--cite", action="append", default=[], help="Diagnostic reference, optionally FIELD=VALUE")
    parser.add_argument("--event", type=int, help="Limit the report to one event index")
    parser.add_argument("--evidence", action="store_true", help="Include all evidence routes in the report")
    parser.add_argument("--all", action="store_true", help="Analyst view: include values from non-disclosed fields")
    args = parser.parse_args(argv)

    export = OfflineExport.from_file(args.export)
    fields = args.field or sorted(DEFAULT_REVIEW_FIELDS)
    rule = DisclosureRule.only(*fields)
    references = [_parse_reference(value) for value in args.cite]
    events = export._select(args.event) if args.event is not None else export.events

    report = []
    for event in events:
        disclosure = event.disclose(rule)
        visible = None if args.all else set(disclosure.visible)
        item = {
            "event": event.to_dict(include_evidence=args.evidence, visible_fields=visible),
            "disclosure": disclosure.to_dict(),
        }
        if references:
            item["proofs"] = [event.prove(reference, rule).to_dict(include_hidden=args.all) for reference in references]
        report.append(item)

    print(json.dumps(report, indent=2, default=str))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
