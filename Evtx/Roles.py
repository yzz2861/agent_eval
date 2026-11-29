#    This file is part of python-evtx.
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
"""
explicit, pattern-driven extraction of identity roles from event records.

Events frequently carry several security identifiers (SIDs) at once, such as a
Subject, a Target, and an agent principal. Treating the first SID in document
order as the operator misattributes actions during an investigation.

This module binds roles to identities only through explicit patterns keyed by
(provider name, event ID, event version) and a field path within the event
payload. Display names and field ordering are never used to guess semantics.

Rules:
  - a role is resolved only when its bound field path matches exactly one
    non-empty field;
  - duplicate matches and missing patterns leave the role unresolved;
  - the raw SID string, the original field position, and the role
    interpretation are kept as separate facts;
  - no directory lookup is ever performed, so SIDs remain opaque strings.
"""

import enum
import dataclasses
import xml.etree.ElementTree as ET


class Role(str, enum.Enum):
    """
    the semantic part an identity plays in an event.
    """

    INITIATOR = "initiator"
    TARGET = "target"
    AGENT = "agent"


class Status(str, enum.Enum):
    """
    the outcome of attempting to bind a role to an identity.
    """

    RESOLVED = "resolved"
    UNRESOLVED = "unresolved"


@dataclasses.dataclass(frozen=True)
class FieldBinding:
    """
    binds one role to one field path within the event payload.

    Attributes:
      path (str): field path relative to the Event root, such as
        "EventData/Data[@Name='SubjectUserSid']" or "EventData/TargetUserSid".
      role (Role): the role assigned to the identity found at the path.
    """

    path: str
    role: Role


@dataclasses.dataclass(frozen=True)
class EventPattern:
    """
    an explicit role extraction pattern for one event shape.

    Attributes:
      provider (str): the exact Provider Name from the System section.
      event_id (int): the event ID.
      version (int): the event version.
      bindings (tuple[FieldBinding, ...]): the role bindings for this shape.
    """

    provider: str
    event_id: int
    version: int
    bindings: tuple

    def key(self):
        """
        Returns:
          tuple[str, int, int]: the registry key for this pattern.
        """
        return (self.provider, self.event_id, self.version)


@dataclasses.dataclass
class IdentityAssignment:
    """
    the result of evaluating one field binding against one event.

    The raw SID, the original field position, and the role interpretation are
    kept as separate attributes so reviewers can verify each independently.

    Attributes:
      role (str): the role this binding targets.
      status (Status): resolved or unresolved.
      raw_sid (str | None): the SID exactly as recorded, never resolved
        against a directory; None when unresolved.
      field_path (str): the bound field path.
      field_position (int | None): zero-based index of the matched element
        among its parent's children, in document order; None when no field
        matched.
      rationale (str): human-readable explanation of why the identity was
        placed in this role, or why it was left unresolved.
    """

    role: str
    status: Status
    raw_sid: object
    field_path: str
    field_position: object
    rationale: str

    def to_dict(self):
        """
        Returns:
          dict: a JSON-serializable view of this assignment.
        """
        return {
            "role": self.role,
            "status": self.status.value,
            "raw_sid": self.raw_sid,
            "field_path": self.field_path,
            "field_position": self.field_position,
            "rationale": self.rationale,
        }


@dataclasses.dataclass
class RoleExtraction:
    """
    the complete role extraction result for one event.

    Attributes:
      provider (str): the Provider Name from the System section.
      event_id (int | None): the event ID, or None if unparsable.
      version (int | None): the event version, or None if absent/unparsable.
      assignments (list[IdentityAssignment]): one entry per binding of the
        matched pattern; empty when no pattern matched.
      notes (list[str]): reviewer-facing remarks, such as a missing pattern.
    """

    provider: object
    event_id: object
    version: object
    assignments: list
    notes: list

    @property
    def status(self):
        """
        Returns:
          str: "resolved" when every binding resolved, "unresolved" when no
          binding resolved, otherwise "partial".
        """
        if not self.assignments:
            return Status.UNRESOLVED.value
        resolved = sum(1 for a in self.assignments if a.status == Status.RESOLVED)
        if resolved == len(self.assignments):
            return Status.RESOLVED.value
        if resolved == 0:
            return Status.UNRESOLVED.value
        return "partial"

    def to_dict(self):
        """
        Returns:
          dict: a JSON-serializable view that lets an investigator review why
          each identity was placed in its role.
        """
        return {
            "provider": self.provider,
            "event_id": self.event_id,
            "version": self.version,
            "status": self.status,
            "identities": [a.to_dict() for a in self.assignments],
            "notes": list(self.notes),
        }


def _strip_namespace(tag):
    """
    Args:
      tag (str): an element tag, possibly carrying a "{namespace}" prefix.

    Returns:
      str: the local tag name without any namespace.
    """
    if "}" in tag:
        return tag.rsplit("}", 1)[1]
    return tag


def parse_event(xml):
    """
    parse an event XML document and drop namespaces so field paths stay short.

    Args:
      xml (str | ET.Element): the rendered event XML or an Element root.

    Returns:
      ET.Element: the Event root element with namespace-free tags.

    Raises:
      ValueError: if the root element is not an Event element.
    """
    if isinstance(xml, ET.Element):
        root = xml
    else:
        root = ET.fromstring(xml)
    for element in root.iter():
        element.tag = _strip_namespace(element.tag)
    if root.tag != "Event":
        raise ValueError("expected an Event root element, got: %s" % (root.tag,))
    return root


def _parse_path_segment(segment):
    """
    parse one path segment such as "Data[@Name='SubjectUserSid']".

    Args:
      segment (str): the path segment.

    Returns:
      tuple[str, str | None, str | None]: (tag, attribute name, attribute
      value); attribute parts are None for plain tag segments.

    Raises:
      ValueError: if the segment is not a supported field path segment.
    """
    if "[" not in segment:
        return segment, None, None
    if not segment.endswith("]"):
        raise ValueError("unsupported field path segment: %s" % (segment,))
    tag, predicate = segment[:-1].split("[", 1)
    if not predicate.startswith("@") or "=" not in predicate:
        raise ValueError("unsupported field path predicate: %s" % (predicate,))
    attr, _, value = predicate[1:].partition("=")
    if len(value) < 2 or not (value.startswith("'") and value.endswith("'")):
        raise ValueError("unsupported field path predicate: %s" % (predicate,))
    return tag, attr, value[1:-1]


def find_field(root, path):
    """
    find all elements matching a field path relative to the Event root.

    Args:
      root (ET.Element): the namespace-free Event root element.
      path (str): the field path, such as "EventData/Data[@Name='TargetUserSid']".

    Returns:
      list[tuple[ET.Element, int]]: (element, position) pairs, where position
      is the zero-based index of the element among its parent's children in
      document order.
    """
    segments = [_parse_path_segment(s) for s in path.split("/") if s]
    # (element, parent) pairs; the root has no parent and no position.
    current = [(root, None)]
    for tag, attr, value in segments:
        matched = []
        for element, _ in current:
            for child in element:
                if child.tag != tag:
                    continue
                if attr is not None and child.get(attr) != value:
                    continue
                matched.append((child, element))
        current = matched
    results = []
    for element, parent in current:
        position = list(parent).index(element) if parent is not None else 0
        results.append((element, position))
    return results


def _system_value(root, tag):
    """
    Args:
      root (ET.Element): the Event root element.
      tag (str): a child tag of the System section.

    Returns:
      str | None: the text of the first matching element, or None.
    """
    system = root.find("System")
    if system is None:
        return None
    element = system.find(tag)
    if element is None or element.text is None:
        return None
    return element.text.strip()


def _parse_int(value):
    """
    Args:
      value (str | None): a decimal integer string, or None.

    Returns:
      int | None: the parsed integer, or None when unparsable.
    """
    if value is None:
        return None
    try:
        return int(value, 10)
    except ValueError:
        return None


def _evaluate_binding(root, binding):
    """
    evaluate one field binding against one event.

    Args:
      root (ET.Element): the namespace-free Event root element.
      binding (FieldBinding): the binding to evaluate.

    Returns:
      IdentityAssignment: the resolved or unresolved assignment.
    """
    matches = find_field(root, binding.path)
    if len(matches) > 1:
        positions = [position for _, position in matches]
        return IdentityAssignment(
            role=binding.role.value,
            status=Status.UNRESOLVED,
            raw_sid=None,
            field_path=binding.path,
            field_position=None,
            rationale=(
                "role '%s' left unresolved: field path '%s' matched %d fields "
                "at positions %s; duplicate fields are never disambiguated by order"
                % (binding.role.value, binding.path, len(matches), positions)
            ),
        )
    if not matches:
        return IdentityAssignment(
            role=binding.role.value,
            status=Status.UNRESOLVED,
            raw_sid=None,
            field_path=binding.path,
            field_position=None,
            rationale=(
                "role '%s' left unresolved: field path '%s' matched no field in this event"
                % (binding.role.value, binding.path)
            ),
        )
    element, position = matches[0]
    raw_sid = (element.text or "").strip()
    if not raw_sid:
        return IdentityAssignment(
            role=binding.role.value,
            status=Status.UNRESOLVED,
            raw_sid=None,
            field_path=binding.path,
            field_position=position,
            rationale=(
                "role '%s' left unresolved: field path '%s' matched one field "
                "at position %d but its value is empty" % (binding.role.value, binding.path, position)
            ),
        )
    return IdentityAssignment(
        role=binding.role.value,
        status=Status.RESOLVED,
        raw_sid=raw_sid,
        field_path=binding.path,
        field_position=position,
        rationale=(
            "role '%s' resolved from field path '%s' at position %d by explicit "
            "pattern binding; raw SID kept verbatim without any directory lookup"
            % (binding.role.value, binding.path, position)
        ),
    )


def extract_roles(xml, patterns=None):
    """
    extract identity roles from one event using explicit patterns only.

    Args:
      xml (str | ET.Element): the rendered event XML or an Element root.
      patterns (list[EventPattern] | None): the patterns to consult; defaults
        to DEFAULT_PATTERNS.

    Returns:
      RoleExtraction: the extraction result, with unresolved roles left
      pending whenever the pattern is unknown or a field is duplicated.
    """
    if patterns is None:
        patterns = DEFAULT_PATTERNS
    registry = {pattern.key(): pattern for pattern in patterns}

    root = parse_event(xml)
    provider = None
    system = root.find("System")
    if system is not None:
        provider_element = system.find("Provider")
        if provider_element is not None:
            provider = provider_element.get("Name")
    event_id = _parse_int(_system_value(root, "EventID"))
    version = _parse_int(_system_value(root, "Version"))
    notes = []

    pattern = registry.get((provider, event_id, version))
    if pattern is None:
        notes.append(
            "no explicit pattern registered for provider=%r event_id=%r version=%r; "
            "all roles left unresolved rather than guessed from display names or field order"
            % (provider, event_id, version)
        )
        return RoleExtraction(
            provider=provider,
            event_id=event_id,
            version=version,
            assignments=[],
            notes=notes,
        )

    assignments = [_evaluate_binding(root, binding) for binding in pattern.bindings]
    return RoleExtraction(
        provider=provider,
        event_id=event_id,
        version=version,
        assignments=assignments,
        notes=notes,
    )


# explicit role bindings for well-known event shapes.
# entries here must be reviewed per (provider, event id, version);
# never add a binding based on a field's display name alone.
DEFAULT_PATTERNS = [
    # Security 4624 (logon), version 2: Subject is the initiator of the logon
    # request, Target is the account that was logged on.
    EventPattern(
        provider="Microsoft-Windows-Security-Auditing",
        event_id=4624,
        version=2,
        bindings=(
            FieldBinding(path="EventData/Data[@Name='SubjectUserSid']", role=Role.INITIATOR),
            FieldBinding(path="EventData/Data[@Name='TargetUserSid']", role=Role.TARGET),
        ),
    ),
    # Security 4648 (explicit credential logon), version 0: Subject is the
    # initiator, Target is the account whose credentials were used.
    EventPattern(
        provider="Microsoft-Windows-Security-Auditing",
        event_id=4648,
        version=0,
        bindings=(
            FieldBinding(path="EventData/Data[@Name='SubjectUserSid']", role=Role.INITIATOR),
            FieldBinding(path="EventData/Data[@Name='TargetUserSid']", role=Role.TARGET),
        ),
    ),
    # Security 4662 (object access), version 0: Subject is the initiator.
    EventPattern(
        provider="Microsoft-Windows-Security-Auditing",
        event_id=4662,
        version=0,
        bindings=(FieldBinding(path="EventData/Data[@Name='SubjectUserSid']", role=Role.INITIATOR),),
    ),
]
