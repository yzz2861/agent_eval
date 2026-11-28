"""Offline message reproduction credentials for rendered event messages.

When event text is recorded on-site, the rendered message depends on three
inputs that may each change afterwards: the event record itself, the template
resource that defines the fields of the event and the localized message string
(the language pack). This module pins the identity of each of those inputs in
a MessageCredential so that a recorded message can be reproduced and verified
offline:

- the record is pinned by a digest of its canonicalized fields;
- the template resource is pinned by a digest of the field skeleton of the
  message (placeholder order bound to field names), independent of wording;
- the localization is pinned by a digest of the exact message wording.

Because the template identity ignores the literal wording, two translations
that are phrased differently still point at the same set of fields, while any
change in field positions is exposed through diff_field_positions. A
credential can be checked with structure only (no specific resource version
needed) or be fully recomputed after supplying a specific version of the
localized message.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import asdict, dataclass, field
from datetime import datetime
from typing import TYPE_CHECKING, Any

from dissect.eventlog.bxml import BxmlSub

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence

    from typing_extensions import Self

FORMAT_VERSION = 1
ALGORITHM = "sha256"

_PLACEHOLDER_RE = re.compile(r"%(%)|%(\d{1,2})(?:!([^!]*)!)?")


@dataclass(frozen=True)
class Placeholder:
    """A single %n insert in a message format string."""

    index: int
    format: str | None = None


@dataclass(frozen=True)
class FieldPositionChange:
    """A detected change of a placeholder position between two message versions."""

    index: int
    change: str
    old_position: int | None
    new_position: int | None


@dataclass(frozen=True)
class MessageFormat:
    """A parsed (localized) message format string such as 'The %1 service entered the %2 state.'."""

    tokens: tuple[str | Placeholder, ...]

    @classmethod
    def parse(cls, message: str) -> Self:
        """Parse a message format string into literal and placeholder tokens.

        Supports %n inserts (1-99), optional %n!format! specifiers and the
        %% escape. %0 is not a valid insert and is kept as literal text,
        as is a lone % character.
        """
        tokens: list[str | Placeholder] = []
        literal: list[str] = []
        offset = 0
        while offset < len(message):
            if message[offset] != "%":
                literal.append(message[offset])
                offset += 1
                continue

            match = _PLACEHOLDER_RE.match(message, offset)
            if match is None:
                literal.append(message[offset])
                offset += 1
                continue

            index = match.group(2)
            if match.group(1) is None and index != "0":
                if literal:
                    tokens.append("".join(literal))
                    literal = []
                tokens.append(Placeholder(int(index), match.group(3)))
            else:
                # "%%" collapses to a single percent sign, "%0" stays as-is
                literal.append("%" if match.group(1) else match.group(0))
            offset = match.end()

        if literal:
            tokens.append("".join(literal))
        return cls(tokens=tuple(tokens))

    @property
    def placeholders(self) -> tuple[Placeholder, ...]:
        """All placeholders in order of appearance."""
        return tuple(token for token in self.tokens if isinstance(token, Placeholder))

    @property
    def field_positions(self) -> tuple[int, ...]:
        """Placeholder indices in order of appearance."""
        return tuple(placeholder.index for placeholder in self.placeholders)

    @property
    def structure_digest(self) -> str:
        """Wording-independent digest of the placeholder skeleton.

        Two translations with identical placeholder usage share this digest,
        so differently worded messages point at the same set of fields.
        """
        skeleton = [[placeholder.index, placeholder.format] for placeholder in self.placeholders]
        return _digest_json(skeleton)

    def render(self, values: Mapping[int, Any]) -> str:
        """Render the message by substituting every placeholder with its value."""
        parts = []
        for token in self.tokens:
            if isinstance(token, Placeholder):
                if token.index not in values:
                    raise KeyError(f"missing value for placeholder %{token.index}")
                parts.append(_format_value(values[token.index]))
            else:
                parts.append(token)
        return "".join(parts)


def _occurrences(positions: Sequence[int]) -> dict[int, tuple[int, ...]]:
    result: dict[int, list[int]] = {}
    for position, index in enumerate(positions):
        result.setdefault(index, []).append(position)
    return {index: tuple(found) for index, found in result.items()}


def diff_field_positions(old: Sequence[int], new: Sequence[int]) -> list[FieldPositionChange]:
    """Compare two placeholder position sequences and report what moved.

    Returns a change entry for every placeholder index that was added,
    removed or moved (including a changed number of occurrences).
    """
    old_positions = _occurrences(old)
    new_positions = _occurrences(new)

    changes = []
    for index in sorted(set(old_positions) | set(new_positions)):
        old_found = old_positions.get(index)
        new_found = new_positions.get(index)
        if old_found is None:
            changes.append(FieldPositionChange(index, "added", None, new_found[0]))
        elif new_found is None:
            changes.append(FieldPositionChange(index, "removed", old_found[0], None))
        elif old_found != new_found:
            changes.append(FieldPositionChange(index, "moved", old_found[0], new_found[0]))
    return changes


def _normalize(value: Any) -> Any:
    if isinstance(value, BxmlSub):
        return _normalize(value.get())
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value).hex()
    if isinstance(value, dict):
        return {str(key): _normalize(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_normalize(item) for item in value]
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return str(value)


def _format_value(value: Any) -> str:
    normalized = _normalize(value)
    if isinstance(normalized, str):
        return normalized
    return str(normalized)


def _digest_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _digest_json(value: Any) -> str:
    return _digest_text(json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False))


def digest_record(record: Mapping[str, Any]) -> str:
    """Digest of a canonicalized event record, e.g. one parsed by Evtx."""
    return _digest_json(_normalize(record))


def _template_skeleton(message_format: MessageFormat, fields: Mapping[int, str]) -> list[list[Any]]:
    return [
        [placeholder.index, fields.get(placeholder.index), placeholder.format]
        for placeholder in message_format.placeholders
    ]


def _template_digest(message_format: MessageFormat, fields: Mapping[int, str]) -> str:
    return _digest_json(_template_skeleton(message_format, fields))


@dataclass
class Verification:
    """Outcome of verifying a record and/or message against a credential.

    Every check that was not performed is None. The field_changes attribute
    details how the placeholder positions of a supplied message differ from
    the pinned message.
    """

    record: bool | None = None
    template: bool | None = None
    localization: bool | None = None
    rendered: bool | None = None
    field_changes: list[FieldPositionChange] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        """Whether all performed checks passed."""
        checks = (self.record, self.template, self.localization, self.rendered)
        return all(check for check in checks if check is not None)

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "record": self.record,
            "template": self.template,
            "localization": self.localization,
            "rendered": self.rendered,
            "field_changes": [asdict(change) for change in self.field_changes],
        }


@dataclass
class MessageCredential:
    """Pinned identities that allow a recorded event message to be reproduced offline.

    Attributes:
        record_digest: Digest of the canonicalized event record.
        template_digest: Digest of the field skeleton (placeholder order bound
            to field names), independent of the message wording.
        localization_digest: Digest of the exact localized message wording.
        rendered_digest: Digest of the fully rendered message text.
        fields: Binding of placeholder index to record field name.
        positions: Placeholder indices of the pinned message, in order of
            appearance.
    """

    record_digest: str
    template_digest: str
    localization_digest: str
    rendered_digest: str
    fields: dict[int, str]
    positions: list[int]

    @classmethod
    def create(cls, record: Mapping[str, Any], message: str, field_names: Sequence[str]) -> Self:
        """Pin a record, its template resource and a localized message in a credential.

        Args:
            record: The event record, e.g. one parsed by Evtx.
            message: The localized message format string (%1 based).
            field_names: Ordered template field names; %1 binds to the first
                name, %2 to the second, and so on.

        Raises:
            ValueError: If the message references a placeholder without a
                matching field name.
            KeyError: If a bound field is missing from the record.
        """
        message_format = MessageFormat.parse(message)

        fields: dict[int, str] = {}
        for placeholder in message_format.placeholders:
            if placeholder.index > len(field_names):
                raise ValueError(f"placeholder %{placeholder.index} has no field name at that position")
            fields.setdefault(placeholder.index, field_names[placeholder.index - 1])

        values = {}
        for index, name in fields.items():
            if name not in record:
                raise KeyError(f"record is missing field {name!r} bound to placeholder %{index}")
            values[index] = record[name]

        return cls(
            record_digest=digest_record(record),
            template_digest=_template_digest(message_format, fields),
            localization_digest=_digest_text(message),
            rendered_digest=_digest_text(message_format.render(values)),
            fields=fields,
            positions=list(message_format.field_positions),
        )

    def verify_structure(self, record: Mapping[str, Any] | None = None, message: str | None = None) -> Verification:
        """Verify only the structural identities (record and template resource).

        No specific version of the localized resource is required: any wording
        passes as long as the field positions are unchanged. Field position
        changes are reported in the returned verification.
        """
        result = Verification()
        if record is not None:
            result.record = digest_record(record) == self.record_digest
        if message is not None:
            message_format = MessageFormat.parse(message)
            result.template = _template_digest(message_format, self.fields) == self.template_digest
            result.field_changes = diff_field_positions(self.positions, message_format.field_positions)
        return result

    def verify(self, record: Mapping[str, Any], message: str) -> Verification:
        """Fully recompute the credential with a specific version of the localized resource.

        On top of the structural checks this also verifies the exact message
        wording and re-renders the message text from the record.
        """
        result = self.verify_structure(record, message)
        message_format = MessageFormat.parse(message)
        result.localization = _digest_text(message) == self.localization_digest
        try:
            values = {index: record[name] for index, name in self.fields.items()}
            result.rendered = _digest_text(message_format.render(values)) == self.rendered_digest
        except (KeyError, TypeError):
            result.rendered = False
        return result

    def field_changes(self, message: str) -> list[FieldPositionChange]:
        """Expose field position changes between the pinned message and the given message."""
        return diff_field_positions(self.positions, MessageFormat.parse(message).field_positions)

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": FORMAT_VERSION,
            "algorithm": ALGORITHM,
            "record": self.record_digest,
            "template": self.template_digest,
            "localization": self.localization_digest,
            "rendered": self.rendered_digest,
            "fields": {str(index): name for index, name in sorted(self.fields.items())},
            "positions": list(self.positions),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> Self:
        if data.get("algorithm") != ALGORITHM:
            raise ValueError(f"unsupported digest algorithm: {data.get('algorithm')}")
        return cls(
            record_digest=data["record"],
            template_digest=data["template"],
            localization_digest=data["localization"],
            rendered_digest=data["rendered"],
            fields={int(index): name for index, name in data["fields"].items()},
            positions=[int(position) for position in data["positions"]],
        )

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2, sort_keys=True)

    @classmethod
    def from_json(cls, data: str) -> Self:
        return cls.from_dict(json.loads(data))
