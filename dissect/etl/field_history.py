from __future__ import annotations

import csv
import hashlib
import io
import json
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any
from uuid import UUID

from defusedxml import ElementTree

from dissect.etl import manifest

if TYPE_CHECKING:
    from collections.abc import Iterable, Iterator, Mapping, Sequence
    from datetime import datetime

    from dissect.etl.etl import ETL, EventRecord


TYPE_SIZE = {
    "boolean": 1,
    "filetime": 8,
    "float": 4,
    "double": 8,
    "guid": 16,
    "hexint32": 4,
    "hexint64": 8,
    "int8": 1,
    "int16": 2,
    "int32": 4,
    "int64": 8,
    "ipaddrv4": 4,
    "ipaddrv6": 16,
    "sint8": 1,
    "sint16": 2,
    "sint32": 4,
    "sint64": 8,
    "sizet": 4,
    "systemtime": 16,
    "uint8": 1,
    "uint16": 2,
    "uint32": 4,
    "uint64": 8,
    "wchar": 2,
}


def _local_name(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _iter_elements(root: Any, name: str) -> Iterator[Any]:
    for element in root.iter():
        if _local_name(element.tag) == name:
            yield element


def _as_int(value: str | None) -> int | None:
    if value is None:
        return None
    try:
        return int(value, 0)
    except ValueError:
        return None


def _as_uuid(value: UUID | str) -> UUID:
    if isinstance(value, UUID):
        return value
    return UUID(str(value).strip("{}"))


def _format_timestamp(value: datetime | None) -> str | None:
    return value.isoformat() if value is not None else None


@dataclass(frozen=True, slots=True)
class ValidityWindow:
    """An inclusive time window in which a manifest template is considered valid.

    Both bounds are optional. Windows are allowed to overlap; callers must not
    assume that a provider/event/version maps to exactly one template.
    """

    start: datetime | None = None
    end: datetime | None = None

    def contains(self, moment: datetime) -> bool:
        """Return whether ``moment`` falls inside this window."""
        if self.start is not None and moment < self.start:
            return False
        return not (self.end is not None and moment > self.end)

    def overlaps(self, other: ValidityWindow) -> bool:
        """Return whether this window overlaps another window."""
        if self.start is not None and other.end is not None and self.start > other.end:
            return False
        return not (other.start is not None and self.end is not None and other.start > self.end)

    def to_dict(self) -> dict[str, str | None]:
        """Return a serialisable representation of the window."""
        return {"valid_from": _format_timestamp(self.start), "valid_to": _format_timestamp(self.end)}


@dataclass(frozen=True, slots=True)
class FieldDefinition:
    """A field inside a specific manifest template."""

    name: str
    in_type: str
    out_type: str | None
    index: int
    offset: int | None
    size: int | None
    count: str | None = None
    length: str | None = None
    max_length: str | None = None
    map_name: str | None = None

    @property
    def end(self) -> int | None:
        """End offset (exclusive) of the field, if it has a static size."""
        if self.offset is None or self.size is None:
            return None
        return self.offset + self.size

    def to_dict(self) -> dict[str, Any]:
        """Return a serialisable representation of the field."""
        return {
            "index": self.index,
            "name": self.name,
            "in_type": self.in_type,
            "out_type": self.out_type,
            "offset": self.offset,
            "size": self.size,
            "count": self.count,
            "length": self.length,
            "max_length": self.max_length,
            "map": self.map_name,
        }


@dataclass(frozen=True, slots=True)
class TemplateBinding:
    """A provider/event/version to template mapping with a verifiable fingerprint."""

    provider_guid: UUID
    provider_name: str
    provider_symbol: str | None
    event_id: int | None
    event_version: int | None
    template_id: str
    fields: tuple[FieldDefinition, ...]
    fingerprint: str
    validity: ValidityWindow
    source: str | None = None
    template_size: int | None = None
    dynamic: bool = False
    min_size: int | None = None

    @property
    def key(self) -> tuple[UUID, int | None, int | None, str]:
        """The provider/event/version/template identity of this binding."""
        return (self.provider_guid, self.event_id, self.event_version, self.template_id)

    def field(self, name: str) -> FieldDefinition | None:
        """Return the field with ``name`` from this template, if present."""
        return next((item for item in self.fields if item.name == name), None)

    def matches_payload(self, payload: bytes) -> bool:
        """Perform a cheap structural verification against an event payload."""
        if self.template_size is not None and not self.dynamic:
            return len(payload) == self.template_size
        if self.min_size is not None:
            return len(payload) >= self.min_size
        return True

    def to_dict(self) -> dict[str, Any]:
        """Return a serialisable representation of the binding."""
        return {
            "provider_guid": str(self.provider_guid),
            "provider_name": self.provider_name,
            "provider_symbol": self.provider_symbol,
            "event_id": self.event_id,
            "event_version": self.event_version,
            "template_id": self.template_id,
            "template_fingerprint": self.fingerprint,
            "template_size": self.template_size,
            "dynamic": self.dynamic,
            "min_size": self.min_size,
            **self.validity.to_dict(),
        }


@dataclass(frozen=True, slots=True)
class FieldOccurrence:
    """A field at a concrete point in a template's lineage."""

    binding: TemplateBinding
    field: FieldDefinition

    @property
    def column_key(self) -> tuple[Any, ...]:
        """A hashable identity for this field column."""
        return (
            self.binding.provider_guid,
            self.binding.event_id,
            self.binding.event_version,
            self.binding.template_id,
            self.binding.fingerprint,
            self.field.index,
            self.field.name,
            self.field.offset,
        )

    def to_dict(self) -> dict[str, Any]:
        """Return a flat serialisable representation of the occurrence."""
        return {
            "provider_guid": str(self.binding.provider_guid),
            "provider_name": self.binding.provider_name,
            "provider_symbol": self.binding.provider_symbol,
            "event_id": self.binding.event_id,
            "event_version": self.binding.event_version,
            "template_id": self.binding.template_id,
            "template_fingerprint": self.binding.fingerprint,
            "field_name": self.field.name,
            "field_type": self.field.in_type,
            "field_offset": self.field.offset,
            "field_size": self.field.size,
            **self.binding.validity.to_dict(),
        }


@dataclass(frozen=True, slots=True)
class EventSample:
    """A single event observation used for per-column statistics."""

    provider_guid: UUID
    event_id: int
    event_version: int | None
    offset: int
    timestamp: datetime | None = None
    payload: bytes | None = None
    label: str | None = None
    values: Mapping[str, Any] | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "provider_guid", _as_uuid(self.provider_guid))

    @classmethod
    def from_record(cls, record: EventRecord, offset: int) -> EventSample:
        """Create a sample from an :class:`EventRecord`."""
        header = record.header
        event_header = getattr(header, "header", None)
        event_id = getattr(event_header, "Id", None)
        if event_id is None:
            event_id = getattr(header, "opcode", 0)
        try:
            timestamp = header.timestamp
        except Exception:
            timestamp = None
        return cls(
            provider_guid=header.provider_id,
            event_id=event_id,
            event_version=getattr(header, "version", None),
            offset=offset,
            timestamp=timestamp,
            payload=bytes(header.payload),
        )


@dataclass(frozen=True, slots=True)
class FieldStatistics:
    """Statistics for one separately identified field column."""

    occurrence: FieldOccurrence
    count: int
    event_offsets: tuple[int, ...]

    @property
    def column_key(self) -> tuple[Any, ...]:
        """The identity of the counted column."""
        return self.occurrence.column_key

    def to_dict(self) -> dict[str, Any]:
        """Return a flat row suitable for CSV or JSON output."""
        return {
            **self.occurrence.to_dict(),
            "count": self.count,
            "event_offsets": list(self.event_offsets),
        }


@dataclass(frozen=True, slots=True)
class SampleComparison:
    """A side-by-side comparison of the same column in two sample groups."""

    occurrence: FieldOccurrence
    left_count: int = 0
    left_event_offsets: tuple[int, ...] = ()
    right_count: int = 0
    right_event_offsets: tuple[int, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        """Return a flat row suitable for CSV or JSON output."""
        return {
            **self.occurrence.to_dict(),
            "left_count": self.left_count,
            "left_event_offsets": list(self.left_event_offsets),
            "right_count": self.right_count,
            "right_event_offsets": list(self.right_event_offsets),
        }


@dataclass(frozen=True, slots=True)
class VerificationResult:
    """The result of verifying a template binding against its source manifest."""

    binding: TemplateBinding
    verified: bool
    reason: str


@dataclass
class _Accumulator:
    occurrence: FieldOccurrence
    count: int = 0
    event_offsets: list[int] = field(default_factory=list)


def _field_size(field_element: Any, type_name: str) -> int | None:
    attributes = field_element.attrib
    base_type = type_name.rsplit(":", 1)[-1].lower()

    if base_type in {"unicodestring", "ansistring", "string", "wstring", "countedmbcsstring"}:
        length = _as_int(attributes.get("length"))
        return length if length is not None else None

    if base_type == "binary":
        length = _as_int(attributes.get("length"))
        return length if length is not None else None

    if base_type in {"pointer", "sid", "struct"}:
        return None

    size = TYPE_SIZE.get(base_type)
    if size is None:
        return None

    count = attributes.get("count")
    if count is None:
        return size

    count_value = _as_int(count)
    return size * count_value if count_value is not None else None


def _field_definitions(template_element: Any) -> tuple[FieldDefinition, ...]:
    fields = []
    offset: int | None = 0
    dynamic = False
    for index, field_element in enumerate(child for child in template_element if _local_name(child.tag) == "field"):
        attributes = field_element.attrib
        name = attributes.get("name", f"Field{index}")
        in_type = attributes.get("inType", "")
        size = _field_size(field_element, in_type)
        field_offset = offset
        if not dynamic and offset is not None:
            if size is None:
                dynamic = True
                offset = None
            else:
                offset += size
        elif dynamic:
            field_offset = None

        fields.append(
            FieldDefinition(
                name=name,
                in_type=in_type,
                out_type=attributes.get("outType"),
                index=index,
                offset=field_offset,
                size=size,
                count=attributes.get("count"),
                length=attributes.get("length"),
                max_length=attributes.get("max"),
                map_name=attributes.get("map"),
            )
        )
    return tuple(fields)


def _template_payload(
    provider_guid: UUID,
    provider_name: str,
    provider_symbol: str | None,
    event_id: int | None,
    event_version: int | None,
    template_id: str,
    fields: Sequence[FieldDefinition],
) -> dict[str, Any]:
    return {
        "provider_guid": str(provider_guid),
        "provider_name": provider_name,
        "provider_symbol": provider_symbol,
        "event_id": event_id,
        "event_version": event_version,
        "template_id": template_id,
        "fields": [item.to_dict() for item in fields],
    }


def _fingerprint(payload: Mapping[str, Any]) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class FieldHistory:
    """Index and query field provenance across provider and template versions.

    The index is deliberately append-only: multiple manifests may describe the
    same provider/event/version with overlapping validity windows. Overlap is
    allowed and ``query`` returns every matching template instead of silently
    merging field names.
    """

    def __init__(self) -> None:
        self._bindings: list[TemplateBinding] = []
        self._by_event: dict[tuple[UUID, int | None], list[TemplateBinding]] = defaultdict(list)

    def __len__(self) -> int:
        return len(self._bindings)

    @property
    def bindings(self) -> tuple[TemplateBinding, ...]:
        """All registered template bindings."""
        return tuple(self._bindings)

    def register_manifest(
        self,
        source: str | bytes | Path,
        *,
        valid_from: datetime | None = None,
        valid_to: datetime | None = None,
        source_name: str | None = None,
    ) -> list[TemplateBinding]:
        """Register a manifest XML document and return its template bindings."""
        if isinstance(source, Path):
            text = source.read_text()
            source_name = source_name or str(source)
        elif isinstance(source, bytes):
            text = source.decode("utf-8")
        elif source.lstrip().startswith("<"):
            text = source
        else:
            path = Path(source)
            text = path.read_text()
            source_name = source_name or str(path)

        root = ElementTree.fromstring(text)
        providers = list(_iter_elements(root, "provider"))
        if not providers:
            raise ValueError("manifest does not contain a provider")
        provider = providers[0]
        provider_name = provider.attrib.get("name", "")
        provider_symbol = provider.attrib.get("symbol")
        provider_guid = _as_uuid(provider.attrib["guid"])

        templates = {element.attrib["tid"]: element for element in _iter_elements(root, "template")}
        if not templates:
            raise ValueError("manifest does not contain any templates")

        event_bindings: list[tuple[str, int | None, int | None]] = []
        for event in _iter_elements(root, "event"):
            template_id = event.attrib.get("template")
            if template_id:
                event_bindings.append(
                    (template_id, _as_int(event.attrib.get("value")), _as_int(event.attrib.get("version")))
                )

        targets = event_bindings or [(template_id, None, None) for template_id in templates]

        validity = ValidityWindow(start=valid_from, end=valid_to)
        bindings = []
        for template_id, event_id, event_version in targets:
            template = templates.get(template_id)
            if template is None:
                continue
            fields = _field_definitions(template)
            payload = _template_payload(
                provider_guid, provider_name, provider_symbol, event_id, event_version, template_id, fields
            )
            dynamic = any(item.size is None for item in fields)
            template_size = None if dynamic else sum(item.size or 0 for item in fields)
            binding = TemplateBinding(
                provider_guid=provider_guid,
                provider_name=provider_name,
                provider_symbol=provider_symbol,
                event_id=event_id,
                event_version=event_version,
                template_id=template_id,
                fields=fields,
                fingerprint=_fingerprint(payload),
                validity=validity,
                source=source_name,
                template_size=template_size,
                dynamic=dynamic,
                min_size=_minimum_size(fields),
            )
            bindings.append(binding)
            self._bindings.append(binding)
            self._by_event[(provider_guid, event_id)].append(binding)

        return bindings

    def register_resource(
        self,
        provider_guid: UUID | str,
        *,
        valid_from: datetime | None = None,
        valid_to: datetime | None = None,
    ) -> list[TemplateBinding]:
        """Register one of the manifests bundled with :mod:`dissect.etl`."""
        guid = _as_uuid(provider_guid)
        text = manifest.get_resource_string(f"manifests/xml/{{{guid}}}.xml")
        return self.register_manifest(
            text,
            valid_from=valid_from,
            valid_to=valid_to,
            source_name=f"resource:{guid}",
        )

    def query(
        self,
        field_name: str | None = None,
        *,
        provider: UUID | str | None = None,
        event_id: int | None = None,
        event_version: int | None = None,
        at: datetime | None = None,
        window: ValidityWindow | None = None,
    ) -> list[FieldOccurrence]:
        """Query field occurrences by name, provider, version and validity window.

        If ``at`` or ``window`` matches more than one template, all matches are
        returned. This is intentional, because old and new templates are allowed
        to have overlapping validity windows.
        """
        occurrences = []
        for binding in self._bindings:
            if provider is not None and not _provider_matches(binding, provider):
                continue
            if event_id is not None and binding.event_id != event_id:
                continue
            if event_version is not None and binding.event_version != event_version:
                continue
            if at is not None and not binding.validity.contains(at):
                continue
            if window is not None and not binding.validity.overlaps(window):
                continue
            for item in binding.fields:
                if field_name is not None and item.name != field_name:
                    continue
                occurrences.append(FieldOccurrence(binding=binding, field=item))

        return sorted(occurrences, key=_occurrence_sort_key)

    def verify(self, occurrence: FieldOccurrence | TemplateBinding, expected_fingerprint: str | None = None) -> bool:
        """Verify a binding against an expected template fingerprint."""
        binding = occurrence.binding if isinstance(occurrence, FieldOccurrence) else occurrence
        expected = expected_fingerprint or binding.fingerprint
        return binding.fingerprint == expected

    def verify_source(
        self,
        bindings: Iterable[TemplateBinding],
        source: str | bytes | Path,
        *,
        valid_from: datetime | None = None,
        valid_to: datetime | None = None,
    ) -> list[VerificationResult]:
        """Recompute bindings from a source manifest and verify their fingerprints."""
        verifier = FieldHistory()
        expected = verifier.register_manifest(source, valid_from=valid_from, valid_to=valid_to)
        by_key = {item.key: item for item in expected}
        results = []
        for binding in bindings:
            other = by_key.get(binding.key)
            if other is None:
                results.append(VerificationResult(binding, False, "template mapping not present in source"))
            elif other.fingerprint != binding.fingerprint:
                results.append(VerificationResult(binding, False, "template fingerprint mismatch"))
            else:
                results.append(VerificationResult(binding, True, "template fingerprint matches source"))
        return results

    def conflicts(self) -> list[tuple[tuple[UUID, int | None, int | None], tuple[str, ...]]]:
        """Return provider/event/version keys with more than one distinct template."""
        fingerprints: dict[tuple[UUID, int | None, int | None], set[str]] = defaultdict(set)
        for binding in self._bindings:
            fingerprints[(binding.provider_guid, binding.event_id, binding.event_version)].add(binding.fingerprint)
        return [(key, tuple(sorted(values))) for key, values in fingerprints.items() if len(values) > 1]

    def statistics(
        self,
        samples: Iterable[EventSample],
        *,
        field_name: str | None = None,
        provider: UUID | str | None = None,
        event_id: int | None = None,
        event_version: int | None = None,
        at: datetime | None = None,
        verify_payload: bool = True,
    ) -> list[FieldStatistics]:
        """Count each semantic field column separately and retain event offsets."""
        accumulators: dict[tuple[Any, ...], _Accumulator] = {}
        for sample in samples:
            if provider is not None and not _provider_matches_guid(sample.provider_guid, provider):
                continue
            if event_id is not None and sample.event_id != event_id:
                continue
            if event_version is not None and sample.event_version != event_version:
                continue

            candidates = self._matching_bindings(sample, at)
            if verify_payload and sample.payload is not None:
                verified = [binding for binding in candidates if binding.matches_payload(sample.payload)]
                if verified:
                    candidates = verified

            for binding in _unique_bindings(candidates):
                for item in binding.fields:
                    if field_name is not None and item.name != field_name:
                        continue
                    occurrence = FieldOccurrence(binding=binding, field=item)
                    accumulator = accumulators.get(occurrence.column_key)
                    if accumulator is None:
                        accumulator = _Accumulator(occurrence=occurrence)
                        accumulators[occurrence.column_key] = accumulator
                    accumulator.count += 1
                    accumulator.event_offsets.append(sample.offset)

        return [
            FieldStatistics(
                occurrence=accumulator.occurrence,
                count=accumulator.count,
                event_offsets=tuple(accumulator.event_offsets),
            )
            for accumulator in sorted(accumulators.values(), key=lambda value: _occurrence_sort_key(value.occurrence))
        ]

    def compare_samples(
        self,
        left: Iterable[EventSample],
        right: Iterable[EventSample],
        *,
        field_name: str | None = None,
        provider: UUID | str | None = None,
        event_id: int | None = None,
        event_version: int | None = None,
        at: datetime | None = None,
        verify_payload: bool = True,
    ) -> list[SampleComparison]:
        """Compare per-column counts and event offsets between two sample groups."""
        left_stats = self.statistics(
            left,
            field_name=field_name,
            provider=provider,
            event_id=event_id,
            event_version=event_version,
            at=at,
            verify_payload=verify_payload,
        )
        right_stats = self.statistics(
            right,
            field_name=field_name,
            provider=provider,
            event_id=event_id,
            event_version=event_version,
            at=at,
            verify_payload=verify_payload,
        )

        comparisons: dict[tuple[Any, ...], SampleComparison] = {}
        for stat in left_stats:
            comparisons[stat.column_key] = SampleComparison(
                occurrence=stat.occurrence,
                left_count=stat.count,
                left_event_offsets=stat.event_offsets,
            )
        for stat in right_stats:
            existing = comparisons.get(stat.column_key)
            if existing is None:
                comparisons[stat.column_key] = SampleComparison(
                    occurrence=stat.occurrence,
                    right_count=stat.count,
                    right_event_offsets=stat.event_offsets,
                )
            else:
                comparisons[stat.column_key] = SampleComparison(
                    occurrence=stat.occurrence,
                    left_count=existing.left_count,
                    left_event_offsets=existing.left_event_offsets,
                    right_count=stat.count,
                    right_event_offsets=stat.event_offsets,
                )

        return sorted(comparisons.values(), key=lambda value: _occurrence_sort_key(value.occurrence))

    def _matching_bindings(self, sample: EventSample, at: datetime | None) -> list[TemplateBinding]:
        if sample.event_version is not None:
            candidates = self._by_event.get((sample.provider_guid, sample.event_id), [])
            candidates = [binding for binding in candidates if binding.event_version == sample.event_version]
        else:
            candidates = list(self._by_event.get((sample.provider_guid, sample.event_id), []))

        moment = sample.timestamp or at
        if moment is not None:
            candidates = [binding for binding in candidates if binding.validity.contains(moment)]
        return candidates


def _minimum_size(fields: Sequence[FieldDefinition]) -> int | None:
    known = [item.end for item in fields if item.end is not None]
    if known:
        return max(known)
    return 0


def _provider_matches(binding: TemplateBinding, provider: UUID | str) -> bool:
    if isinstance(provider, UUID):
        return binding.provider_guid == provider
    text = str(provider)
    try:
        parsed = _as_uuid(text)
    except ValueError:
        parsed = None
    return binding.provider_guid == parsed or text in {binding.provider_name, binding.provider_symbol}


def _provider_matches_guid(guid: UUID, provider: UUID | str) -> bool:
    if isinstance(provider, UUID):
        return guid == provider
    text = str(provider)
    try:
        return guid == _as_uuid(text)
    except ValueError:
        return False


def _unique_bindings(bindings: Iterable[TemplateBinding]) -> list[TemplateBinding]:
    unique = []
    seen = set()
    for binding in bindings:
        key = (binding.provider_guid, binding.event_id, binding.event_version, binding.template_id, binding.fingerprint)
        if key in seen:
            continue
        seen.add(key)
        unique.append(binding)
    return unique


def _occurrence_sort_key(occurrence: FieldOccurrence) -> tuple[Any, ...]:
    field_offset = occurrence.field.offset if occurrence.field.offset is not None else 2**63
    binding = occurrence.binding
    return (
        str(binding.provider_guid),
        binding.provider_name,
        binding.event_id if binding.event_id is not None else -1,
        binding.event_version if binding.event_version is not None else -1,
        binding.template_id,
        field_offset,
        occurrence.field.index,
        occurrence.field.name,
    )


def query_field_history(
    manifests: Iterable[tuple[str | bytes | Path, ValidityWindow | None]],
    field_name: str | None = None,
    *,
    provider: UUID | str | None = None,
    event_id: int | None = None,
    event_version: int | None = None,
    at: datetime | None = None,
) -> list[FieldOccurrence]:
    """Build a one-shot field history from ``(manifest, window)`` pairs and query it."""
    history = FieldHistory()
    for source, window in manifests:
        history.register_manifest(
            source,
            valid_from=window.start if window else None,
            valid_to=window.end if window else None,
        )
    return history.query(
        field_name,
        provider=provider,
        event_id=event_id,
        event_version=event_version,
        at=at,
    )


def samples_from_etl(etl: ETL) -> Iterator[EventSample]:
    """Yield samples with absolute file offsets from an ETL file."""
    for buffer in etl.buffers():
        for record, offset in buffer.records_with_offsets():
            yield EventSample.from_record(record, offset)


def statistics_as_rows(stats: Iterable[FieldStatistics | SampleComparison]) -> list[dict[str, Any]]:
    """Convert statistics or comparisons into flat rows."""
    return [item.to_dict() for item in stats]


def statistics_to_csv(stats: Iterable[FieldStatistics | SampleComparison]) -> str:
    """Render statistics or comparisons as CSV text."""
    rows = statistics_as_rows(stats)
    if not rows:
        return ""
    output = io.StringIO()
    writer = csv.DictWriter(output, fieldnames=list(rows[0].keys()))
    writer.writeheader()
    writer.writerows(rows)
    return output.getvalue()
