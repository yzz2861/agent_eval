from __future__ import annotations

from typing import TYPE_CHECKING, Any

from dissect.eventlog.provenance import (
    UNSET,
    FieldDependency,
    FieldDependencyMap,
    FieldKind,
    FieldSource,
)

if TYPE_CHECKING:
    from dissect.eventlog.provenance import (
        Conflict,
        DiagnosticReference,
        Disclosure,
        DisclosureRule,
        EvidenceResolution,
        Proof,
    )


class KeyValueCollection(dict):
    """A dictionary subclass that handles setting duplicate keys by appending an index number to the duplicate key.

    Example:
        >>>  d = KeyValueCollection()
        >>>  d["foo"] = "bar"
        >>>  d["foo"] = "baz"  # Duplicate key
        >>>  d
        {'foo': 'bar', 'foo_1': 'baz'}
    """

    def __init__(self, *args: Any, **kwargs: Any):
        super().__init__()
        self.idx = {}
        self.field_provenance: FieldDependencyMap = FieldDependencyMap()

        if args or kwargs:
            values = dict(*args, **kwargs)
            for key, value in values.items():
                self[key] = value

    def _next_key(self, key: str) -> tuple[str, str]:
        base = key
        if base in self.idx:
            self.idx[base] += 1
            key = f"{base}_{self.idx[base]}"
        else:
            self.idx[base] = 0
        return key, base

    def __setitem__(self, key: str, value: Any) -> None:
        key, base = self._next_key(key)
        dict.__setitem__(self, key, value)
        dependency = FieldDependency(field=key, logical_name=base)
        if key != base:
            dependency.derived = True
            dependency.add_dependency(base)
            dependency.add_source(
                FieldSource(
                    FieldKind.DERIVED,
                    f"duplicate:{base}",
                    route="duplicate",
                    note=f"deduplicated as {key}",
                )
            )
        self.field_provenance[key] = dependency

    def set_with_provenance(self, key: str, value: Any, dependency: FieldDependency) -> None:
        """Store a value and the dependency information supplied by its parser."""
        key, base = self._next_key(str(key))
        dict.__setitem__(self, key, value)

        stored = dependency.copy(field=key)
        if stored.logical_name is None:
            stored.logical_name = base
        if key != base:
            stored.derived = True
            stored.add_dependency(base)
            stored.add_source(
                FieldSource(
                    FieldKind.DERIVED,
                    f"duplicate:{base}",
                    route="duplicate",
                    note=f"deduplicated as {key}",
                )
            )
        self.field_provenance[key] = stored

    @property
    def field_dependencies(self) -> dict[str, FieldDependency]:
        """Return the field dependency map recorded for this collection."""
        return self.field_provenance

    @property
    def dependencies(self) -> dict[str, FieldDependency]:
        """Alias for :attr:`field_dependencies`."""
        return self.field_provenance

    @property
    def provenance(self) -> dict[str, FieldDependency]:
        """Alias for :attr:`field_dependencies`."""
        return self.field_provenance

    def evidence_for(self, field: str, expected: Any = UNSET, logical: bool = True) -> EvidenceResolution:
        """Resolve evidence for a field in this collection."""
        from dissect.eventlog.provenance import ProvenanceEvent

        return ProvenanceEvent(self.field_provenance, values=self).evidence_for(
            field, expected=expected, logical=logical
        )

    def disclose(self, rule: DisclosureRule | None = None) -> Disclosure:
        """Apply a disclosure rule to this collection."""
        from dissect.eventlog.provenance import ProvenanceEvent

        return ProvenanceEvent(self.field_provenance, values=self).disclose(rule)

    def prove(self, reference: DiagnosticReference, rule: DisclosureRule | None = None, strict: bool = False) -> Proof:
        """Prove a diagnostic reference against this collection."""
        from dissect.eventlog.provenance import ProvenanceEvent

        return ProvenanceEvent(self.field_provenance, values=self).prove(reference, rule, strict=strict)

    def conflicts(self, field: str | None = None) -> list[Conflict]:
        """Return evidence conflicts for a field or for every field."""
        from dissect.eventlog.provenance import ProvenanceEvent

        event = ProvenanceEvent(self.field_provenance, values=self)
        names = [field] if field else list(event.dependencies)
        return [conflict for name in names for conflict in event.evidence_for(name).conflicts]

    def to_dict(self, include_evidence: bool = False, visible_fields: set[str] | None = None) -> dict[str, Any]:
        """Return a JSON-friendly representation."""
        from dissect.eventlog.provenance import ProvenanceEvent

        return ProvenanceEvent(self.field_provenance, values=self).to_dict(
            include_evidence=include_evidence, visible_fields=visible_fields
        )
