"""Explicit validation descriptions and staged, read-only read planning.

Firmware formats frequently declare a checksum over a byte range whose extent is itself determined by a
length field.  Naively trusting the declared length means a reader may consume a huge, unvalidated range
before any checksum evidence exists.  This module lets a caller describe the layout, the checksums and
the derived values explicitly, and turns that description into a staged read plan that distinguishes:

*   layout reads -- required to locate anything else (e.g. the untrusted length field),
*   checksum value reads -- the expected checksum values themselves,
*   covered reads -- bytes a checksum covers, only consumable once verified,
*   derived reads -- values computed from covered data, only usable with checksum evidence.

The planner detects dependency cycles between checksums (e.g. cross checksums whose coverage parameters
depend on each other's covered data) and schedules phases within a resource budget.  A checksum value
field is never swept into the excluded (deferred) range of its own checksum: its bytes are carved out
and scheduled as an early read, otherwise verification could never happen.

The planner is strictly read-only: it decides which reads are allowed once specific evidence holds.  It
never writes to, patches or otherwise repairs the image.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import TYPE_CHECKING

from dissect.cstruct.exception import ValidationCycleError, ValidationError

if TYPE_CHECKING:
    from collections.abc import Iterator


class ReadKind(Enum):
    """What a planned read is for."""

    LAYOUT = "layout"
    """Layout-required read: needed to locate subsequent fields (its value is not yet trusted)."""

    CHECKSUM = "checksum"
    """The checksum value itself: input to verification, never part of the excluded range."""

    COVERED = "covered"
    """Checksum-covered data: before verification it may only be read to compute the checksum."""

    DERIVED = "derived"
    """Derived value usage: only allowed once the covering checksum evidence holds."""


@dataclass(frozen=True)
class ByteRange:
    """A half-open byte range [start, start + length) within the image."""

    start: int
    length: int

    def __post_init__(self) -> None:
        if self.start < 0 or self.length < 0:
            raise ValidationError(f"Invalid byte range: start={self.start}, length={self.length}")

    @property
    def end(self) -> int:
        return self.start + self.length

    def contains(self, offset: int) -> bool:
        return self.start <= offset < self.end

    def contains_range(self, other: ByteRange) -> bool:
        return self.start <= other.start and other.end <= self.end

    def overlaps(self, other: ByteRange) -> bool:
        return self.start < other.end and other.start < self.end

    def subtract(self, other: ByteRange) -> tuple[ByteRange, ...]:
        """Return this range with other's bytes carved out (0, 1 or 2 ranges)."""
        if not self.overlaps(other):
            return (self,)
        parts = []
        if self.start < other.start:
            parts.append(ByteRange(self.start, other.start - self.start))
        if other.end < self.end:
            parts.append(ByteRange(other.end, self.end - other.end))
        return tuple(parts)


@dataclass(frozen=True)
class FieldSpec:
    """A layout field at a known offset.  Values of layout fields are readable but untrusted."""

    name: str
    offset: int
    size: int

    @property
    def byte_range(self) -> ByteRange:
        return ByteRange(self.offset, self.size)


@dataclass(frozen=True)
class ChecksumSpec:
    """Explicit description of one checksum.

    Args:
        name: Identifier used in evidence (verified:<name>).
        field: Name of the FieldSpec holding the expected checksum value.
        covers: Declared covered range.  This may have been derived from an untrusted length field;
            the planner treats it as a claim that requires budget and bounds evidence.
        algorithm: Descriptive label only (e.g. "crc32"); the planner does not execute it.
        references: Names of fields whose values the covered range was derived from.  If such a field
            lies inside another checksum's covered range, this checksum depends on that verification.
    """

    name: str
    field: str
    covers: ByteRange
    algorithm: str = "unspecified"
    references: tuple[str, ...] = ()


@dataclass(frozen=True)
class DerivedSpec:
    """A value derived from one or more fields; usable only with checksum evidence."""

    name: str
    source_fields: tuple[str, ...]


@dataclass(frozen=True)
class ResourceBudget:
    """Read budget the plan must stay within."""

    max_region_bytes: int = 1 << 20
    """Largest single covered range that may be read speculatively for verification."""

    max_total_bytes: int = 1 << 24
    """Largest cumulative amount of covered bytes across all checksums."""


@dataclass(frozen=True)
class Evidence:
    """A single piece of evidence a phase requires or provides."""

    id: str
    description: str
    satisfied: bool = True


@dataclass(frozen=True)
class PlannedRead:
    """One read scheduled in a phase."""

    kind: ReadKind
    name: str
    byte_range: ByteRange
    purpose: str


@dataclass(frozen=True)
class Phase:
    """A stage of the plan.  Its reads are only allowed once every required evidence holds."""

    name: str
    reads: tuple[PlannedRead, ...] = ()
    requires: tuple[Evidence, ...] = ()
    provides: tuple[str, ...] = ()
    notes: tuple[str, ...] = ()

    @property
    def allowed(self) -> bool:
        return all(evidence.satisfied for evidence in self.requires)


@dataclass(frozen=True)
class ReadPlan:
    """An ordered, read-only plan.  Later phases must not start while an earlier phase is blocked."""

    phases: tuple[Phase, ...]

    @property
    def status(self) -> str:
        return "ok" if all(phase.allowed for phase in self.phases) else "blocked"

    @property
    def problems(self) -> tuple[str, ...]:
        return tuple(
            f"phase '{phase.name}': unmet evidence {evidence.id} ({evidence.description})"
            for phase in self.phases
            for evidence in phase.requires
            if not evidence.satisfied
        )

    def iter_reads(self, kind: ReadKind | None = None) -> Iterator[PlannedRead]:
        for phase in self.phases:
            for read in phase.reads:
                if kind is None or read.kind is kind:
                    yield read

    def describe(self) -> str:
        """Render the plan, showing per phase which evidence must hold before reading continues."""
        lines = [f"read plan: {self.status}"]
        for index, phase in enumerate(self.phases):
            state = "allowed" if phase.allowed else "BLOCKED"
            lines.append(f"phase {index} '{phase.name}' [{state}]")
            for evidence in phase.requires:
                mark = "ok " if evidence.satisfied else "UNMET"
                lines.append(f"  requires [{mark}] {evidence.id}: {evidence.description}")
            for read in phase.reads:
                lines.append(
                    f"  read {read.kind.value} {read.name} "
                    f"[{read.byte_range.start},{read.byte_range.end}): {read.purpose}"
                )
            for provided in phase.provides:
                lines.append(f"  provides {provided}")
            for note in phase.notes:
                lines.append(f"  note: {note}")
        return "\n".join(lines)


def _topological_order(names: list[str], dependencies: dict[str, set[str]]) -> list[str]:
    """Kahn's algorithm over dependencies[node] = {nodes that must come first}."""
    remaining = {name: set(dependencies.get(name, set())) for name in names}
    order = []
    while remaining:
        ready = sorted(name for name, deps in remaining.items() if not deps)
        if not ready:
            cycle = ", ".join(
                f"{name} <- {{{', '.join(sorted(deps))}}}" for name, deps in sorted(remaining.items())
            )
            raise ValidationCycleError(f"Checksum dependencies cannot be topologically sorted (cycle: {cycle})")
        order.extend(ready)
        for name in ready:
            del remaining[name]
        for deps in remaining.values():
            deps.difference_update(ready)
    return order


class ReadPlanner:
    """Builds a staged, read-only ReadPlan from explicit validation descriptions."""

    def __init__(self, image_size: int, budget: ResourceBudget | None = None):
        if image_size < 0:
            raise ValidationError(f"Invalid image size: {image_size}")
        self.image_size = image_size
        self.budget = budget or ResourceBudget()

    def build(
        self,
        fields: list[FieldSpec],
        checksums: list[ChecksumSpec] | None = None,
        derived: list[DerivedSpec] | None = None,
    ) -> ReadPlan:
        checksums = checksums or []
        derived = derived or []

        field_map = {}
        for spec in fields:
            if spec.name in field_map:
                raise ValidationError(f"Duplicate field: {spec.name}")
            field_map[spec.name] = spec

        checksum_map = {}
        for spec in checksums:
            if spec.name in checksum_map:
                raise ValidationError(f"Duplicate checksum: {spec.name}")
            if spec.field not in field_map:
                raise ValidationError(f"Checksum '{spec.name}' references unknown field: {spec.field}")
            for reference in spec.references:
                if reference not in field_map:
                    raise ValidationError(f"Checksum '{spec.name}' references unknown field: {reference}")
            checksum_map[spec.name] = spec

        for spec in derived:
            for source in spec.source_fields:
                if source not in field_map:
                    raise ValidationError(f"Derived value '{spec.name}' references unknown field: {source}")

        # The checksum value field is carved out of its own covered range: it must never be counted
        # into the excluded (deferred) range, otherwise the expected value could never be read.
        deferred = {}
        carve_notes = {}
        for spec in checksums:
            value_range = field_map[spec.field].byte_range
            parts = spec.covers.subtract(value_range)
            deferred[spec.name] = parts
            if spec.covers.overlaps(value_range):
                carve_notes[spec.name] = (
                    f"checksum value field '{spec.field}' [{value_range.start},{value_range.end}) carved out of "
                    f"the excluded range of '{spec.name}'; it stays readable for verification"
                )

        # Trust dependencies: verifying checksum C requires trusted coverage parameters, so every field
        # C references must lie outside unverified covered ranges (or its covering checksum must verify
        # first).  Cross checksums make this unsortable and are reported as a cycle.
        dependencies: dict[str, set[str]] = {spec.name: set() for spec in checksums}
        for spec in checksums:
            for reference in spec.references:
                reference_range = field_map[reference].byte_range
                for other in checksums:
                    if other.covers.contains_range(reference_range):
                        dependencies[spec.name].add(other.name)
        order = _topological_order([spec.name for spec in checksums], dependencies)

        phases: list[Phase] = []

        # Phase: layout reads.  Always first; values are readable but untrusted.
        layout_reads = []
        layout_requires = []
        for spec in fields:
            layout_reads.append(
                PlannedRead(ReadKind.LAYOUT, spec.name, spec.byte_range, "layout read; value not yet trusted")
            )
            layout_requires.append(
                Evidence(
                    f"bounds:{spec.name}",
                    f"field '{spec.name}' [{spec.offset},{spec.offset + spec.size}) within image size "
                    f"{self.image_size}",
                    spec.offset + spec.size <= self.image_size,
                )
            )
        phases.append(
            Phase(
                "layout",
                reads=tuple(layout_reads),
                requires=tuple(layout_requires),
                provides=tuple(f"layout:{spec.name}" for spec in fields),
            )
        )

        # Phase: checksum value reads.  The expected values are read early and are never deferred.
        value_reads = []
        value_requires = []
        value_ok = {}
        for spec in checksums:
            value_range = field_map[spec.field].byte_range
            value_ok[spec.name] = value_range.end <= self.image_size
            value_reads.append(
                PlannedRead(
                    ReadKind.CHECKSUM,
                    spec.field,
                    value_range,
                    f"expected value of '{spec.name}'; never part of the excluded range",
                )
            )
            value_requires.append(
                Evidence(
                    f"bounds-value:{spec.name}",
                    f"checksum value field '{spec.field}' [{value_range.start},{value_range.end}) within image "
                    f"size {self.image_size}",
                    value_ok[spec.name],
                )
            )
        if value_reads:
            phases.append(
                Phase(
                    "checksum-values",
                    reads=tuple(value_reads),
                    requires=tuple(value_requires),
                    provides=tuple(f"value:{spec.name}" for spec in checksums),
                )
            )

        # Phases: verification, in topological order.  Covered bytes are read speculatively, only to
        # compute the checksum; they are not trusted yet.
        total_covered = 0
        cumulative_ok = True
        verified_ok = {}
        for name in order:
            spec = checksum_map[name]
            total_covered += spec.covers.length
            region_ok = spec.covers.length <= self.budget.max_region_bytes
            cumulative_ok = cumulative_ok and total_covered <= self.budget.max_total_bytes
            requires = [
                Evidence(
                    f"bounds:{name}",
                    f"covered range [{spec.covers.start},{spec.covers.end}) within image size {self.image_size}",
                    spec.covers.end <= self.image_size,
                ),
                Evidence(
                    f"budget:{name}",
                    f"covered length {spec.covers.length} <= region budget {self.budget.max_region_bytes} and "
                    f"cumulative {total_covered} <= total budget {self.budget.max_total_bytes}",
                    region_ok and cumulative_ok,
                ),
                Evidence(
                    f"value:{name}",
                    f"expected value of '{name}' read in phase 'checksum-values'",
                    value_ok[name],
                ),
            ]
            requires.extend(
                Evidence(
                    f"verified:{dependency}",
                    f"checksum '{dependency}' verified first",
                    verified_ok[dependency],
                )
                for dependency in sorted(dependencies[name])
            )
            verified_ok[name] = all(evidence.satisfied for evidence in requires)
            notes = []
            if name in carve_notes:
                notes.append(carve_notes[name])
            phases.append(
                Phase(
                    f"verify:{name}",
                    reads=tuple(
                        PlannedRead(
                            ReadKind.COVERED,
                            f"{name}[{index}]",
                            part,
                            f"verification read for '{name}' ({spec.algorithm}); bytes not yet trusted",
                        )
                        for index, part in enumerate(deferred[name])
                    ),
                    requires=tuple(requires),
                    provides=(f"verified:{name}",),
                    notes=tuple(notes),
                )
            )

        # Phase: consumption.  Covered data and derived values become usable only with evidence.
        consume_reads = []
        consume_requires = []
        for spec in checksums:
            for index, part in enumerate(deferred[spec.name]):
                consume_reads.append(
                    PlannedRead(
                        ReadKind.COVERED,
                        f"{spec.name}[{index}]",
                        part,
                        f"trusted consumption; requires verified:{spec.name}",
                    )
                )
            consume_requires.append(
                Evidence(
                    f"verified:{spec.name}",
                    f"checksum '{spec.name}' ({spec.algorithm}) verified",
                    verified_ok[spec.name],
                )
            )
        for spec in derived:
            consume_reads.append(
                PlannedRead(
                    ReadKind.DERIVED,
                    spec.name,
                    ByteRange(0, 0),
                    f"derived from {', '.join(spec.source_fields)}; requires covering checksum evidence",
                )
            )
        if consume_reads:
            phases.append(Phase("consume", reads=tuple(consume_reads), requires=tuple(consume_requires)))

        return ReadPlan(tuple(phases))
