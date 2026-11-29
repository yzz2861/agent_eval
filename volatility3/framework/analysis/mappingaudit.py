"""Audits executable process mappings against VAD and module evidence.

Forensic backends frequently need to explain *why* an executable region is
suspicious instead of relying on RWX flags alone.  This module correlates
three evidence sources:

* VAD records (protection, tag, private-memory flag)
* known module ranges (declared image extents and executability)
* page acquisition facts from a memory layer (which pages were captured)

Every conclusion is emitted as a MappingFinding carrying the source object,
the virtual range and the protection facts that were used.  Pages that
could not be acquired are reported as MappingRisk.INSUFFICIENT_EVIDENCE and
are never classified as hidden code.  Overlapping evidence sources (for
example two modules claiming the same range) each produce their own
finding, so a single region may carry several independent explanations.
"""

import enum
import logging
from dataclasses import dataclass
from typing import Iterable, List, Optional, Sequence, Tuple

from volatility3.framework import exceptions, interfaces

vollog = logging.getLogger(__name__)


class MappingRisk(enum.Enum):
    """Categories of conclusion produced by a mapping audit."""

    IN_IMAGE_PROTECTION_CHANGE = "in-image-protection-change"
    PRIVATE_EXECUTABLE = "private-executable"
    INSUFFICIENT_EVIDENCE = "insufficient-evidence"


@dataclass(frozen=True)
class VadRecord:
    """A normalized view of a single VAD for auditing purposes.

    Attributes:
        start: first virtual address of the VAD
        end: last virtual address of the VAD (inclusive)
        protection: protection string, for example PAGE_EXECUTE_READWRITE
        tag: VAD tag (for example VadS), if known
        private_memory: whether the VAD is marked as private memory
        source: label identifying the object the record was derived from
    """

    start: int
    end: int
    protection: str
    tag: str = ""
    private_memory: bool = False
    source: str = "vad"

    def __post_init__(self) -> None:
        if self.end < self.start:
            raise ValueError(
                f"VAD range end 0x{self.end:x} precedes start 0x{self.start:x}"
            )


@dataclass(frozen=True)
class ModuleRange:
    """A declared extent of a known module (image) in a process.

    Attributes:
        name: module name used as the finding source object
        start: first virtual address of the module
        end: last virtual address of the module (inclusive)
        executable: whether the module is expected to host executable pages
    """

    name: str
    start: int
    end: int
    executable: bool = True

    def __post_init__(self) -> None:
        if self.end < self.start:
            raise ValueError(
                f"Module range end 0x{self.end:x} precedes start 0x{self.start:x}"
            )


@dataclass(frozen=True)
class ProtectionFact:
    """A single protection fact together with the object it came from."""

    source: str
    detail: str


@dataclass(frozen=True)
class MappingFinding:
    """One auditable conclusion about a virtual range.

    Attributes:
        risk: the conclusion category
        source: the object that backs this conclusion (for example
            module:ntdll.dll or the VAD record source)
        start: first virtual address the conclusion applies to
        end: last virtual address the conclusion applies to (inclusive)
        protection: the VAD protection string the conclusion relied on
        facts: the protection facts gathered from each evidence source
        explanation: human readable basis for the conclusion
    """

    risk: MappingRisk
    source: str
    start: int
    end: int
    protection: str
    facts: Tuple[ProtectionFact, ...]
    explanation: str


def _is_executable(protection: str) -> bool:
    return "EXECUTE" in protection.upper()


def _is_writable_executable(protection: str) -> bool:
    """Writable and executable, excluding copy-on-write image mappings."""
    normalized = protection.upper()
    return (
        "EXECUTE" in normalized
        and "WRITE" in normalized
        and "WRITECOPY" not in normalized
    )


def _iter_page_intervals(
    start: int, end: int, page_size: int
) -> Iterable[Tuple[int, int]]:
    """Yields (start, end) inclusive intervals clipped to page boundaries."""
    page = start - (start % page_size)
    while page <= end:
        yield max(page, start), min(page + page_size - 1, end)
        page += page_size


def _page_acquired(
    layer: Optional[interfaces.layers.DataLayerInterface], offset: int, length: int
) -> bool:
    """Determines whether a page was actually captured in the layer.

    A page only counts as acquired when the layer both maps it and returns
    its entry byte; anything else means the content is unknown.
    """
    if layer is None:
        return False
    try:
        if not layer.is_valid(offset, length):
            return False
        layer.read(offset, 1)
    except exceptions.InvalidAddressException:
        return False
    return True


def _subtract_ranges(
    start: int, end: int, coverings: Sequence[Tuple[int, int]]
) -> List[Tuple[int, int]]:
    """Returns the sub-ranges of [start, end] not covered by coverings."""
    gaps = []
    cursor = start
    for cover_start, cover_end in sorted(coverings):
        if cover_end < cursor or cover_start > end:
            continue
        if cover_start > cursor:
            gaps.append((cursor, min(cover_start - 1, end)))
        cursor = max(cursor, cover_end + 1)
        if cursor > end:
            break
    if cursor <= end:
        gaps.append((cursor, end))
    return gaps


def _vad_fact(vad: VadRecord, source: str) -> ProtectionFact:
    detail = f"VAD protection {vad.protection}"
    attributes = []
    if vad.tag:
        attributes.append(f"tag {vad.tag}")
    attributes.append("private memory" if vad.private_memory else "image backed")
    return ProtectionFact(source, f"{detail} (" + ", ".join(attributes) + ")")


def _module_fact(module: ModuleRange) -> ProtectionFact:
    return ProtectionFact(
        f"module:{module.name}",
        f"declares 0x{module.start:x}-0x{module.end:x} executable={module.executable}",
    )


def audit_mappings(
    vads: Iterable[VadRecord],
    modules: Iterable[ModuleRange],
    layer: Optional[interfaces.layers.DataLayerInterface] = None,
    page_size: int = 0x1000,
) -> List[MappingFinding]:
    """Audits executable VAD records against module ranges and page data.

    Args:
        vads: normalized VAD records for one process
        modules: known module ranges for the same process; overlapping
            declarations are allowed and each produces its own findings
        layer: memory layer used to test page acquisition; when omitted (or
            when pages are invalid) affected ranges yield
            MappingRisk.INSUFFICIENT_EVIDENCE rather than a hidden-code
            style verdict
        page_size: granularity used when probing the layer

    Returns:
        A list of MappingFinding instances.  The same virtual range may
        appear in several findings when different source objects explain it
        differently.
    """
    findings: List[MappingFinding] = []
    module_list = sorted(modules, key=lambda module: (module.start, module.end))

    for vad in vads:
        if not _is_executable(vad.protection):
            continue

        vad_source = vad.source or f"vad@0x{vad.start:x}"
        overlaps = [
            module
            for module in module_list
            if module.start <= vad.end and module.end >= vad.start
        ]

        for module in overlaps:
            findings.extend(
                _audit_module_overlap(vad, vad_source, module, layer, page_size)
            )

        covered = [(module.start, module.end) for module in overlaps]
        for gap_start, gap_end in _subtract_ranges(vad.start, vad.end, covered):
            findings.extend(
                _audit_private_gap(
                    vad, vad_source, gap_start, gap_end, layer, page_size
                )
            )

    return findings


def _audit_module_overlap(
    vad: VadRecord,
    vad_source: str,
    module: ModuleRange,
    layer: Optional[interfaces.layers.DataLayerInterface],
    page_size: int,
) -> List[MappingFinding]:
    """Audits the intersection of an executable VAD and one module range."""
    findings = []
    module_source = f"module:{module.name}"
    overlap_start = max(vad.start, module.start)
    overlap_end = min(vad.end, module.end)
    facts = (_vad_fact(vad, vad_source), _module_fact(module))

    reasons = []
    if not module.executable:
        reasons.append("VAD is executable over a module range declared non-executable")
    if _is_writable_executable(vad.protection):
        reasons.append("image-backed mapping is both writable and executable")
    if reasons:
        findings.append(
            MappingFinding(
                risk=MappingRisk.IN_IMAGE_PROTECTION_CHANGE,
                source=module_source,
                start=overlap_start,
                end=overlap_end,
                protection=vad.protection,
                facts=facts,
                explanation="; ".join(reasons),
            )
        )

    for page_start, page_end in _iter_page_intervals(
        overlap_start, overlap_end, page_size
    ):
        if _page_acquired(layer, page_start, page_end - page_start + 1):
            continue
        findings.append(
            MappingFinding(
                risk=MappingRisk.INSUFFICIENT_EVIDENCE,
                source=module_source,
                start=page_start,
                end=page_end,
                protection=vad.protection,
                facts=facts
                + (ProtectionFact("layer", f"page 0x{page_start:x} was not acquired"),),
                explanation=(
                    "page content unavailable; an unacquired page cannot be "
                    "classified as hidden or modified code"
                ),
            )
        )
    return findings


def _audit_private_gap(
    vad: VadRecord,
    vad_source: str,
    gap_start: int,
    gap_end: int,
    layer: Optional[interfaces.layers.DataLayerInterface],
    page_size: int,
) -> List[MappingFinding]:
    """Audits executable VAD sub-ranges that no known module claims."""
    findings = []
    facts = (
        _vad_fact(vad, vad_source),
        ProtectionFact("modules", "no known module range covers this virtual range"),
    )
    for page_start, page_end in _iter_page_intervals(gap_start, gap_end, page_size):
        if _page_acquired(layer, page_start, page_end - page_start + 1):
            findings.append(
                MappingFinding(
                    risk=MappingRisk.PRIVATE_EXECUTABLE,
                    source=vad_source,
                    start=page_start,
                    end=page_end,
                    protection=vad.protection,
                    facts=facts
                    + (
                        ProtectionFact(
                            "layer", f"entry page 0x{page_start:x} is readable"
                        ),
                    ),
                    explanation=(
                        "executable mapping outside every known module with "
                        "acquired content; consistent with injected or "
                        "dynamically generated code"
                    ),
                )
            )
        else:
            findings.append(
                MappingFinding(
                    risk=MappingRisk.INSUFFICIENT_EVIDENCE,
                    source=vad_source,
                    start=page_start,
                    end=page_end,
                    protection=vad.protection,
                    facts=facts
                    + (
                        ProtectionFact(
                            "layer", f"page 0x{page_start:x} was not acquired"
                        ),
                    ),
                    explanation=(
                        "executable mapping outside every known module but "
                        "the page was not acquired; absence of data is not "
                        "evidence of hidden code"
                    ),
                )
            )
    return findings


def review_findings(findings: Iterable[MappingFinding]) -> str:
    """Renders findings as a reviewable report explaining each risk basis.

    Every line group names the conclusion, the source object, the virtual
    range, the protection in effect and each fact that was relied upon, so
    a reviewer can trace why a region was flagged without re-running the
    audit.
    """
    lines: List[str] = []
    for finding in findings:
        lines.append(
            f"[{finding.risk.value}] 0x{finding.start:x}-0x{finding.end:x} "
            f"source={finding.source} protection={finding.protection}"
        )
        lines.append(f"    basis: {finding.explanation}")
        for fact in finding.facts:
            lines.append(f"    fact({fact.source}): {fact.detail}")
    return "\n".join(lines)
