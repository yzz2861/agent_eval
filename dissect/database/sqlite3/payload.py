from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, NamedTuple

from dissect.database.sqlite3.c_sqlite3 import c_sqlite3

if TYPE_CHECKING:
    from collections.abc import Iterable, Mapping

    from typing_extensions import Self

    from dissect.database.sqlite3.sqlite3 import Cell


DEFAULT_MAX_OVERFLOW_PAGES = 4096
DEFAULT_MAX_PAYLOAD_BYTES = 64 * 1024 * 1024
DEFAULT_MAX_SCAN_PAGES = 4096
DEFAULT_TAIL_PROBE_PAGES = 8


class CellRef(NamedTuple):
    """Identify a cell by its source page and page-relative cell offset."""

    page: int
    offset: int

    @property
    def source_page(self) -> int:
        return self.page


class PayloadLimits(NamedTuple):
    """Resource limits for one payload provenance traversal."""

    max_overflow_pages: int = DEFAULT_MAX_OVERFLOW_PAGES
    max_payload_bytes: int = DEFAULT_MAX_PAYLOAD_BYTES
    max_scan_pages: int = DEFAULT_MAX_SCAN_PAGES
    tail_probe_pages: int = DEFAULT_TAIL_PROBE_PAGES

    @property
    def max_pages(self) -> int:
        return self.max_overflow_pages

    @property
    def max_bytes(self) -> int:
        return self.max_payload_bytes


class PayloadSegment(NamedTuple):
    """A contiguous piece of a payload with a traceable source page."""

    source_page: int
    offset: int
    data: bytes
    kind: str = "overflow"
    next_page: int | None = None
    file_offset: int = 0
    complete: bool = True

    @property
    def page(self) -> int:
        return self.source_page

    @property
    def page_num(self) -> int:
        return self.source_page

    @property
    def pgno(self) -> int:
        return self.source_page

    @property
    def source(self) -> int:
        return self.source_page

    @property
    def length(self) -> int:
        return len(self.data)

    @property
    def size(self) -> int:
        return len(self.data)

    @property
    def value(self) -> bytes:
        return self.data

    @property
    def payload(self) -> bytes:
        return self.data

    def __bytes__(self) -> bytes:
        return self.data


class PayloadEdge(NamedTuple):
    """A dependency edge from a payload segment to another page."""

    source_page: int
    target_page: int

    @property
    def source(self) -> int:
        return self.source_page

    @property
    def from_page(self) -> int:
        return self.source_page

    @property
    def target(self) -> int:
        return self.target_page

    @property
    def to_page(self) -> int:
        return self.target_page

    @property
    def kind(self) -> str:
        return "terminator" if self.target_page == 0 else "overflow"


class PayloadIssue(str):
    """A structural issue, usable both as a stable code and a diagnostic."""

    __slots__ = ("detail", "page")

    def __new__(cls, code: str, detail: str = "", page: int | None = None) -> Self:
        obj = super().__new__(cls, code)
        obj.detail = detail
        obj.page = page
        return obj

    @property
    def code(self) -> str:
        return str(self)

    def __repr__(self) -> str:
        detail = f" detail={self.detail!r}" if self.detail else ""
        page = f" page={self.page!r}" if self.page is not None else ""
        return f"<PayloadIssue {str(self)!r}{page}{detail}>"


class PayloadCandidate(NamedTuple):
    """One competing interpretation of the declared and observed payload."""

    label: str
    data: bytes
    segments: tuple[PayloadSegment, ...]
    edges: tuple[PayloadEdge, ...]
    reason: str = ""
    complete: bool = False
    trusted: bool = False

    @property
    def value(self) -> bytes:
        return self.data

    @property
    def source_pages(self) -> tuple[int, ...]:
        return tuple(segment.source_page for segment in self.segments)


@dataclass(frozen=True, slots=True)
class PayloadProof:
    """Read-only provenance for one SQLite payload.

    The proof records the local payload bytes, the declared payload length and
    every overflow page that was actually observed or referenced. A complete
    byte prefix is only ``trusted`` when the declared length, local unit and
    overflow chain agree without duplicate ownership, cycles, missing pages or
    trailing pages.
    """

    owner_page: int
    owner_offset: int
    declared_length: int
    local: PayloadSegment | None
    overflow: tuple[PayloadSegment, ...]
    tail: tuple[PayloadSegment, ...]
    edges: tuple[PayloadEdge, ...]
    terminators: tuple[PayloadEdge, ...]
    issues: tuple[PayloadIssue, ...]
    prefix: bytes
    complete: bool
    chain_complete: bool
    trusted: bool
    missing_pages: tuple[int, ...]
    short_pages: tuple[int, ...]
    duplicate_pages: tuple[int, ...]
    cycle_pages: tuple[int, ...]
    overlong_pages: tuple[int, ...]
    candidates: tuple[PayloadCandidate, ...]
    limits: PayloadLimits
    _cell: Any = field(default=None, repr=False, compare=False)

    def __call__(self, **kwargs: Any) -> PayloadProof:
        """Allow attribute-style access and ``cell.payload_proof(...)`` calls."""
        if kwargs and self._cell is not None:
            return self._cell.page.sqlite.payload_proof(self._cell, **kwargs)
        return self

    def __bytes__(self) -> bytes:
        return self.prefix

    @property
    def cell(self) -> Any:
        return self._cell

    @property
    def owner(self) -> CellRef:
        return CellRef(self.owner_page, self.owner_offset)

    @property
    def source_page(self) -> int:
        return self.owner_page

    @property
    def page(self) -> int:
        return self.owner_page

    @property
    def declared_size(self) -> int:
        return self.declared_length

    @property
    def observed_length(self) -> int:
        return len(self.prefix)

    @property
    def length(self) -> int:
        return len(self.prefix)

    @property
    def value(self) -> bytes:
        return self.prefix

    @property
    def data(self) -> bytes:
        return self.prefix

    @property
    def local_data(self) -> bytes:
        return self.local.data if self.local is not None else b""

    @property
    def overflow_data(self) -> bytes:
        return b"".join(segment.data for segment in self.overflow)

    @property
    def payload(self) -> bytes:
        return self.prefix

    @property
    def available_prefix(self) -> bytes:
        return self.prefix

    @property
    def segments(self) -> tuple[PayloadSegment, ...]:
        return ((self.local,) if self.local is not None else ()) + self.overflow

    @property
    def local_segment(self) -> PayloadSegment | None:
        return self.local

    @property
    def overflow_segments(self) -> tuple[PayloadSegment, ...]:
        return self.overflow

    @property
    def local_page(self) -> int:
        return self.local.source_page if self.local is not None else self.owner_page

    @property
    def all_segments(self) -> tuple[PayloadSegment, ...]:
        return self.segments + self.tail

    @property
    def source_pages(self) -> tuple[int, ...]:
        return tuple(segment.source_page for segment in self.segments)

    @property
    def pages(self) -> tuple[int, ...]:
        return self.source_pages

    @property
    def overflow_pages(self) -> tuple[int, ...]:
        return tuple(segment.source_page for segment in self.overflow)

    @property
    def all_source_pages(self) -> tuple[int, ...]:
        return tuple(segment.source_page for segment in self.all_segments)

    @property
    def dependencies(self) -> tuple[PayloadEdge, ...]:
        return self.edges

    @property
    def dependency_edges(self) -> tuple[PayloadEdge, ...]:
        return self.edges

    @property
    def all_edges(self) -> tuple[PayloadEdge, ...]:
        return self.edges + self.terminators

    @property
    def chain_edges(self) -> tuple[PayloadEdge, ...]:
        return self.all_edges

    @property
    def issue_codes(self) -> tuple[str, ...]:
        return tuple(str(issue) for issue in self.issues)

    @property
    def issue_set(self) -> frozenset[str]:
        return frozenset(self.issue_codes)

    @property
    def conflicts(self) -> tuple[PayloadIssue, ...]:
        return self.issues

    @property
    def interpretations(self) -> tuple[PayloadCandidate, ...]:
        return self.candidates

    @property
    def has_conflict(self) -> bool:
        return bool(self.issues)

    @property
    def is_trusted(self) -> bool:
        return self.trusted

    @property
    def truncated(self) -> bool:
        return not self.complete

    @property
    def shared(self) -> bool:
        return bool(self.duplicate_pages)

    @property
    def duplicate_ownership(self) -> bool:
        return self.shared

    @property
    def loop(self) -> bool:
        return bool(self.cycle_pages)

    @property
    def cycle(self) -> bool:
        return self.loop

    @property
    def overlong(self) -> bool:
        return bool(self.overlong_pages)

    @property
    def overlong_tail(self) -> bool:
        return self.overlong

    @property
    def missing(self) -> bool:
        return bool(self.missing_pages)

    def as_dict(self) -> dict[str, Any]:
        """Return a dictionary summary of the proof and its value segments."""
        return {
            "owner_page": self.owner_page,
            "owner_offset": self.owner_offset,
            "declared_length": self.declared_length,
            "observed_length": self.observed_length,
            "prefix": self.prefix,
            "complete": self.complete,
            "chain_complete": self.chain_complete,
            "trusted": self.trusted,
            "issues": list(self.issue_codes),
            "segments": [
                {
                    "source_page": segment.source_page,
                    "offset": segment.offset,
                    "file_offset": segment.file_offset,
                    "length": segment.length,
                    "kind": segment.kind,
                    "next_page": segment.next_page,
                    "data": segment.data,
                }
                for segment in self.all_segments
            ],
            "edges": [[edge.source_page, edge.target_page] for edge in self.all_edges],
            "missing_pages": list(self.missing_pages),
            "short_pages": list(self.short_pages),
            "duplicate_pages": list(self.duplicate_pages),
            "cycle_pages": list(self.cycle_pages),
            "overlong_pages": list(self.overlong_pages),
        }

    def to_dict(self) -> dict[str, Any]:
        """Alias for :meth:`as_dict`."""
        return self.as_dict()

    def has_issue(self, code: str) -> bool:
        """Return whether the proof contains a structural issue code."""
        return code in self.issues


@dataclass(slots=True)
class _Trace:
    declared_length: int
    local: PayloadSegment | None
    overflow: list[PayloadSegment]
    tail: list[PayloadSegment]
    edges: list[PayloadEdge]
    terminators: list[PayloadEdge]
    issues: list[PayloadIssue]
    prefix_parts: list[bytes]
    complete: bool
    chain_complete: bool
    missing_pages: list[int]
    short_pages: list[int]
    cycle_pages: list[int]
    overlong_pages: list[int]
    observed_pages: list[int]

    @property
    def prefix(self) -> bytes:
        return b"".join(self.prefix_parts)

    @property
    def pages(self) -> tuple[int, ...]:
        return tuple(self.observed_pages)

    @property
    def segments(self) -> tuple[PayloadSegment, ...]:
        return ((self.local,) if self.local is not None else ()) + tuple(self.overflow)

    @property
    def value(self) -> bytes:
        return self.prefix


def _local_sizes(usable_page_size: int, page_flags: int) -> tuple[int, int]:
    min_local = (usable_page_size - 12) * 32 // 255 - 23
    if page_flags == c_sqlite3.PAGE_TYPE_LEAF_TABLE:
        max_local = usable_page_size - 35
    else:
        max_local = (usable_page_size - 12) * 64 // 255 - 23
    return min_local, max_local


def _local_payload_size(declared_length: int, usable_page_size: int, page_flags: int) -> int:
    min_local, max_local = _local_sizes(usable_page_size, page_flags)
    if declared_length <= max_local:
        return declared_length

    surplus = min_local + (declared_length - min_local) % (usable_page_size - 4)
    return surplus if surplus <= max_local else min_local


def _file_offset(page_num: int, offset: int, page_size: int) -> int:
    base = len(c_sqlite3.header) if page_num == 1 else (page_num - 1) * page_size
    return base + offset


def _add_issue(
    issues: list[PayloadIssue],
    code: str,
    detail: str = "",
    page: int | None = None,
) -> None:
    if not any(str(issue) == code and issue.page == page for issue in issues):
        issues.append(PayloadIssue(code, detail, page))


def _append_unique(values: list[int], value: int) -> None:
    if value not in values:
        values.append(value)


def trace_payload(cell: Cell, limits: PayloadLimits | None = None) -> _Trace:
    """Trace a cell payload without modifying the database or trusting the chain."""
    limits = limits or PayloadLimits()
    sqlite = cell.page.sqlite
    page = cell.page
    page_size = sqlite.page_size
    usable = sqlite.usable_page_size
    capacity = usable - 4

    issues: list[PayloadIssue] = []
    missing_pages: list[int] = []
    short_pages: list[int] = []
    cycle_pages: list[int] = []
    overlong_pages: list[int] = []
    observed_pages: list[int] = []
    overflow: list[PayloadSegment] = []
    tail: list[PayloadSegment] = []
    edges: list[PayloadEdge] = []
    terminators: list[PayloadEdge] = []
    prefix_parts: list[bytes] = []

    declared = cell.size
    if declared is None:
        return _Trace(
            declared_length=0,
            local=None,
            overflow=overflow,
            tail=tail,
            edges=edges,
            terminators=terminators,
            issues=[PayloadIssue("no_payload", "cell type has no payload", page.num)],
            prefix_parts=prefix_parts,
            complete=False,
            chain_complete=False,
            missing_pages=missing_pages,
            short_pages=short_pages,
            cycle_pages=cycle_pages,
            overlong_pages=overlong_pages,
            observed_pages=observed_pages,
        )

    page_flags = page.header.flags
    _, max_local = _local_sizes(usable, page_flags)
    local_size = _local_payload_size(declared, usable, page_flags)
    local_offset = cell._offset + cell._record_offset
    local_available = max(0, len(page.data) - local_offset)
    local_take = min(local_size, local_available)
    if local_take > limits.max_payload_bytes:
        local_take = limits.max_payload_bytes
        _add_issue(issues, "resource_limit", "payload byte limit reached", page.num)
    local_data = bytes(page.data[local_offset : local_offset + local_take])
    local_complete = local_take == local_size
    if not local_complete:
        _add_issue(issues, "short_local", f"expected {local_size} local bytes", page.num)

    has_overflow = declared > max_local
    first_overflow: int | None = 0
    pointer_available = not has_overflow
    if has_overflow:
        pointer_offset = local_offset + local_size
        if len(page.data) >= pointer_offset + 4:
            first_overflow = c_sqlite3.uint32(page.data[pointer_offset : pointer_offset + 4])
            pointer_available = True
        else:
            _add_issue(issues, "missing_overflow_pointer", "local unit has no pointer suffix", page.num)

    local = PayloadSegment(
        page.num,
        local_offset,
        local_data,
        "local",
        first_overflow if pointer_available else None,
        _file_offset(page.num, local_offset, page_size),
        local_complete,
    )
    prefix_parts.append(local_data)
    observed = len(local_data)

    remaining = declared - local_size if has_overflow else 0
    complete = local_complete and remaining == 0
    chain_complete = complete

    if has_overflow and pointer_available and first_overflow is not None:
        if first_overflow == 0:
            if remaining > 0:
                _add_issue(issues, "truncated_chain", f"{remaining} payload bytes are unreferenced", page.num)
            chain_complete = remaining == 0
        else:
            visited: set[int] = {page.num}
            next_page = first_overflow
            source_page = page.num
            tail_mode = False
            tail_started = False

            while next_page:
                if next_page in visited:
                    _add_issue(issues, "cycle", "overflow chain revisits a page", next_page)
                    _append_unique(cycle_pages, next_page)
                    edges.append(PayloadEdge(source_page, next_page))
                    chain_complete = False
                    break

                if len(visited) - 1 >= limits.max_overflow_pages:
                    _add_issue(issues, "traversal_limit", "overflow page limit reached", next_page)
                    chain_complete = False
                    break

                if observed >= limits.max_payload_bytes:
                    _add_issue(issues, "resource_limit", "payload byte limit reached", next_page)
                    chain_complete = False
                    break

                edges.append(PayloadEdge(source_page, next_page))
                visited.add(next_page)

                try:
                    raw = sqlite.raw_page(next_page)
                except Exception as e:
                    _add_issue(issues, "missing_page", f"{type(e).__name__}: {e}", next_page)
                    _append_unique(missing_pages, next_page)
                    chain_complete = False
                    break

                if len(raw) < 4:
                    _add_issue(issues, "missing_page", f"page data is {len(raw)} bytes", next_page)
                    _append_unique(missing_pages, next_page)
                    chain_complete = False
                    break

                observed_pages.append(next_page)
                raw = raw[:usable]
                next_after = c_sqlite3.uint32(raw[:4])
                data_all = bytes(raw[4:])

                if len(raw) < usable:
                    _add_issue(issues, "short_page", f"page has {len(raw)} of {usable} usable bytes", next_page)
                    _append_unique(short_pages, next_page)

                if tail_mode:
                    if not tail_started:
                        _add_issue(
                            issues, "overlong_tail", "overflow chain continues past the declared length", next_page
                        )
                        tail_started = True
                    _append_unique(overlong_pages, next_page)
                    if len(tail) < limits.tail_probe_pages:
                        tail.append(
                            PayloadSegment(
                                next_page,
                                4,
                                data_all,
                                "overflow_tail",
                                next_after,
                                _file_offset(next_page, 4, page_size),
                                len(raw) >= usable,
                            )
                        )
                        if next_after == 0:
                            terminators.append(PayloadEdge(next_page, 0))
                    else:
                        _add_issue(issues, "tail_limit", "tail probe limit reached", next_page)
                        chain_complete = False
                        break
                else:
                    take = min(remaining, capacity, len(data_all))
                    if take == 0 and remaining > 0:
                        _add_issue(issues, "missing_page", "overflow page yielded no payload bytes", next_page)
                        _append_unique(missing_pages, next_page)
                        chain_complete = False
                        break

                    segment_data = data_all[:take]
                    segment_complete = take == min(remaining, capacity)
                    overflow.append(
                        PayloadSegment(
                            next_page,
                            4,
                            segment_data,
                            "overflow",
                            next_after,
                            _file_offset(next_page, 4, page_size),
                            segment_complete,
                        )
                    )
                    prefix_parts.append(segment_data)
                    observed += len(segment_data)
                    remaining -= len(segment_data)

                    if remaining <= 0:
                        complete = len(local_data) == local_size
                        if next_after:
                            tail_mode = True
                            tail_started = True
                            _add_issue(
                                issues,
                                "overlong_tail",
                                "overflow chain continues past the declared length",
                                next_after,
                            )
                            _append_unique(overlong_pages, next_after)
                            chain_complete = False
                        else:
                            terminators.append(PayloadEdge(next_page, 0))
                            chain_complete = complete
                            break
                    elif next_after == 0:
                        _add_issue(issues, "truncated_chain", f"{remaining} payload bytes are missing", next_page)
                        terminators.append(PayloadEdge(next_page, 0))
                        chain_complete = False
                        break

                source_page = next_page
                next_page = next_after

    return _Trace(
        declared_length=declared,
        local=local,
        overflow=overflow,
        tail=tail,
        edges=edges,
        terminators=terminators,
        issues=issues,
        prefix_parts=prefix_parts,
        complete=complete and len(b"".join(prefix_parts)) >= declared,
        chain_complete=chain_complete,
        missing_pages=missing_pages,
        short_pages=short_pages,
        cycle_pages=cycle_pages,
        overlong_pages=overlong_pages,
        observed_pages=observed_pages,
    )


def overflow_pages(cell: Cell, limits: PayloadLimits | None = None) -> tuple[int, ...]:
    """Return all overflow pages actually read while tracing a cell."""
    return tuple(trace_payload(cell, limits).observed_pages)


def collect_overflow_ownership(
    cells: Iterable[Cell],
    limits: PayloadLimits | None = None,
) -> dict[int, tuple[CellRef, ...]]:
    """Build a read-only overflow page ownership map for the supplied cells."""
    limits = limits or PayloadLimits()
    owners: dict[int, list[CellRef]] = {}

    for cell in cells:
        ref = CellRef(cell.page.num, cell.offset)
        for page in overflow_pages(cell, limits):
            refs = owners.setdefault(page, [])
            if ref not in refs:
                refs.append(ref)

    return {page: tuple(refs) for page, refs in owners.items()}


def build_payload_proof(
    cell: Cell,
    *,
    ownership: Mapping[int, Iterable[CellRef]] | None = None,
    limits: PayloadLimits | None = None,
) -> PayloadProof:
    """Build a read-only payload proof, preserving all competing interpretations."""
    limits = limits or PayloadLimits()
    trace = trace_payload(cell, limits)
    ref = CellRef(cell.page.num, cell.offset)

    duplicate_pages: list[int] = []
    if ownership is not None:
        for page in trace.observed_pages:
            others = [owner for owner in ownership.get(page, ()) if owner != ref]
            if others:
                _append_unique(duplicate_pages, page)
                _add_issue(
                    trace.issues,
                    "duplicate_ownership",
                    f"overflow page is also referenced by {', '.join(str(owner) for owner in others)}",
                    page,
                )

    prefix = trace.prefix
    segments = tuple(trace.overflow)
    local = trace.local
    complete = trace.complete
    chain_complete = trace.chain_complete
    trusted = complete and chain_complete and not trace.issues

    declared_candidate = PayloadCandidate(
        "declared_length",
        prefix[: trace.declared_length],
        ((local,) if local is not None else ()) + segments,
        tuple(trace.edges),
        "bytes bounded by the declared payload length",
        complete,
        trusted,
    )
    candidates = [declared_candidate]

    if trace.overlong_pages:
        chain_segments = ((local,) if local is not None else ()) + segments + tuple(trace.tail)
        chain_data = prefix + b"".join(segment.data for segment in trace.tail)
        candidates.append(
            PayloadCandidate(
                "overflow_chain",
                chain_data,
                chain_segments,
                tuple(trace.edges),
                "overflow chain continues past the declared length",
                False,
                False,
            )
        )

    if trace.cycle_pages:
        candidates.append(
            PayloadCandidate(
                "cycle_prefix",
                prefix,
                ((local,) if local is not None else ()) + segments,
                tuple(trace.edges),
                "overflow chain repeats a page; later bytes have competing owners",
                False,
                False,
            )
        )

    if duplicate_pages:
        candidates.append(
            PayloadCandidate(
                "shared_overflow",
                prefix,
                ((local,) if local is not None else ()) + segments,
                tuple(trace.edges),
                "overflow pages have more than one owner; bytes may belong to another cell",
                complete,
                False,
            )
        )

    if trace.missing_pages or not complete:
        candidates.append(
            PayloadCandidate(
                "available_prefix",
                prefix,
                ((local,) if local is not None else ()) + segments,
                tuple(trace.edges),
                "only bytes with an observed source page are included",
                complete,
                False,
            )
        )

    return PayloadProof(
        owner_page=cell.page.num,
        owner_offset=cell.offset,
        declared_length=trace.declared_length,
        local=local,
        overflow=segments,
        tail=tuple(trace.tail),
        edges=tuple(trace.edges),
        terminators=tuple(trace.terminators),
        issues=tuple(trace.issues),
        prefix=prefix,
        complete=complete,
        chain_complete=chain_complete,
        trusted=trusted,
        missing_pages=tuple(trace.missing_pages),
        short_pages=tuple(trace.short_pages),
        duplicate_pages=tuple(duplicate_pages),
        cycle_pages=tuple(trace.cycle_pages),
        overlong_pages=tuple(trace.overlong_pages),
        candidates=tuple(candidates),
        limits=limits,
        _cell=cell,
    )


def payload_proof(
    cell: Cell,
    *,
    ownership: Mapping[int, Iterable[CellRef]] | None = None,
    limits: PayloadLimits | None = None,
) -> PayloadProof:
    """Alias for :func:`build_payload_proof`."""
    return build_payload_proof(cell, ownership=ownership, limits=limits)


payload_provenance = payload_proof
