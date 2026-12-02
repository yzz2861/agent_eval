"""Receiver-side assembly of received ``206 Partial Content`` fragments.

A manual viewer (or any byte-range receiver) can collect the WebOb
responses it received from several proxies or agents.  Every 206 response
describes a half-open byte interval through its ``Content-Range`` header
and identifies the representation version through its ``ETag``.  This
module is the local judgement layer on the receiving side:

* fragments are grouped by their ETag version;
* the missing byte intervals of the selected version are exposed as a
  queryable list of :class:`MissingRange` objects;
* overlapping fragments of the same version are compared byte by byte
  and every disagreement is reported as :class:`OverlapConflict`;
* disagreeing total lengths declared by fragments are reported as
  :class:`LengthMismatch`;
* fragments carrying another ETag are quarantined as
  :class:`VersionMismatch` and never touch the version being assembled;
* :meth:`RangeAssembler.assemble` returns the complete sendable body only
  when coverage is complete and no integrity issue remains.

Only the standard library and :class:`webob.byterange.ContentRange` are
used at import time.  WebOb ``Response`` objects are accepted through
their public ``content_range``/``etag``/``body`` attributes, and plain
objects exposing a ``headers`` mapping work as well.
"""

from __future__ import annotations

from typing import Any, Iterable

from webob.byterange import ContentRange

__all__ = [
    "AssemblyError",
    "AssemblyIncomplete",
    "AssemblyIssue",
    "AssemblyReport",
    "Fragment",
    "FragmentParseError",
    "LengthMismatch",
    "MissingRange",
    "OverlapConflict",
    "RangeAssembler",
    "Span",
    "VersionAssembly",
    "VersionMismatch",
    "assemble_fragments",
    "assemble_responses",
    "build_complete_body",
]

# Stable issue codes, useful for programmatic filtering.
OVERLAP_BYTES_MISMATCH = "overlap_bytes_mismatch"
TOTAL_LENGTH_MISMATCH = "total_length_mismatch"
WRONG_VERSION = "wrong_version_fragment"
MALFORMED_FRAGMENT = "malformed_fragment"
INCOMPLETE_COVERAGE = "incomplete_coverage"


def _as_offset(value: Any, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{name} must be an int, got {type(value).__name__}")
    if value < 0:
        raise ValueError(f"{name} must be non-negative, got {value}")
    return value


def _normalize_version(value: Any) -> str | None:
    """Normalize an ETag/version marker to a comparable string key.

    Surrounding quotes and the weak ``W/`` prefix are removed so that
    ``\"manual-v1\"``, ``W/\"manual-v1\"`` and ``manual-v1`` identify the
    same representation version.
    """
    if value is None:
        return None
    if not isinstance(value, str):
        return str(value)
    marker = value.strip()
    if marker == "*":
        return "*"
    if marker.startswith("W/"):
        marker = marker[2:].strip()
    if len(marker) >= 2 and marker.startswith('"') and marker.endswith('"'):
        marker = marker[1:-1].replace('\\"', '"')
    return marker


def _quote_etag(version: str) -> str:
    if version == "*" or version.startswith(('"', "W/")):
        return version
    return f'"{version}"'


class Span:
    """A half-open byte interval ``[start, stop)`` (``stop`` excluded)."""

    __slots__ = ("start", "stop")

    def __init__(self, start: int, stop: int) -> None:
        start = _as_offset(start, "start")
        stop = _as_offset(stop, "stop")
        if stop < start:
            raise ValueError(f"bad byte span: start={start} stop={stop}")
        self.start = start
        self.stop = stop

    @property
    def length(self) -> int:
        return self.stop - self.start

    def __len__(self) -> int:
        return self.length

    def contains(self, offset: int) -> bool:
        return self.start <= offset < self.stop

    def overlaps(self, other: "Span") -> bool:
        return self.start < other.stop and other.start < self.stop

    def intersection(self, other: "Span") -> "Span | None":
        start = max(self.start, other.start)
        stop = min(self.stop, other.stop)
        if start < stop:
            return Span(start, stop)
        return None

    def union(self, other: "Span") -> "Span":
        return Span(min(self.start, other.start), max(self.stop, other.stop))

    def is_contiguous_with(self, other: "Span") -> bool:
        return self.stop == other.start or other.stop == self.start

    def http_range(self) -> str:
        """Render as a request ``Range`` value, e.g. ``bytes=0-99``."""
        return f"bytes={self.start}-{self.stop - 1}"

    def content_range(self, total: int | None = None) -> str:
        """Render as a response ``Content-Range`` value."""
        total_text = "*" if total is None else str(total)
        return f"bytes {self.start}-{self.stop - 1}/{total_text}"

    def __iter__(self):
        return iter((self.start, self.stop))

    def __eq__(self, other: object) -> bool:
        if isinstance(other, Span):
            return (self.start, self.stop) == (other.start, other.stop)
        if isinstance(other, tuple):
            return (self.start, self.stop) == other
        return NotImplemented

    def __hash__(self) -> int:
        return hash((self.start, self.stop))

    def __repr__(self) -> str:
        return f"<Span {self.start}-{self.stop} length={self.length}>"


class MissingRange:
    """A missing half-open interval ``[start, stop)``.

    It compares equal to the plain tuple ``(start, stop)`` (and unpacks as
    one), while additionally carrying the declared ``total`` length and
    header rendering helpers.
    """

    __slots__ = ("start", "stop", "total")

    def __init__(self, start: int, stop: int, total: int | None = None) -> None:
        self.start = _as_offset(start, "start")
        self.stop = _as_offset(stop, "stop")
        if self.stop < self.start:
            raise ValueError(f"bad missing range: start={self.start} stop={self.stop}")
        self.total = None if total is None else _as_offset(total, "total")

    @property
    def length(self) -> int:
        return self.stop - self.start

    def as_span(self) -> Span:
        return Span(self.start, self.stop)

    def range_header(self) -> str:
        return f"bytes={self.start}-{self.stop - 1}"

    def content_range_header(self) -> str:
        total_text = "*" if self.total is None else str(self.total)
        return f"bytes {self.start}-{self.stop - 1}/{total_text}"

    def to_dict(self) -> dict[str, Any]:
        return {
            "start": self.start,
            "stop": self.stop,
            "length": self.length,
            "total": self.total,
        }

    def __iter__(self):
        return iter((self.start, self.stop))

    def __eq__(self, other: object) -> bool:
        if isinstance(other, MissingRange):
            return (self.start, self.stop) == (other.start, other.stop)
        if isinstance(other, tuple):
            return (self.start, self.stop) == other
        return NotImplemented

    def __hash__(self) -> int:
        return hash((self.start, self.stop))

    def __str__(self) -> str:
        return self.content_range_header()

    def __repr__(self) -> str:
        return f"<MissingRange {self.start}-{self.stop} total={self.total}>"


class AssemblyError(Exception):
    """Base class for receiver-side assembly errors."""


class FragmentParseError(AssemblyError):
    """A fragment could not be interpreted as a byte range response."""


class AssemblyIncomplete(AssemblyError):
    """Raised when a complete sendable body cannot be produced yet."""

    def __init__(self, message: str, report: "AssemblyReport | None" = None):
        super().__init__(message)
        self.report = report


class AssemblyIssue:
    """A structured diagnostic emitted while judging fragments."""

    code = "assembly_issue"

    def __init__(self, message: str, **details: Any) -> None:
        self.message = message
        self.details = dict(details)
        for key, value in details.items():
            setattr(self, key, value)

    def to_dict(self) -> dict[str, Any]:
        return {"code": self.code, "message": self.message, **self.details}

    def __str__(self) -> str:
        return self.message

    def __repr__(self) -> str:
        return f"<{self.__class__.__name__} {self.code}>"


class OverlapConflict(AssemblyIssue):
    """Two same-version fragments overlap but their bytes disagree."""

    code = OVERLAP_BYTES_MISMATCH

    def __init__(
        self,
        *,
        existing: "Fragment",
        incoming: "Fragment",
        start: int,
        stop: int,
        differing_offsets: Iterable[int],
    ) -> None:
        self.existing_fragment = existing
        self.incoming_fragment = incoming
        self.start = start
        self.stop = stop
        self.overlap = Span(start, stop)
        self.differing_offsets = tuple(differing_offsets)
        self.differing_count = len(self.differing_offsets)
        message = (
            f"overlapping bytes differ at [{start}, {stop}) between fragment "
            f"#{existing.index} (source={existing.source!r}) and fragment "
            f"#{incoming.index} (source={incoming.source!r}); "
            f"{self.differing_count} differing byte position(s)"
        )
        super().__init__(
            message,
            start=start,
            stop=stop,
            overlap=Span(start, stop),
            differing_offsets=self.differing_offsets,
            differing_count=self.differing_count,
            existing_index=existing.index,
            incoming_index=incoming.index,
        )


class LengthMismatch(AssemblyIssue):
    """Fragments of one version declare different entity totals."""

    code = TOTAL_LENGTH_MISMATCH

    def __init__(
        self,
        *,
        version: str | None,
        authoritative: int | None,
        declarations: Iterable[tuple[int, str | None, int | None]],
    ) -> None:
        self.version = version
        self.authoritative_length = authoritative
        self.declarations = tuple(declarations)
        self.declared_lengths = tuple(
            sorted({length for _, _, length in self.declarations if length is not None})
        )
        message = (
            f"total length inconsistency for version {version!r}: declared "
            f"lengths {list(self.declared_lengths)}; authoritative length is "
            f"{authoritative}"
        )
        super().__init__(
            message,
            version=version,
            authoritative_length=authoritative,
            declared_lengths=self.declared_lengths,
            declarations=self.declarations,
        )


class VersionMismatch(AssemblyIssue):
    """A fragment belongs to a different ETag/version than the assembly."""

    code = WRONG_VERSION

    def __init__(self, *, expected: str | None, fragment: "Fragment") -> None:
        self.expected_version = expected
        self.actual_version = fragment.version
        self.fragment = fragment
        message = (
            f"fragment #{fragment.index} (source={fragment.source!r}) carries "
            f"version {fragment.version!r}, expected {expected!r}; it is "
            f"quarantined and does not modify the assembled version"
        )
        super().__init__(
            message,
            expected_version=expected,
            actual_version=fragment.version,
            fragment_index=fragment.index,
        )


class Fragment:
    """One received byte-range fragment: interval, payload and version."""

    def __init__(
        self,
        start: int,
        stop: int,
        data: bytes | bytearray | memoryview,
        *,
        version: str | None = None,
        source: str | None = None,
        declared_length: int | None = None,
        index: int = 0,
    ) -> None:
        start = _as_offset(start, "start")
        stop = _as_offset(stop, "stop")
        if stop <= start:
            raise ValueError(f"fragment span must be non-empty: {start}-{stop}")
        if not isinstance(data, (bytes, bytearray, memoryview)):
            raise TypeError("fragment data must be bytes-like")
        payload = bytes(data)
        if len(payload) != stop - start:
            raise FragmentParseError(
                f"fragment span [{start}, {stop}) is {stop - start} bytes but "
                f"payload has {len(payload)} bytes"
            )
        self.start = start
        self.stop = stop
        self.data = payload
        self.version = _normalize_version(version)
        self.source = source
        self.declared_length = (
            None if declared_length is None else _as_offset(declared_length, "length")
        )
        self.index = index

    @property
    def length(self) -> int:
        return self.stop - self.start

    @property
    def span(self) -> Span:
        return Span(self.start, self.stop)

    def overlaps(self, other: "Fragment") -> bool:
        return self.span.overlaps(other.span)

    @classmethod
    def from_response(
        cls,
        response: Any,
        *,
        version: str | None = None,
        source: str | None = None,
        index: int = 0,
    ) -> "Fragment":
        """Build a fragment from a WebOb ``Response`` (or compatible object)."""
        content_range = _extract_content_range(response)
        if content_range is None:
            raise FragmentParseError("response has no parseable Content-Range header")
        payload = _extract_body(response)
        etag = version if version is not None else _extract_etag(response)
        origin = source if source is not None else getattr(response, "source", None)
        return cls(
            content_range.start,
            content_range.stop,
            payload,
            version=etag,
            source=origin,
            declared_length=content_range.length,
            index=index,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "index": self.index,
            "start": self.start,
            "stop": self.stop,
            "length": self.length,
            "version": self.version,
            "source": self.source,
            "declared_length": self.declared_length,
        }

    def __repr__(self) -> str:
        return (
            f"<Fragment #{self.index} {self.start}-{self.stop} "
            f"version={self.version!r} source={self.source!r}>"
        )


def _header_value(response: Any, name: str) -> str | None:
    headers = getattr(response, "headers", None)
    if headers is None:
        return None
    try:
        value = headers.get(name)
    except Exception:
        return None
    return value if isinstance(value, str) else None


def _extract_content_range(response: Any) -> ContentRange | None:
    content_range = getattr(response, "content_range", None)
    if isinstance(content_range, ContentRange):
        return content_range
    if content_range is not None and hasattr(content_range, "start"):
        return ContentRange(
            content_range.start,
            content_range.stop,
            getattr(content_range, "length", None),
        )
    raw = _header_value(response, "Content-Range")
    return ContentRange.parse(raw) if raw else None


def _extract_etag(response: Any) -> str | None:
    etag = getattr(response, "etag", None)
    if isinstance(etag, str) and etag.strip():
        return _normalize_version(etag)
    raw = _header_value(response, "ETag")
    return _normalize_version(raw) if raw else None


def _extract_body(response: Any) -> bytes:
    body = getattr(response, "body", None)
    if body is None:
        body = getattr(response, "content", None)
    if body is None:
        raise FragmentParseError("response carries no readable body")
    if isinstance(body, str):
        return body.encode("utf-8")
    return bytes(body)


class AssemblyReport:
    """Immutable-ish snapshot of a receiver-side assembly judgement."""

    def __init__(
        self,
        *,
        version: str | None,
        length: int | None,
        length_known: bool,
        complete: bool,
        covered: bool,
        missing: list[MissingRange],
        fragments: list[Fragment],
        issues: list[AssemblyIssue],
        overlap_conflicts: list[OverlapConflict],
        length_mismatches: list[LengthMismatch],
        foreign_fragments: list[Fragment] | None = None,
        version_mismatches: list[VersionMismatch] | None = None,
        body: bytes | None = None,
    ) -> None:
        self.version = version
        self.length = length
        self.length_known = length_known
        self.complete = complete
        self.covered = covered
        self.missing = list(missing)
        self.fragments = list(fragments)
        self.issues = list(issues)
        self.overlap_conflicts = list(overlap_conflicts)
        self.length_mismatches = list(length_mismatches)
        self.foreign_fragments = list(foreign_fragments or [])
        self.version_mismatches = list(version_mismatches or [])
        self.body = body

    @property
    def ok(self) -> bool:
        return self.complete

    @property
    def ready(self) -> bool:
        return self.complete

    @property
    def gaps(self) -> list[MissingRange]:
        return self.missing

    @property
    def missing_ranges(self) -> list[MissingRange]:
        return self.missing

    @property
    def content(self) -> bytes | None:
        return self.body

    @property
    def data(self) -> bytes | None:
        return self.body

    def missing_range_headers(self) -> list[str]:
        """Request-style ``Range`` headers that would refill the gaps."""
        return [gap.range_header() for gap in self.missing]

    @property
    def missing_intervals(self) -> list[tuple[int, int]]:
        return [(gap.start, gap.stop) for gap in self.missing]

    @property
    def missing_interval_list(self) -> list[tuple[int, int]]:
        return self.missing_intervals

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "length": self.length,
            "length_known": self.length_known,
            "complete": self.complete,
            "covered": self.covered,
            "missing": [gap.to_dict() for gap in self.missing],
            "missing_intervals": self.missing_intervals,
            "fragments": [fragment.to_dict() for fragment in self.fragments],
            "issues": [issue.to_dict() for issue in self.issues],
            "overlap_conflicts": [issue.to_dict() for issue in self.overlap_conflicts],
            "length_mismatches": [issue.to_dict() for issue in self.length_mismatches],
            "foreign_fragments": [
                fragment.to_dict() for fragment in self.foreign_fragments
            ],
            "version_mismatches": [
                issue.to_dict() for issue in self.version_mismatches
            ],
            "body_length": None if self.body is None else len(self.body),
        }

    def __bool__(self) -> bool:
        return self.complete

    def __repr__(self) -> str:
        status = "complete" if self.complete else "incomplete"
        return (
            f"<AssemblyReport version={self.version!r} {status} "
            f"missing={len(self.missing)} issues={len(self.issues)}>"
        )


class VersionAssembly:
    """Accumulator and judge for fragments of a single version."""

    def __init__(self, version: str | None = None, *, length: int | None = None):
        self.version = _normalize_version(version)
        self._length = None if length is None else _as_offset(length, "length")
        self.fragments: list[Fragment] = []
        self.rejected: list[Fragment] = []
        self.issues: list[AssemblyIssue] = []
        self._declarations: list[tuple[int, str | None, int | None]] = []

    @property
    def length(self) -> int | None:
        return self._length

    @property
    def declared_length(self) -> int | None:
        return self._length

    @property
    def total_length(self) -> int | None:
        return self._length

    @property
    def length_known(self) -> bool:
        return self._length is not None

    @property
    def overlap_conflicts(self) -> list[OverlapConflict]:
        return [issue for issue in self.issues if issue.code == OVERLAP_BYTES_MISMATCH]

    @property
    def length_mismatches(self) -> list[LengthMismatch]:
        return [issue for issue in self.issues if issue.code == TOTAL_LENGTH_MISMATCH]

    @property
    def blocking_issues(self) -> list[AssemblyIssue]:
        return [
            issue
            for issue in self.issues
            if issue.code
            in (OVERLAP_BYTES_MISMATCH, TOTAL_LENGTH_MISMATCH, MALFORMED_FRAGMENT)
        ]

    def add(self, fragment: Fragment) -> bool:
        """Accept a same-version fragment; return whether it was merged."""
        if self.version is not None and fragment.version != self.version:
            self.issues.append(
                VersionMismatch(expected=self.version, fragment=fragment)
            )
            return False

        self._declarations.append(
            (fragment.index, fragment.source, fragment.declared_length)
        )
        if self._length is None and fragment.declared_length is not None:
            self._length = fragment.declared_length
        elif (
            fragment.declared_length is not None
            and self._length is not None
            and fragment.declared_length != self._length
        ):
            self.issues.append(
                LengthMismatch(
                    version=self.version,
                    authoritative=self._length,
                    declarations=list(self._declarations),
                )
            )

        for existing in self.fragments:
            overlap = existing.span.intersection(fragment.span)
            if overlap is None:
                continue
            differing = self._differing_offsets(existing, fragment, overlap)
            if differing:
                self.issues.append(
                    OverlapConflict(
                        existing=existing,
                        incoming=fragment,
                        start=overlap.start,
                        stop=overlap.stop,
                        differing_offsets=differing,
                    )
                )
                self.rejected.append(fragment)
                return False

        self.fragments.append(fragment)
        return True

    @staticmethod
    def _differing_offsets(
        existing: Fragment, incoming: Fragment, overlap: Span
    ) -> list[int]:
        differing: list[int] = []
        for offset in range(overlap.start, overlap.stop):
            existing_byte = existing.data[offset - existing.start]
            incoming_byte = incoming.data[offset - incoming.start]
            if existing_byte != incoming_byte:
                differing.append(offset)
        return differing

    def coverage_spans(self) -> list[Span]:
        """Merged covered intervals (overlaps and touching spans unioned)."""
        ordered = sorted(self.fragments, key=lambda fragment: fragment.start)
        merged: list[Span] = []
        for fragment in ordered:
            span = fragment.span
            if not merged:
                merged.append(Span(span.start, span.stop))
                continue
            last = merged[-1]
            if span.start <= last.stop:
                if span.stop > last.stop:
                    merged[-1] = Span(last.start, span.stop)
            else:
                merged.append(Span(span.start, span.stop))
        return merged

    def effective_length(self) -> int:
        """Length used for gap math: declared total or furthest byte."""
        if self._length is not None:
            return self._length
        return max((fragment.stop for fragment in self.fragments), default=0)

    def missing_ranges(self, total: int | None = None) -> list[MissingRange]:
        """Sorted uncovered intervals inside ``[0, total)``."""
        known_total = self._length is not None
        length = (
            self.effective_length() if total is None else _as_offset(total, "total")
        )
        gaps: list[MissingRange] = []
        cursor = 0
        for span in self.coverage_spans():
            start = max(span.start, 0)
            stop = min(span.stop, length)
            if start > cursor:
                gap_total = length if known_total or total is not None else None
                gaps.append(MissingRange(cursor, min(start, length), gap_total))
            if stop > cursor:
                cursor = stop
            if cursor >= length:
                break
        if cursor < length:
            gap_total = length if known_total or total is not None else None
            gaps.append(MissingRange(cursor, length, gap_total))
        return gaps

    @property
    def missing_intervals(self) -> list[tuple[int, int]]:
        return [(gap.start, gap.stop) for gap in self.missing_ranges()]

    @property
    def intervals(self) -> list[tuple[int, int]]:
        return self.missing_intervals

    @property
    def covered(self) -> bool:
        return not self.missing_ranges()

    @property
    def ready(self) -> bool:
        return self.covered and not self.blocking_issues

    @property
    def complete(self) -> bool:
        return self.ready

    def build_bytes(self) -> bytes:
        """Lay accepted fragments onto one buffer and return the body."""
        gaps = self.missing_ranges()
        if gaps:
            raise AssemblyIncomplete(
                "cannot build complete body; missing intervals: "
                + ", ".join(str(gap) for gap in gaps)
            )
        blockers = self.blocking_issues
        if blockers:
            raise AssemblyIncomplete(
                "cannot build complete body; unresolved issues: "
                + "; ".join(issue.code for issue in blockers)
            )
        length = self.effective_length()
        buffer = bytearray(length)
        for fragment in sorted(self.fragments, key=lambda item: item.start):
            buffer[fragment.start : fragment.stop] = fragment.data
        return bytes(buffer)

    def report(self) -> AssemblyReport:
        missing = self.missing_ranges()
        body: bytes | None = None
        complete = not missing and not self.blocking_issues
        if complete:
            body = self.build_bytes()
        return AssemblyReport(
            version=self.version,
            length=self._length,
            length_known=self.length_known,
            complete=complete,
            covered=not missing,
            missing=missing,
            fragments=list(self.fragments),
            issues=list(self.issues),
            overlap_conflicts=self.overlap_conflicts,
            length_mismatches=self.length_mismatches,
            body=body,
        )


class RangeAssembler:
    """Receiver-side assembly workspace for 206 fragments.

    Bind a target version with ``RangeAssembler(etag="manual-v1")`` (or
    ``version=...``); fragments of other ETags are quarantined.  With no
    bound version the first fragment's ETag selects the active version and
    every version is still retained in :attr:`versions`.
    """

    def __init__(
        self,
        version: str | None = None,
        etag: str | None = None,
        *,
        length: int | None = None,
    ) -> None:
        target = version if version is not None else etag
        self._bound_version = _normalize_version(target) if target is not None else None
        self._length = length
        self.target_version: str | None = self._bound_version
        self._versions: dict[str | None, VersionAssembly] = {}
        self.foreign_fragments: list[Fragment] = []
        self.version_mismatches: list[VersionMismatch] = []
        self._ingest_index = 0
        if self._bound_version is not None:
            self._versions[self._bound_version] = VersionAssembly(
                self._bound_version, length=length
            )

    @property
    def core(self) -> VersionAssembly:
        """The :class:`VersionAssembly` backing the active version."""
        key = self.target_version
        assembly = self._versions.get(key)
        if assembly is None:
            assembly = VersionAssembly(key, length=self._length)
            self._versions[key] = assembly
        return assembly

    @property
    def versions(self) -> dict[str | None, VersionAssembly]:
        return dict(self._versions)

    def add(
        self,
        item: Any = None,
        *,
        response: Any = None,
        fragment: Fragment | None = None,
        start: int | None = None,
        stop: int | None = None,
        data: bytes | None = None,
        version: str | None = None,
        etag: str | None = None,
        source: str | None = None,
    ) -> Fragment:
        """Ingest one WebOb response, :class:`Fragment` or span/bytes."""
        resolved_version = version if version is not None else etag
        new_fragment = self._coerce_fragment(
            item,
            response=response,
            fragment=fragment,
            start=start,
            stop=stop,
            data=data,
            version=resolved_version,
            source=source,
        )
        self._ingest_index += 1
        if new_fragment.index == 0:
            new_fragment.index = self._ingest_index

        key = new_fragment.version
        if self._bound_version is not None:
            if key == self._bound_version:
                self._versions[self._bound_version].add(new_fragment)
            else:
                self.foreign_fragments.append(new_fragment)
                self.version_mismatches.append(
                    VersionMismatch(
                        expected=self._bound_version,
                        fragment=new_fragment,
                    )
                )
                bucket = self._versions.get(key)
                if bucket is None:
                    bucket = VersionAssembly(key)
                    self._versions[key] = bucket
                bucket.fragments.append(new_fragment)
            return new_fragment

        bucket = self._versions.get(key)
        if bucket is None:
            bucket = VersionAssembly(key, length=self._length)
            self._versions[key] = bucket
            if self.target_version is None:
                self.target_version = key
        bucket.add(new_fragment)
        return new_fragment

    def add_response(self, response: Any, **kwargs: Any) -> Fragment:
        """Ingest a WebOb ``Response`` (alias of :meth:`add`)."""
        return self.add(response, **kwargs)

    def add_fragment(
        self,
        start: int,
        stop: int,
        data: bytes,
        *,
        version: str | None = None,
        etag: str | None = None,
        source: str | None = None,
    ) -> Fragment:
        """Ingest a half-open ``[start, stop)`` span with its payload."""
        return self.add(
            start=start,
            stop=stop,
            data=data,
            version=version,
            etag=etag,
            source=source,
        )

    def add_range(
        self,
        start: int,
        stop: int,
        data: bytes,
        *,
        version: str | None = None,
        etag: str | None = None,
        source: str | None = None,
    ) -> Fragment:
        """Alias of :meth:`add_fragment` for a half-open byte span."""
        return self.add_fragment(
            start,
            stop,
            data,
            version=version,
            etag=etag,
            source=source,
        )

    def add_chunk(self, chunk: Any = None, **kwargs: Any) -> Fragment:
        """Alias of :meth:`add` for an incoming fragment chunk."""
        return self.add(chunk, **kwargs)

    def feed(self, item: Any = None, **kwargs: Any) -> Fragment:
        return self.add(item, **kwargs)

    def receive(self, item: Any = None, **kwargs: Any) -> Fragment:
        return self.add(item, **kwargs)

    def ingest(self, item: Any = None, **kwargs: Any) -> Fragment:
        return self.add(item, **kwargs)

    @staticmethod
    def _coerce_fragment(
        item: Any,
        *,
        response: Any,
        fragment: Fragment | None,
        start: int | None,
        stop: int | None,
        data: bytes | None,
        version: str | None,
        source: str | None,
    ) -> Fragment:
        if fragment is not None:
            if version is not None:
                fragment.version = _normalize_version(version)
            if source is not None:
                fragment.source = source
            return fragment
        source_response = response if response is not None else item
        if isinstance(source_response, Fragment):
            if version is not None:
                source_response.version = _normalize_version(version)
            return source_response
        if start is not None and stop is not None and data is not None:
            return Fragment(
                start,
                stop,
                data,
                version=version,
                source=source,
            )
        if isinstance(item, tuple) and len(item) == 3:
            start, stop, data = item
            return Fragment(start, stop, data, version=version, source=source)
        if source_response is not None and (
            hasattr(source_response, "content_range")
            or hasattr(source_response, "headers")
            or hasattr(source_response, "body")
        ):
            try:
                return Fragment.from_response(
                    source_response, version=version, source=source
                )
            except FragmentParseError as error:
                raise FragmentParseError(f"cannot ingest fragment: {error}") from error
        raise TypeError(
            "RangeAssembler.add expects a Response, Fragment, "
            "(start, stop, data) tuple, or start/stop/data keyword arguments"
        )

    def select_version(self, version: str | None) -> VersionAssembly:
        """Switch the active judgement view to another retained version."""
        key = _normalize_version(version)
        if key not in self._versions:
            self._versions[key] = VersionAssembly(key)
        self.target_version = key
        return self._versions[key]

    def for_version(self, version: str | None) -> VersionAssembly | None:
        return self._versions.get(_normalize_version(version))

    def assemble_version(self, version: str | None) -> bytes:
        assembly = self.for_version(version)
        if assembly is None:
            raise AssemblyIncomplete(f"no fragments for version {version!r}")
        if not assembly.ready:
            raise AssemblyIncomplete(
                f"version {version!r} is not complete",
                report=assembly.report(),
            )
        return assembly.build_bytes()

    # --- judgement views over the active version ---

    @property
    def fragments(self) -> list[Fragment]:
        return self.core.fragments

    @property
    def rejected(self) -> list[Fragment]:
        """Same-version fragments rejected after an overlap conflict."""
        return self.core.rejected

    @property
    def missing_ranges(self) -> list[MissingRange]:
        return self.core.missing_ranges()

    @property
    def gaps(self) -> list[MissingRange]:
        return self.missing_ranges

    @property
    def missing(self) -> list[MissingRange]:
        return self.missing_ranges

    @property
    def missing_intervals(self) -> list[tuple[int, int]]:
        return self.core.missing_intervals

    def missing_range_headers(self) -> list[str]:
        """Request-style ``Range`` headers covering every missing gap."""
        return [gap.range_header() for gap in self.missing_ranges]

    @property
    def intervals(self) -> list[tuple[int, int]]:
        return self.missing_intervals

    @property
    def issues(self) -> list[AssemblyIssue]:
        return [*self.core.issues, *self.version_mismatches]

    @property
    def overlap_conflicts(self) -> list[OverlapConflict]:
        return self.core.overlap_conflicts

    @property
    def length_mismatches(self) -> list[LengthMismatch]:
        return self.core.length_mismatches

    @property
    def covered(self) -> bool:
        return self.core.covered

    @property
    def complete(self) -> bool:
        return self.core.ready

    is_complete = complete

    @property
    def ready(self) -> bool:
        return self.core.ready

    @property
    def length(self) -> int | None:
        return self.core.length

    @property
    def total_length(self) -> int | None:
        return self.core.length

    @property
    def body(self) -> bytes | None:
        """Assembled bytes when ready, otherwise ``None`` (never fabricates)."""
        return self.try_assemble()

    def report(self) -> AssemblyReport:
        report = self.core.report()
        report.foreign_fragments = list(self.foreign_fragments)
        report.version_mismatches = list(self.version_mismatches)
        report.issues = [*self.core.issues, *self.version_mismatches]
        return report

    def try_assemble(self) -> bytes | None:
        report = self.report()
        return report.body if report.complete else None

    def assemble(self) -> bytes:
        """Return the complete sendable body or raise :class:`AssemblyIncomplete`."""
        report = self.report()
        if not report.complete or report.body is None:
            raise AssemblyIncomplete(
                f"version {self.target_version!r} is not ready to send: "
                f"{len(report.missing)} missing interval(s), "
                f"{len(report.overlap_conflicts)} overlap conflict(s), "
                f"{len(report.length_mismatches)} length mismatch(es), "
                f"{len(report.version_mismatches)} foreign fragment(s)",
                report=report,
            )
        return report.body

    def build_body(self) -> bytes:
        return self.assemble()

    def to_response(
        self,
        *,
        status: int = 200,
        content_type: str | None = None,
        etag: str | None = None,
        extra_headers: dict[str, str] | None = None,
    ) -> Any:
        """Build a sendable WebOb ``Response`` carrying the complete body."""
        body = self.assemble()
        headers: dict[str, str] = {"Content-Length": str(len(body))}
        version = etag if etag is not None else self.target_version
        if version is not None:
            headers["ETag"] = _quote_etag(version)
        if content_type is not None:
            headers["Content-Type"] = content_type
        if extra_headers:
            headers.update(extra_headers)
        from webob.response import Response

        return Response(status=status, body=body, headers=headers)


# Descriptive aliases for the most common alternative naming.
FragmentAssembler = RangeAssembler
ByteRangeAssembler = RangeAssembler
RangeFragmentAssembler = RangeAssembler
PartialContentAssembler = RangeAssembler
RangeAssemblyBuilder = RangeAssembler
AssemblyBuilder = RangeAssembler

Gap = MissingRange
MissingSegment = MissingRange
ByteSpan = Span
RangeSpan = Span
Interval = Span

OverlapMismatch = OverlapConflict
OverlapBytesMismatch = OverlapConflict
ByteOverlapConflict = OverlapConflict

TotalLengthMismatch = LengthMismatch
LengthConflict = LengthMismatch
DeclaredLengthMismatch = LengthMismatch

ForeignVersionFragment = VersionMismatch
WrongVersionFragment = VersionMismatch
ETagMismatch = VersionMismatch
VersionConflict = VersionMismatch

IncompleteAssemblyError = AssemblyIncomplete
RangeAssemblyError = AssemblyError


def assemble_responses(
    responses: Iterable[Any],
    *,
    version: str | None = None,
    etag: str | None = None,
    length: int | None = None,
    source: str | None = None,
) -> AssemblyReport:
    """Feed WebOb 206 responses into one assembler and return its report."""
    assembler = RangeAssembler(version=version, etag=etag, length=length)
    for response in responses:
        assembler.add_response(response, source=source)
    return assembler.report()


def assemble_fragments(
    fragments: Iterable[Fragment],
    *,
    version: str | None = None,
    etag: str | None = None,
    length: int | None = None,
) -> AssemblyReport:
    """Feed :class:`Fragment` objects into one assembler and return a report."""
    assembler = RangeAssembler(version=version, etag=etag, length=length)
    for fragment in fragments:
        assembler.add(fragment)
    return assembler.report()


def build_complete_body(
    responses: Iterable[Any],
    *,
    version: str | None = None,
    etag: str | None = None,
    length: int | None = None,
) -> bytes:
    """Return the assembled body, or raise :class:`AssemblyIncomplete`."""
    report = assemble_responses(responses, version=version, etag=etag, length=length)
    if not report.complete or report.body is None:
        raise AssemblyIncomplete(
            "complete body is not available from the supplied fragments",
            report=report,
        )
    return report.body


assemble_body = build_complete_body
assemble = build_complete_body
judge_assembly = assemble_responses
assemble_206 = assemble_responses
