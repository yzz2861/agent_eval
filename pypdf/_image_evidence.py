"""Read-only provenance for images that are actually painted on a page.

The regular :attr:`pypdf.PageObject.images` API intentionally deduplicates
image resources: the same image can be referenced several times but is exposed
only once.  That is the right default for extraction, but it is not enough to
answer questions such as "which of these two placements was clipped?".

This module walks the page content streams and records one
:class:`ImageOccurrence` for every ``Do``/inline-image operation.  Each
occurrence carries its own content stream, nested form path, graphics state and
clipping evidence.  If a clipping path or a form matrix cannot be interpreted
without guessing, the occurrence is marked as unconfirmed and no region is
invented.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Literal, cast

from .constants import ImageAttributes
from .constants import PageAttributes as PG
from .constants import Resources as RES
from .generic import (
    ArrayObject,
    ContentStream,
    DictionaryObject,
    IndirectObject,
    StreamObject,
    is_null_or_none,
)

if TYPE_CHECKING:
    from collections.abc import Iterator, Sequence

    from ._page import ImageFile, PageObject

Point = tuple[float, float]
Matrix = tuple[float, float, float, float, float, float]
BBox = tuple[float, float, float, float]
ClipStatus = Literal["unclipped", "confirmed", "unknown"]

_IDENTITY: Matrix = (1.0, 0.0, 0.0, 1.0, 0.0, 0.0)
_EPSILON = 1e-9


def _mult(m: Matrix, n: Matrix) -> Matrix:
    """Return the row-vector matrix product ``m * n``."""
    a, b, c, d, e, f = m
    na, nb, nc, nd, ne, nf = n
    return (
        a * na + b * nc,
        a * nb + b * nd,
        c * na + d * nc,
        c * nb + d * nd,
        e * na + f * nc + ne,
        e * nb + f * nd + nf,
    )


def _transform(m: Matrix, p: Point) -> Point:
    x, y = p
    return (
        m[0] * x + m[2] * y + m[4],
        m[1] * x + m[3] * y + m[5],
    )


def _cross(a: Point, b: Point) -> float:
    return a[0] * b[1] - a[1] * b[0]


def _signed_area(polygon: Sequence[Point]) -> float:
    if len(polygon) < 3:
        return 0.0
    return sum(_cross(polygon[index], polygon[(index + 1) % len(polygon)]) for index in range(len(polygon))) / 2.0


def _as_ccw(polygon: Sequence[Point]) -> list[Point]:
    result = list(polygon)
    if _signed_area(result) < 0:
        result.reverse()
    return result


def _polygon_bbox(polygon: Sequence[Point]) -> BBox | None:
    if not polygon:
        return None
    xs = [point[0] for point in polygon]
    ys = [point[1] for point in polygon]
    return (min(xs), min(ys), max(xs), max(ys))


def _polygon_area(polygon: Sequence[Point] | None) -> float | None:
    if polygon is None:
        return None
    if len(polygon) < 3:
        return 0.0
    return abs(_signed_area(polygon))


def _bbox_area(bbox: BBox | None) -> float | None:
    if bbox is None:
        return None
    return max(0.0, bbox[2] - bbox[0]) * max(0.0, bbox[3] - bbox[1])


def _bbox_intersection(first: BBox | None, second: BBox | None) -> BBox | None:
    if first is None or second is None:
        return None
    result = (
        max(first[0], second[0]),
        max(first[1], second[1]),
        min(first[2], second[2]),
        min(first[3], second[3]),
    )
    if result[0] >= result[2] or result[1] >= result[3]:
        return None
    return result


def _polygon_intersection(first: Sequence[Point] | None, second: Sequence[Point] | None) -> tuple[Point, ...] | None:
    if first is None or second is None or len(first) < 3 or len(second) < 3:
        return None
    result = _clip_convex(_as_ccw(first), _as_ccw(second))
    if len(result) < 3:
        return None
    return tuple(result)


def _line_intersection(p1: Point, p2: Point, a: Point, b: Point) -> Point:
    edge = (b[0] - a[0], b[1] - a[1])
    d1 = _cross(edge, (p1[0] - a[0], p1[1] - a[1]))
    d2 = _cross(edge, (p2[0] - a[0], p2[1] - a[1]))
    if abs(d1 - d2) <= _EPSILON:
        return p2
    t = d1 / (d1 - d2)
    return (p1[0] + t * (p2[0] - p1[0]), p1[1] + t * (p2[1] - p1[1]))


def _clip_convex(subject: Sequence[Point], clipper: Sequence[Point]) -> list[Point]:
    """Intersect a convex subject with a convex clipper (Sutherland-Hodgman)."""
    output = list(subject)
    if not output:
        return []
    clipper = _as_ccw(clipper)
    for index, a in enumerate(clipper):
        b = clipper[(index + 1) % len(clipper)]
        edge = (b[0] - a[0], b[1] - a[1])
        input_polygon = output
        output = []
        if not input_polygon:
            break
        previous = input_polygon[-1]
        previous_inside = _cross(edge, (previous[0] - a[0], previous[1] - a[1])) >= -_EPSILON
        for current in input_polygon:
            current_inside = _cross(edge, (current[0] - a[0], current[1] - a[1])) >= -_EPSILON
            if current_inside:
                if not previous_inside:
                    output.append(_line_intersection(previous, current, a, b))
                output.append(current)
            elif previous_inside:
                output.append(_line_intersection(previous, current, a, b))
            previous = current
            previous_inside = current_inside
    return output


def _unit_square(matrix: Matrix) -> tuple[Point, ...]:
    return tuple(_transform(matrix, point) for point in ((0.0, 0.0), (1.0, 0.0), (1.0, 1.0), (0.0, 1.0)))


def _rect_points(rect: BBox) -> tuple[Point, Point, Point, Point]:
    left, bottom, right, top = rect
    return (
        (left, bottom),
        (right, bottom),
        (right, top),
        (left, top),
    )


def _parse_matrix(value: Any) -> Matrix | None:
    if is_null_or_none(value):
        return _IDENTITY
    resolved = value.get_object()
    if not isinstance(resolved, (ArrayObject, list, tuple)) or len(resolved) < 6:
        return None
    try:
        return cast(Matrix, tuple(float(resolved[index]) for index in range(6)))
    except (TypeError, ValueError):
        return None


def _parse_bbox(value: Any) -> BBox | None:
    if is_null_or_none(value):
        return None
    resolved = value.get_object()
    if not isinstance(resolved, (ArrayObject, list, tuple)) or len(resolved) < 4:
        return None
    try:
        a, b, c, d = (float(resolved[index]) for index in range(4))
    except (TypeError, ValueError):
        return None
    return (min(a, c), min(b, d), max(a, c), max(b, d))


def _resolve_dict(value: Any) -> DictionaryObject | None:
    if is_null_or_none(value):
        return None
    resolved = value.get_object()
    return resolved if isinstance(resolved, DictionaryObject) else None


def _source_id(xobject: Any, indirect_reference: IndirectObject | None) -> str:
    if indirect_reference is not None:
        return f"obj:{indirect_reference.idnum}:{indirect_reference.generation}"
    return f"direct:{id(xobject)}"


def _image_metadata(
    xobject: Any,
    indirect_reference: IndirectObject | None,
    *,
    inline_operands: Any = None,
    is_inline: bool = False,
) -> tuple[str, str, str | None, int | None, int | None, int | None]:
    source_id = _source_id(xobject, indirect_reference)
    data: bytes | None = None
    settings: DictionaryObject | None = None
    if is_inline and isinstance(inline_operands, dict):
        raw_data = inline_operands.get("data", inline_operands.get("__streamdata__"))
        if isinstance(raw_data, (bytes, bytearray)):
            data = bytes(raw_data)
        raw_settings = inline_operands.get("settings")
        settings = raw_settings if isinstance(raw_settings, DictionaryObject) else None
    elif isinstance(xobject, StreamObject):
        try:
            data = xobject.get_data()
        except Exception:
            data = None
        settings = xobject

    fingerprint: str | None = None
    if data is not None:
        digest = hashlib.sha256()
        digest.update(data)
        if settings is not None:
            for key in (
                "/Width",
                "/Height",
                "/BitsPerComponent",
                "/ColorSpace",
                "/Decode",
                "/ImageMask",
                "/SMask",
            ):
                digest.update(str(settings.get(key, "")).encode("utf-8", "replace"))
        fingerprint = digest.hexdigest()
        raster_id = f"sha256:{fingerprint[:24]}"
    else:
        raster_id = source_id

    width: int | None = None
    height: int | None = None
    if settings is not None:
        try:
            raw_width = settings.get("/Width", settings.get("/W"))
            raw_height = settings.get("/Height", settings.get("/H"))
            width = int(raw_width) if raw_width is not None else None
            height = int(raw_height) if raw_height is not None else None
        except (TypeError, ValueError):
            width = None
            height = None
    byte_length = len(data) if data is not None else None
    return raster_id, source_id, fingerprint, width, height, byte_length


def _resource_dict(container: DictionaryObject | None, key: str) -> DictionaryObject | None:
    if container is None:
        return None
    return _resolve_dict(container.get(key))


@dataclass(frozen=True)
class ClipEvidence:
    """The clipping evidence for one image occurrence.

    ``status`` has three intentional values:

    * ``"unclipped"``: no clipping path was active.  This is a confirmed fact.
    * ``"confirmed"``: every active clip (including form ``/BBox`` clips) was a
      single convex path and the resulting region is exact.
    * ``"unknown"``: at least one path could not be interpreted exactly.
      ``bbox`` and ``polygon`` are deliberately left as ``None`` instead of
      returning a guessed bounding box.
    """

    status: ClipStatus
    bbox: BBox | None = None
    polygon: tuple[Point, ...] | None = None
    rule: Literal["nonzero", "evenodd"] | None = None
    source: str = ""
    reason: str | None = None
    sources: tuple[str, ...] = ()

    @property
    def confirmed(self) -> bool:
        """Whether the clip region is known exactly."""
        return self.status in ("unclipped", "confirmed")

    @property
    def is_clipped(self) -> bool:
        """Whether an explicit clipping path is active."""
        return self.status == "confirmed" and self.bbox is not None

    @property
    def is_empty(self) -> bool:
        """Whether a confirmed clip region is empty."""
        return self.status == "confirmed" and self.polygon is not None and not self.polygon


@dataclass(frozen=True)
class GraphicsStateEvidence:
    """The graphics-state facts relevant to placing and clipping an image."""

    ctm: Matrix
    clip: ClipEvidence
    ext_g_states: tuple[str, ...] = ()
    visibility_confirmed: bool = True
    reason: str | None = None


@dataclass(frozen=True)
class ImageResource:
    """An image resource declared in a resource dictionary.

    Declared resources are listed even if no ``Do`` operator ever references
    them.  ``occurrence_ids`` is empty in that case, which keeps "defined" and
    "actually painted" separate.
    """

    resource_name: str
    resource_path: tuple[str, ...]
    indirect_reference: IndirectObject | None = None
    occurrence_ids: tuple[str, ...] = ()
    object_number: int | None = None
    raster_id: str = ""
    source_id: str = ""
    content_fingerprint: str | None = None
    width: int | None = None
    height: int | None = None
    byte_length: int | None = None

    @property
    def image_key(self) -> str | tuple[str, ...]:
        """A key accepted by :attr:`pypdf.PageObject.images`."""
        return self.resource_path[0] if len(self.resource_path) == 1 else self.resource_path

    @property
    def name(self) -> str:
        """Alias of :attr:`resource_name`."""
        return self.resource_name

    @property
    def raster_identifier(self) -> str:
        """Stable identifier of the raster payload."""
        return self.raster_id or self.source_id or self.resource_name

    @property
    def raster_name(self) -> str:
        """Human-readable resource name."""
        return self.resource_name

    @property
    def identifier(self) -> str:
        """Alias of :attr:`raster_identifier`."""
        return self.raster_identifier

    @property
    def is_referenced(self) -> bool:
        """Whether at least one content stream paints this resource."""
        return bool(self.occurrence_ids)

    @property
    def is_displayed(self) -> bool:
        """Alias of :attr:`is_referenced`."""
        return self.is_referenced

    @property
    def occurrences(self) -> tuple[str, ...]:
        """Occurrence ids that paint this resource."""
        return self.occurrence_ids


@dataclass(frozen=True)
class ImageOccurrence:
    """One actual painting operation for an image."""

    occurrence_id: str
    image_name: str
    resource_path: tuple[str, ...]
    content_stream_id: str
    content_stream: StreamObject | None
    operation_index: int
    form_path: tuple[str, ...]
    graphics_state: GraphicsStateEvidence
    image_polygon: tuple[Point, ...] | None
    image_bbox: BBox | None
    visible_polygon: tuple[Point, ...] | None
    visible_bbox: BBox | None
    is_inline: bool = False
    geometry_confirmed: bool = True
    soft_mask: bool = False
    warnings: tuple[str, ...] = ()
    indirect_reference: IndirectObject | None = None
    image_key: str | tuple[str, ...] = ""
    page_box: BBox | None = None
    page: PageObject | None = field(default=None, repr=False, compare=False)
    page_number: int | None = None
    raster_id: str = ""
    source_id: str = ""
    content_fingerprint: str | None = None
    pixel_width: int | None = None
    pixel_height: int | None = None

    @property
    def id(self) -> str:
        """Short alias of :attr:`occurrence_id`."""
        return self.occurrence_id

    @property
    def evidence_id(self) -> str:
        """Alias of :attr:`occurrence_id`."""
        return self.occurrence_id

    @property
    def page_index(self) -> int | None:
        """Zero-based page index, matching pypdf's page numbering."""
        return self.page_number

    @property
    def page_number_1based(self) -> int | None:
        """Human-friendly one-based page number."""
        return None if self.page_number is None else self.page_number + 1

    @property
    def page_label(self) -> str | None:
        """The visible page label, when the document exposes one."""
        if self.page is None or self.page_number is None:
            return None
        try:
            labels = self.page.pdf.page_labels
            if 0 <= self.page_number < len(labels):
                return labels[self.page_number]
        except (AttributeError, TypeError, ValueError):
            return None
        return None

    @property
    def raster_identifier(self) -> str:
        """Stable identifier shared by every use of one original raster."""
        return self.raster_id or self.source_id or self.image_name

    @property
    def raster_name(self) -> str:
        """Human-readable resource name of this occurrence."""
        return self.image_name

    @property
    def identifier(self) -> str:
        """Alias of :attr:`raster_identifier`."""
        return self.raster_identifier

    @property
    def image_id(self) -> str:
        """Alias of :attr:`raster_identifier`."""
        return self.raster_identifier

    @property
    def bbox(self) -> BBox | None:
        """The actual visible region on the page."""
        return self.visible_bbox

    @property
    def usage_bbox(self) -> BBox | None:
        """Alias of :attr:`visible_bbox`."""
        return self.visible_bbox

    @property
    def usage_location(self) -> BBox | None:
        """Alias of :attr:`visible_bbox`."""
        return self.visible_bbox

    @property
    def location(self) -> BBox | None:
        """Alias of :attr:`visible_bbox`."""
        return self.visible_bbox

    @property
    def preserved_bbox(self) -> BBox | None:
        """Alias of :attr:`visible_bbox`."""
        return self.visible_bbox

    @property
    def page_usage(self) -> tuple[int | None, BBox | None]:
        """A compact ``(page_index, visible_bbox)`` usage record."""
        return self.page_number, self.visible_bbox

    @property
    def image_area(self) -> float | None:
        """Area covered by the unclipped image placement."""
        return _polygon_area(self.image_polygon)

    @property
    def visible_area(self) -> float | None:
        """Area actually preserved after confirmed clipping."""
        if self.geometry_confirmed is False or self.clip.status == "unknown":
            return None
        return _polygon_area(self.visible_polygon) or 0.0

    @property
    def preserved_area(self) -> float | None:
        """Alias of :attr:`visible_area`."""
        return self.visible_area

    @property
    def page_area(self) -> float | None:
        """Area of the page box in user-space units."""
        return _bbox_area(self.page_box)

    @property
    def preservation_ratio(self) -> float | None:
        """Share of the original image placement that remains visible."""
        image_area = self.image_area
        visible_area = self.visible_area
        if image_area is None or visible_area is None or image_area <= _EPSILON:
            return None
        return max(0.0, min(1.0, visible_area / image_area))

    @property
    def raster_preservation_ratio(self) -> float | None:
        """Alias of :attr:`preservation_ratio`."""
        return self.preservation_ratio

    @property
    def image_preservation_ratio(self) -> float | None:
        """Alias of :attr:`preservation_ratio`."""
        return self.preservation_ratio

    @property
    def retention_ratio(self) -> float | None:
        """Alias of :attr:`preservation_ratio`."""
        return self.preservation_ratio

    @property
    def area_ratio(self) -> float | None:
        """Alias of :attr:`preservation_ratio`."""
        return self.preservation_ratio

    @property
    def ratio(self) -> float | None:
        """Alias of :attr:`preservation_ratio`."""
        return self.preservation_ratio

    @property
    def page_coverage_ratio(self) -> float | None:
        """Share of the physical page covered by this usage."""
        page_area = self.page_area
        visible_area = self.visible_area
        if page_area is None or visible_area is None or page_area <= _EPSILON:
            return None
        return max(0.0, min(1.0, visible_area / page_area))

    @property
    def page_preservation_ratio(self) -> float | None:
        """Alias of :attr:`page_coverage_ratio`."""
        return self.page_coverage_ratio

    @property
    def physical_page_preservation_ratio(self) -> float | None:
        """Alias of :attr:`page_coverage_ratio`."""
        return self.page_coverage_ratio

    @property
    def page_area_ratio(self) -> float | None:
        """Alias of :attr:`page_coverage_ratio`."""
        return self.page_coverage_ratio

    @property
    def physical_preservation_ratio(self) -> float | None:
        """Alias of :attr:`page_coverage_ratio`."""
        return self.page_coverage_ratio

    @property
    def coverage_ratio(self) -> float | None:
        """Alias of :attr:`page_coverage_ratio`."""
        return self.page_coverage_ratio

    @property
    def clipped_ratio(self) -> float | None:
        """Share of the placement hidden by a confirmed clip."""
        ratio = self.preservation_ratio
        return None if ratio is None else max(0.0, 1.0 - ratio)

    @property
    def physical_ratio(self) -> float | None:
        """Alias of :attr:`physical_preservation_ratio`."""
        return self.physical_preservation_ratio

    @property
    def ctm(self) -> Matrix:
        """Current transformation matrix from image space to page space."""
        return self.graphics_state.ctm

    @property
    def clip(self) -> ClipEvidence:
        """Clipping evidence for this occurrence."""
        return self.graphics_state.clip

    @property
    def clipping(self) -> ClipEvidence:
        """Alias of :attr:`clip`."""
        return self.clip

    @property
    def clip_bbox(self) -> BBox | None:
        """Confirmed clipping bbox, or ``None`` when unclipped/unknown."""
        return self.clip.bbox

    @property
    def confirmed_clip_bbox(self) -> BBox | None:
        """Only return a bbox when the clipping evidence is confirmed."""
        return self.clip.bbox if self.clip.confirmed else None

    @property
    def image(self) -> ImageFile:
        """The deduplicated image object this occurrence paints."""
        if self.page is None:
            raise ValueError("This occurrence is not attached to a page")
        return self.page.images[self.image_key]

    @property
    def is_displayed(self) -> bool:
        """Always ``True``: an occurrence exists only for a painting operation."""
        return True

    @property
    def display_bbox(self) -> BBox | None:
        """Visible bbox additionally intersected with the page box, if confirmed."""
        if self.visible_bbox is None or self.page_box is None:
            return None
        left, bottom, right, top = self.visible_bbox
        pleft, pbottom, pright, ptop = self.page_box
        result = (max(left, pleft), max(bottom, pbottom), min(right, pright), min(top, ptop))
        if result[0] > result[2] or result[1] > result[3]:
            return None
        return result

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-friendly record for this occurrence."""
        return {
            "occurrence_id": self.occurrence_id,
            "raster_id": self.raster_identifier,
            "image_name": self.image_name,
            "image_key": self.image_key,
            "resource_path": self.resource_path,
            "page_number": self.page_number,
            "page_number_1based": None if self.page_number is None else self.page_number + 1,
            "content_stream_id": self.content_stream_id,
            "form_path": self.form_path,
            "operation_index": self.operation_index,
            "ctm": self.ctm,
            "is_inline": self.is_inline,
            "geometry_confirmed": self.geometry_confirmed,
            "image_bbox": self.image_bbox,
            "visible_bbox": self.visible_bbox,
            "display_bbox": self.display_bbox,
            "clip_status": self.clip.status,
            "clip_bbox": self.clip.bbox,
            "preservation_ratio": self.preservation_ratio,
            "physical_preservation_ratio": self.physical_preservation_ratio,
            "page_coverage_ratio": self.page_coverage_ratio,
            "warnings": self.warnings,
        }

    @property
    def as_dict(self) -> dict[str, Any]:
        """Alias of :meth:`to_dict`."""
        return self.to_dict()

    def to_json(self, **kwargs: Any) -> str:
        """Serialize this occurrence evidence record as JSON."""
        return json.dumps(self.to_dict(), ensure_ascii=False, sort_keys=True, **kwargs)


@dataclass(frozen=True)
class ImageEvidenceReport:
    """Read-only result of :attr:`pypdf.PageObject.image_evidence`."""

    occurrences: tuple[ImageOccurrence, ...] = ()
    resources: tuple[ImageResource, ...] = ()
    issues: tuple[str, ...] = ()
    page_box: BBox | None = None
    page: PageObject | None = field(default=None, repr=False, compare=False)
    page_number: int | None = None

    def __call__(self) -> ImageEvidenceReport:
        """Allow both ``page.image_evidence`` and ``page.image_evidence()``."""
        return self

    def __iter__(self) -> Iterator[ImageOccurrence]:
        return iter(self.occurrences)

    def __len__(self) -> int:
        return len(self.occurrences)

    def __getitem__(self, index: int | slice) -> ImageOccurrence | tuple[ImageOccurrence, ...]:
        return self.occurrences[index]

    @property
    def placements(self) -> tuple[ImageOccurrence, ...]:
        """Alias of :attr:`occurrences`."""
        return self.occurrences

    @property
    def usage_count(self) -> int:
        """Number of actual image usages on the page."""
        return len(self.occurrences)

    @property
    def usage_locations(self) -> tuple[tuple[int | None, BBox | None], ...]:
        """``(page_index, visible_bbox)`` for every actual image usage."""
        return tuple(occurrence.page_usage for occurrence in self.occurrences)

    @property
    def occurrences_by_id(self) -> dict[str, ImageOccurrence]:
        """Map occurrence ids to their independent evidence records."""
        return {occurrence.occurrence_id: occurrence for occurrence in self.occurrences}

    @property
    def page_index(self) -> int | None:
        """Zero-based page index."""
        return self.page_number

    @property
    def page_number_1based(self) -> int | None:
        """Human-friendly one-based page number."""
        return None if self.page_number is None else self.page_number + 1

    @property
    def page_label(self) -> str | None:
        """The visible page label, when available."""
        if self.page is None or self.page_number is None:
            return None
        try:
            labels = self.page.pdf.page_labels
            if 0 <= self.page_number < len(labels):
                return labels[self.page_number]
        except (AttributeError, TypeError, ValueError):
            return None
        return None

    @property
    def page_area(self) -> float | None:
        """Area of the page box in user-space units."""
        return _bbox_area(self.page_box)

    @property
    def preserved_area(self) -> float | None:
        """Confirmed union area of all image usages on this page."""
        if any(occurrence.visible_area is None for occurrence in self.occurrences):
            return None
        total = sum(occurrence.visible_area or 0.0 for occurrence in self.occurrences)
        overlap = 0.0
        for index, first in enumerate(self.occurrences):
            for second in self.occurrences[index + 1 :]:
                intersection = _polygon_intersection(first.visible_polygon, second.visible_polygon)
                overlap += _polygon_area(intersection) or 0.0
        return max(0.0, total - overlap)

    @property
    def physical_preservation_ratio(self) -> float | None:
        """Share of the page covered by actual image usages."""
        page_area = self.page_area
        preserved_area = self.preserved_area
        if page_area is None or preserved_area is None or page_area <= _EPSILON:
            return None
        return max(0.0, min(1.0, preserved_area / page_area))

    @property
    def preservation_ratio(self) -> float | None:
        """Alias of :attr:`physical_preservation_ratio`."""
        return self.physical_preservation_ratio

    @property
    def coverage_ratio(self) -> float | None:
        """Alias of :attr:`physical_preservation_ratio`."""
        return self.physical_preservation_ratio

    @property
    def page_coverage_ratio(self) -> float | None:
        """Alias of :attr:`physical_preservation_ratio`."""
        return self.physical_preservation_ratio

    @property
    def page_preservation_ratio(self) -> float | None:
        """Alias of :attr:`physical_preservation_ratio`."""
        return self.physical_preservation_ratio

    @property
    def raster_preservation_ratio(self) -> float | None:
        """Share of all placed image area that remains visible."""
        image_area = sum(occurrence.image_area or 0.0 for occurrence in self.occurrences)
        visible_area = self.preserved_area
        if visible_area is None or image_area <= _EPSILON:
            return None
        return max(0.0, min(1.0, visible_area / image_area))

    @property
    def image_preservation_ratio(self) -> float | None:
        """Alias of :attr:`raster_preservation_ratio`."""
        return self.raster_preservation_ratio

    @property
    def union_visible_bbox(self) -> BBox | None:
        """Bounding box of every confirmed visible usage on the page."""
        boxes = [occurrence.visible_bbox for occurrence in self.occurrences if occurrence.visible_bbox is not None]
        if not boxes:
            return None
        return (
            min(box[0] for box in boxes),
            min(box[1] for box in boxes),
            max(box[2] for box in boxes),
            max(box[3] for box in boxes),
        )

    @property
    def unreferenced_images(self) -> tuple[ImageResource, ...]:
        """Declared image resources that no content stream paints."""
        return tuple(resource for resource in self.resources if not resource.occurrence_ids)

    @property
    def displayed_resources(self) -> tuple[ImageResource, ...]:
        """Declared image resources that are painted at least once."""
        return tuple(resource for resource in self.resources if resource.occurrence_ids)

    def occurrence(self, occurrence_id: str) -> ImageOccurrence:
        """Look up one occurrence by id."""
        for occurrence in self.occurrences:
            if occurrence.occurrence_id == occurrence_id:
                return occurrence
        raise KeyError(occurrence_id)

    def for_image(self, image_key: str | tuple[str, ...] | list[str], *additional: str) -> tuple[ImageOccurrence, ...]:
        """Return every occurrence that paints ``image_key``."""
        if additional:
            image_key = (cast(str, image_key), *additional)
        if isinstance(image_key, list):
            image_key = tuple(image_key)
        if isinstance(image_key, tuple) and len(image_key) == 1:
            image_key = image_key[0]
        return tuple(occurrence for occurrence in self.occurrences if occurrence.image_key == image_key)

    def for_resource(self, resource_path: Sequence[str] | str) -> tuple[ImageOccurrence, ...]:
        """Return every occurrence whose form/resource path matches."""
        path = (resource_path,) if isinstance(resource_path, str) else tuple(resource_path)
        return tuple(occurrence for occurrence in self.occurrences if occurrence.resource_path == path)

    @property
    def raster_ids(self) -> tuple[str, ...]:
        """Identifiers of every original raster painted on this page."""
        return tuple(dict.fromkeys(occurrence.raster_identifier for occurrence in self.occurrences))

    def for_raster(self, raster_id: str) -> tuple[ImageOccurrence, ...]:
        """Return every occurrence of one original raster on this page."""
        return tuple(occurrence for occurrence in self.occurrences if occurrence.raster_identifier == raster_id)

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-friendly page evidence report."""
        return {
            "page_number": self.page_number,
            "page_number_1based": self.page_number_1based,
            "page_label": self.page_label,
            "page_box": self.page_box,
            "physical_preservation_ratio": self.physical_preservation_ratio,
            "raster_preservation_ratio": self.raster_preservation_ratio,
            "usage_locations": self.usage_locations,
            "occurrences": [occurrence.to_dict() for occurrence in self.occurrences],
            "unreferenced_images": [resource.resource_path for resource in self.unreferenced_images],
            "issues": self.issues,
        }

    @property
    def as_dict(self) -> dict[str, Any]:
        """Alias of :meth:`to_dict`."""
        return self.to_dict()

    def to_json(self, **kwargs: Any) -> str:
        """Serialize this page evidence report as JSON."""
        return json.dumps(self.to_dict(), ensure_ascii=False, sort_keys=True, **kwargs)


@dataclass(frozen=True)
class OverlapEvidence:
    """The confirmed intersection of two placements of the same original raster."""

    raster_id: str
    page_number: int | None
    occurrence_ids: tuple[str, str]
    intersection_polygon: tuple[Point, ...] | None
    intersection_bbox: BBox | None
    intersection_area: float | None
    overlap_ratio: float | None
    reason: str
    kind: str = "same_original_reuse"

    @property
    def overlap_area(self) -> float | None:
        """Alias of :attr:`intersection_area`."""
        return self.intersection_area

    @property
    def bbox(self) -> BBox | None:
        """Alias of :attr:`intersection_bbox`."""
        return self.intersection_bbox

    @property
    def polygon(self) -> tuple[Point, ...] | None:
        """Alias of :attr:`intersection_polygon`."""
        return self.intersection_polygon


@dataclass(frozen=True)
class ImageUsage:
    """All actual uses of one original raster in a document."""

    raster_id: str
    occurrences: tuple[ImageOccurrence, ...]
    overlaps: tuple[OverlapEvidence, ...] = ()
    shared_page_sets: tuple[tuple[str, tuple[int | None, ...]], ...] = ()
    common_page_numbers: tuple[int, ...] = ()
    intersection_reason: str | None = None

    @property
    def image_id(self) -> str:
        """Alias of :attr:`raster_id`."""
        return self.raster_id

    @property
    def raster_identifier(self) -> str:
        """Alias of :attr:`raster_id`."""
        return self.raster_id

    @property
    def identifier(self) -> str:
        """Alias of :attr:`raster_id`."""
        return self.raster_id

    @property
    def usages(self) -> tuple[ImageOccurrence, ...]:
        """Alias of :attr:`occurrences`."""
        return self.occurrences

    @property
    def placements(self) -> tuple[ImageOccurrence, ...]:
        """Alias of :attr:`occurrences`."""
        return self.occurrences

    @property
    def occurrence_ids(self) -> tuple[str, ...]:
        """Ids of every actual painting operation."""
        return tuple(occurrence.occurrence_id for occurrence in self.occurrences)

    @property
    def page_numbers(self) -> tuple[int, ...]:
        """Sorted, de-duplicated zero-based page numbers where this raster is used."""
        return tuple(
            sorted({page for page in (occurrence.page_number for occurrence in self.occurrences) if page is not None})
        )

    @property
    def pages(self) -> tuple[int, ...]:
        """Alias of :attr:`page_numbers`."""
        return self.page_numbers

    @property
    def shared_pages(self) -> tuple[int, ...]:
        """Alias of :attr:`page_numbers`."""
        return self.page_numbers

    @property
    def page_objects(self) -> tuple[PageObject, ...]:
        """Pages where this raster is actually painted."""
        seen: set[int] = set()
        result: list[PageObject] = []
        for occurrence in self.occurrences:
            page = occurrence.page
            if page is not None and id(page) not in seen:
                seen.add(id(page))
                result.append(page)
        return tuple(result)

    @property
    def usage_locations(self) -> tuple[tuple[int | None, BBox | None], ...]:
        """``(page_index, visible_bbox)`` for every usage."""
        return tuple(occurrence.page_usage for occurrence in self.occurrences)

    @property
    def usage_locations_1based(self) -> tuple[tuple[int | None, BBox | None], ...]:
        """``(one-based page number, visible_bbox)`` for every usage."""
        return tuple((occurrence.page_number_1based, occurrence.visible_bbox) for occurrence in self.occurrences)

    @property
    def page_usage(self) -> tuple[tuple[int | None, BBox | None], ...]:
        """Alias of :attr:`usage_locations`."""
        return self.usage_locations

    @property
    def raster_name(self) -> str | None:
        """First human-readable image resource name in this group."""
        return self.occurrences[0].image_name if self.occurrences else None

    @property
    def shared_original(self) -> bool:
        """Whether this raster is painted more than once."""
        return len(self.occurrences) > 1

    @property
    def reuse_count(self) -> int:
        """Number of actual painting operations."""
        return len(self.occurrences)

    @property
    def usage_count(self) -> int:
        """Alias of :attr:`reuse_count`."""
        return self.reuse_count

    @property
    def common_pages(self) -> tuple[int, ...]:
        """Alias of :attr:`common_page_numbers`."""
        return self.common_page_numbers

    @property
    def intersection_pages(self) -> tuple[int, ...]:
        """Alias of :attr:`common_page_numbers`."""
        return self.common_page_numbers

    @property
    def intersection(self) -> tuple[int, ...]:
        """Alias of :attr:`common_page_numbers`."""
        return self.common_page_numbers

    @property
    def overlaps_same_original(self) -> tuple[OverlapEvidence, ...]:
        """Alias of :attr:`overlaps`."""
        return self.overlaps

    @property
    def overlap(self) -> tuple[OverlapEvidence, ...]:
        """Alias of :attr:`overlaps`."""
        return self.overlaps

    @property
    def overlap_reasons(self) -> tuple[str, ...]:
        """Reasons why same-original placements intersect."""
        return tuple(overlap.reason for overlap in self.overlaps)

    @property
    def overlap_reason(self) -> str | None:
        """Combined overlap reason, or ``None`` when there is no overlap."""
        return " | ".join(self.overlap_reasons) or None

    @property
    def overlap_area(self) -> float:
        """Sum of confirmed pairwise intersection areas."""
        return sum(overlap.intersection_area or 0.0 for overlap in self.overlaps)

    @property
    def total_visible_area(self) -> float | None:
        """Sum of all confirmed visible usage areas."""
        if any(occurrence.visible_area is None for occurrence in self.occurrences):
            return None
        return sum(occurrence.visible_area or 0.0 for occurrence in self.occurrences)

    @property
    def net_visible_area(self) -> float | None:
        """Visible area after removing confirmed same-page overlaps."""
        total = self.total_visible_area
        return None if total is None else max(0.0, total - self.overlap_area)

    @property
    def preserved_page_area(self) -> float | None:
        """Page area covered by the pages where this raster is actually used."""
        page_area = sum(_bbox_area(occurrence.page_box) or 0.0 for occurrence in self.occurrences)
        return page_area if page_area > _EPSILON else None

    @property
    def physical_preservation_ratio(self) -> float | None:
        """Share of the used pages covered by this original raster."""
        page_area = self.preserved_page_area
        net_area = self.net_visible_area
        if page_area is None or net_area is None:
            return None
        return max(0.0, min(1.0, net_area / page_area))

    @property
    def page_preservation_ratio(self) -> float | None:
        """Alias of :attr:`physical_preservation_ratio`."""
        return self.physical_preservation_ratio

    @property
    def page_coverage_ratio(self) -> float | None:
        """Alias of :attr:`physical_preservation_ratio`."""
        return self.physical_preservation_ratio

    @property
    def preservation_ratio(self) -> float | None:
        """Alias of :attr:`physical_preservation_ratio`."""
        return self.physical_preservation_ratio

    @property
    def raster_preservation_ratio(self) -> float | None:
        """Share of all placed raster area that remains visible."""
        image_area = sum(occurrence.image_area or 0.0 for occurrence in self.occurrences)
        net_area = self.net_visible_area
        if net_area is None or image_area <= _EPSILON:
            return None
        return max(0.0, min(1.0, net_area / image_area))

    @property
    def image_preservation_ratio(self) -> float | None:
        """Alias of :attr:`raster_preservation_ratio`."""
        return self.raster_preservation_ratio

    @property
    def storage_preservation_ratio(self) -> float | None:
        """One physical raster copy divided by the number of usages."""
        if not self.occurrences:
            return None
        return 1.0 / len(self.occurrences)

    def for_page(self, page_number: int) -> tuple[ImageOccurrence, ...]:
        """Return the uses of this raster on one zero-based page."""
        return tuple(occurrence for occurrence in self.occurrences if occurrence.page_number == page_number)

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-friendly shared-original usage group."""
        return {
            "raster_id": self.raster_id,
            "occurrence_ids": self.occurrence_ids,
            "page_numbers": self.page_numbers,
            "usage_locations": self.usage_locations,
            "shared_original": self.shared_original,
            "common_page_numbers": self.common_page_numbers,
            "intersection_reason": self.intersection_reason,
            "physical_preservation_ratio": self.physical_preservation_ratio,
            "raster_preservation_ratio": self.raster_preservation_ratio,
            "storage_preservation_ratio": self.storage_preservation_ratio,
            "overlaps": [
                {
                    "occurrence_ids": overlap.occurrence_ids,
                    "page_number": overlap.page_number,
                    "intersection_bbox": overlap.intersection_bbox,
                    "intersection_area": overlap.intersection_area,
                    "overlap_ratio": overlap.overlap_ratio,
                    "reason": overlap.reason,
                }
                for overlap in self.overlaps
            ],
        }

    @property
    def as_dict(self) -> dict[str, Any]:
        """Alias of :meth:`to_dict`."""
        return self.to_dict()

    def to_json(self, **kwargs: Any) -> str:
        """Serialize this raster usage group as JSON."""
        return json.dumps(self.to_dict(), ensure_ascii=False, sort_keys=True, **kwargs)


@dataclass(frozen=True)
class DocumentImageEvidence:
    """Read-only image usage evidence across every page of a document."""

    pages: tuple[ImageEvidenceReport, ...] = ()
    images: tuple[ImageUsage, ...] = ()
    issues: tuple[str, ...] = ()

    def __call__(self) -> DocumentImageEvidence:
        """Allow both ``reader.image_evidence`` and ``reader.image_evidence()``."""
        return self

    def __iter__(self) -> Iterator[ImageEvidenceReport]:
        return iter(self.pages)

    def __len__(self) -> int:
        return len(self.pages)

    def __getitem__(self, index: int | slice) -> ImageEvidenceReport | tuple[ImageEvidenceReport, ...]:
        return self.pages[index]

    @property
    def page_reports(self) -> tuple[ImageEvidenceReport, ...]:
        """Alias of :attr:`pages`."""
        return self.pages

    @property
    def page_count(self) -> int:
        """Number of page reports."""
        return len(self.pages)

    @property
    def occurrences(self) -> tuple[ImageOccurrence, ...]:
        """Every actual image painting operation in page order."""
        return tuple(occurrence for page in self.pages for occurrence in page.occurrences)

    @property
    def occurrence_count(self) -> int:
        """Number of actual image usages across the document."""
        return sum(len(page.occurrences) for page in self.pages)

    @property
    def resources(self) -> tuple[ImageResource, ...]:
        """Every declared image resource, page by page."""
        return tuple(resource for page in self.pages for resource in page.resources)

    @property
    def placements(self) -> tuple[ImageOccurrence, ...]:
        """Alias of :attr:`occurrences`."""
        return self.occurrences

    @property
    def rasters(self) -> tuple[ImageUsage, ...]:
        """Alias of :attr:`images`."""
        return self.images

    @property
    def usages(self) -> tuple[ImageUsage, ...]:
        """Alias of :attr:`images`."""
        return self.images

    @property
    def raster_ids(self) -> tuple[str, ...]:
        """Identifiers of every distinct original raster."""
        return tuple(image.raster_id for image in self.images)

    @property
    def shared_original_images(self) -> tuple[ImageUsage, ...]:
        """Rasters painted more than once across the document."""
        return tuple(image for image in self.images if image.shared_original)

    @property
    def unreferenced_images(self) -> tuple[ImageResource, ...]:
        """Declared image resources that are never painted."""
        return tuple(resource for page in self.pages for resource in page.unreferenced_images)

    @property
    def total_page_area(self) -> float:
        """Total area of all page boxes."""
        return sum(page.page_area or 0.0 for page in self.pages)

    @property
    def total_preserved_area(self) -> float | None:
        """Total confirmed visible usage area across every page."""
        areas = [page.preserved_area for page in self.pages]
        if any(area is None for area in areas):
            return None
        return sum(area or 0.0 for area in areas)

    @property
    def physical_preservation_ratio(self) -> float | None:
        """Share of all page area covered by actual image usages."""
        total_page_area = self.total_page_area
        preserved_area = self.total_preserved_area
        if preserved_area is None or total_page_area <= _EPSILON:
            return None
        return max(0.0, min(1.0, preserved_area / total_page_area))

    @property
    def page_preservation_ratio(self) -> float | None:
        """Alias of :attr:`physical_preservation_ratio`."""
        return self.physical_preservation_ratio

    @property
    def page_coverage_ratio(self) -> float | None:
        """Alias of :attr:`physical_preservation_ratio`."""
        return self.physical_preservation_ratio

    @property
    def preservation_ratio(self) -> float | None:
        """Alias of :attr:`physical_preservation_ratio`."""
        return self.physical_preservation_ratio

    @property
    def raster_preservation_ratio(self) -> float | None:
        """Share of all placed image area that remains visible."""
        image_area = sum(occurrence.image_area or 0.0 for occurrence in self.occurrences)
        visible_area = sum(occurrence.visible_area or 0.0 for occurrence in self.occurrences)
        if image_area <= _EPSILON:
            return None
        return max(0.0, min(1.0, visible_area / image_area))

    @property
    def image_preservation_ratio(self) -> float | None:
        """Alias of :attr:`raster_preservation_ratio`."""
        return self.raster_preservation_ratio

    def occurrences_for_page(self, page_number: int) -> tuple[ImageOccurrence, ...]:
        """Return every actual image usage on one zero-based page."""
        return tuple(occurrence for occurrence in self.occurrences if occurrence.page_number == page_number)

    def for_image(self, image_key: str | tuple[str, ...] | list[str], *additional: str) -> tuple[ImageOccurrence, ...]:
        """Return every usage of one resource key across all pages."""
        if additional:
            image_key = (cast(str, image_key), *additional)
        if isinstance(image_key, list):
            image_key = tuple(image_key)
        if isinstance(image_key, tuple) and len(image_key) == 1:
            image_key = image_key[0]
        return tuple(occurrence for occurrence in self.occurrences if occurrence.image_key == image_key)

    def for_raster(self, raster_id: str) -> ImageUsage:
        """Look up the shared-original group for one raster identifier."""
        for image in self.images:
            if image.raster_id == raster_id:
                return image
        raise KeyError(raster_id)

    def usage(self, raster_id: str) -> ImageUsage:
        """Alias of :meth:`for_raster`."""
        return self.for_raster(raster_id)

    def occurrence(self, occurrence_id: str) -> ImageOccurrence:
        """Look up one occurrence by id across every page."""
        for occurrence in self.occurrences:
            if occurrence.occurrence_id == occurrence_id:
                return occurrence
        raise KeyError(occurrence_id)

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-friendly whole-document evidence report."""
        return {
            "page_count": len(self.pages),
            "physical_preservation_ratio": self.physical_preservation_ratio,
            "raster_preservation_ratio": self.raster_preservation_ratio,
            "pages": [page.to_dict() for page in self.pages],
            "images": [image.to_dict() for image in self.images],
            "issues": self.issues,
        }

    @property
    def as_dict(self) -> dict[str, Any]:
        """Alias of :meth:`to_dict`."""
        return self.to_dict()

    def to_json(self, **kwargs: Any) -> str:
        """Serialize this document evidence report as JSON."""
        return json.dumps(self.to_dict(), ensure_ascii=False, sort_keys=True, **kwargs)


@dataclass
class _Path:
    subpaths: list[list[Point]] = field(default_factory=list)
    current: list[Point] | None = None
    has_curve: bool = False
    malformed: bool = False

    def move_to(self, point: Point) -> None:
        self.current = [point]
        self.subpaths.append(self.current)

    def line_to(self, point: Point) -> None:
        if self.current is None:
            self.malformed = True
            self.current = [point]
            self.subpaths.append(self.current)
            return
        self.current.append(point)

    def curve_to(self, point: Point) -> None:
        if self.current is None:
            self.malformed = True
            self.current = [point]
            self.subpaths.append(self.current)
        else:
            self.current.append(point)
        self.has_curve = True

    def close(self) -> None:
        if self.current is None:
            if not self.subpaths:
                self.malformed = True
            return
        if self.current[0] != self.current[-1]:
            self.current.append(self.current[0])

    def rectangle(self, rect: BBox) -> None:
        points = list(_rect_points(rect))
        points.append(points[0])
        self.subpaths.append(points)
        self.current = None

    def clear(self) -> None:
        self.subpaths = []
        self.current = None
        self.has_curve = False
        self.malformed = False

    def clip_polygon(self) -> tuple[Point, ...] | None:
        """Return an exact convex polygon, or ``None`` if not safely known."""
        if self.malformed or self.has_curve or len(self.subpaths) != 1:
            return None
        points = list(self.subpaths[0])
        if len(points) > 1 and points[0] == points[-1]:
            points.pop()
        if len(points) < 3:
            return None
        # Reject degenerate and self-intersecting polygons.
        area = _signed_area(points)
        if abs(area) <= _EPSILON:
            return None
        if len(points) == 4 and points[0] == points[2] and points[1] == points[3]:
            return None
        orientation = 1.0 if area > 0 else -1.0
        for index in range(len(points)):
            a = points[index]
            b = points[(index + 1) % len(points)]
            c = points[(index + 2) % len(points)]
            turn = _cross((b[0] - a[0], b[1] - a[1]), (c[0] - b[0], c[1] - b[1]))
            if turn * orientation < -_EPSILON:
                return None
        return tuple(points)


@dataclass
class _State:
    ctm: Matrix = _IDENTITY
    clip_polygon: list[Point] | None = None
    clip_sources: tuple[str, ...] = ()
    clip_rule: Literal["nonzero", "evenodd"] | None = None
    clip_unknown_reason: str | None = None
    ext_g_states: tuple[str, ...] = ()
    visibility_confirmed: bool = True
    visibility_reason: str | None = None
    geometry_confirmed: bool = True
    geometry_reason: str | None = None

    def copy(self) -> _State:
        return _State(
            ctm=self.ctm,
            clip_polygon=None if self.clip_polygon is None else list(self.clip_polygon),
            clip_sources=self.clip_sources,
            clip_rule=self.clip_rule,
            clip_unknown_reason=self.clip_unknown_reason,
            ext_g_states=self.ext_g_states,
            visibility_confirmed=self.visibility_confirmed,
            visibility_reason=self.visibility_reason,
            geometry_confirmed=self.geometry_confirmed,
            geometry_reason=self.geometry_reason,
        )

    def clip_evidence(self) -> ClipEvidence:
        if not self.geometry_confirmed:
            return ClipEvidence(
                status="unknown",
                reason=self.geometry_reason or "geometry could not be confirmed",
                sources=self.clip_sources,
            )
        if self.clip_unknown_reason is not None:
            return ClipEvidence(
                status="unknown",
                reason=self.clip_unknown_reason,
                sources=self.clip_sources,
            )
        if not self.clip_sources:
            return ClipEvidence(status="unclipped", source="no clipping path")
        bbox = _polygon_bbox(self.clip_polygon or [])
        return ClipEvidence(
            status="confirmed",
            bbox=bbox,
            polygon=None if self.clip_polygon is None else tuple(self.clip_polygon),
            rule=self.clip_rule,
            source="; ".join(self.clip_sources),
            sources=self.clip_sources,
        )


class _Interpreter:
    def __init__(self, page: PageObject) -> None:
        self.page = page
        self.occurrences: list[ImageOccurrence] = []
        self.issues: list[str] = []
        self._occurrence_index = 0
        self._inline_index = 0
        self._form_stack: list[int] = []

    def _issue(self, message: str) -> None:
        if message not in self.issues:
            self.issues.append(message)

    def _new_occurrence(  # noqa: PLR0913
        self,
        *,
        image_name: str,
        resource_path: tuple[str, ...],
        content_stream_id: str,
        content_stream: StreamObject,
        operation_index: int,
        form_path: tuple[str, ...],
        state: _State,
        is_inline: bool,
        indirect_reference: IndirectObject | None,
        soft_mask: bool,
        raster_id: str = "",
        source_id: str = "",
        content_fingerprint: str | None = None,
        pixel_width: int | None = None,
        pixel_height: int | None = None,
    ) -> None:
        occurrence_id = f"occ-{self._occurrence_index}"
        self._occurrence_index += 1
        warnings: list[str] = []
        if state.geometry_confirmed:
            image_polygon: tuple[Point, ...] | None = _unit_square(state.ctm)
            image_bbox = _polygon_bbox(image_polygon)
        else:
            image_polygon = None
            image_bbox = None
        clip = state.clip_evidence()
        visible_polygon: tuple[Point, ...] | None
        if not state.geometry_confirmed:
            visible_polygon = None
            warnings.append(state.geometry_reason or "geometry could not be confirmed")
        elif clip.status == "unknown":
            visible_polygon = None
            warnings.append(clip.reason or "clipping path could not be confirmed")
        elif state.clip_polygon is None:
            visible_polygon = image_polygon
        else:
            assert image_polygon is not None, "geometry was confirmed above"
            visible_polygon = tuple(_clip_convex(image_polygon, state.clip_polygon))
        visible_bbox = _polygon_bbox(visible_polygon or [])
        if soft_mask:
            warnings.append("image has a soft mask; geometric clipping does not describe mask coverage")
        if not state.visibility_confirmed:
            warnings.append(state.visibility_reason or "visibility could not be confirmed")
        if is_inline:
            image_key: str | tuple[str, ...] = f"~{self._inline_index}~"
        else:
            image_key = resource_path[0] if len(resource_path) == 1 else resource_path
        self.occurrences.append(
            ImageOccurrence(
                occurrence_id=occurrence_id,
                image_name=image_name,
                resource_path=resource_path,
                content_stream_id=content_stream_id,
                content_stream=content_stream,
                operation_index=operation_index,
                form_path=form_path,
                graphics_state=GraphicsStateEvidence(
                    ctm=state.ctm,
                    clip=clip,
                    ext_g_states=state.ext_g_states,
                    visibility_confirmed=state.visibility_confirmed,
                    reason=state.visibility_reason,
                ),
                image_polygon=image_polygon,
                image_bbox=image_bbox,
                visible_polygon=visible_polygon,
                visible_bbox=visible_bbox,
                is_inline=is_inline,
                geometry_confirmed=state.geometry_confirmed,
                soft_mask=soft_mask,
                warnings=tuple(warnings),
                indirect_reference=indirect_reference,
                image_key=image_key,
                page_box=self._page_box(),
                page=self.page,
                page_number=self.page.page_number,
                raster_id=raster_id,
                source_id=source_id,
                content_fingerprint=content_fingerprint,
                pixel_width=pixel_width,
                pixel_height=pixel_height,
            )
        )

    def _page_box(self) -> BBox | None:
        for name in ("/CropBox", "/MediaBox"):
            value = self.page.get_inherited(name)
            bbox = _parse_bbox(value)
            if bbox is not None:
                return bbox
        return None

    @staticmethod
    def _number(value: Any) -> float | None:
        try:
            return float(value)
        except (TypeError, ValueError):
            return None

    def _concat_matrix(self, state: _State, operands: Any, stream_id: str) -> None:
        if not isinstance(operands, (list, tuple)) or len(operands) < 6:
            state.geometry_confirmed = False
            state.geometry_reason = f"malformed cm operands in {stream_id}"
            self._issue(state.geometry_reason)
            return
        values = [self._number(value) for value in operands[:6]]
        if any(value is None for value in values):
            state.geometry_confirmed = False
            state.geometry_reason = f"non-numeric cm operand in {stream_id}"
            self._issue(state.geometry_reason)
            return
        state.ctm = _mult(cast(Matrix, tuple(values)), state.ctm)

    def _apply_clip(self, state: _State, path: _Path, rule: Literal["nonzero", "evenodd"], source: str) -> None:
        polygon = path.clip_polygon()
        if not state.geometry_confirmed:
            return
        if polygon is None:
            if state.clip_unknown_reason is None:
                state.clip_unknown_reason = f"{source}: clipping path is not a single convex path; no bbox was guessed"
                self._issue(state.clip_unknown_reason)
            state.clip_sources = (*state.clip_sources, source)
            return
        page_polygon = _as_ccw([_transform(state.ctm, point) for point in polygon])
        if state.clip_unknown_reason is not None:
            state.clip_sources = (*state.clip_sources, source)
            return
        if state.clip_polygon is None:
            state.clip_polygon = page_polygon
        else:
            state.clip_polygon = _clip_convex(state.clip_polygon, page_polygon)
        state.clip_sources = (*state.clip_sources, source)
        state.clip_rule = rule

    def _apply_form_bbox(self, state: _State, bbox: BBox | None, form_name: str) -> None:
        if bbox is None:
            if state.geometry_confirmed:
                state.clip_unknown_reason = f"{form_name}: form /BBox is missing or malformed; no bbox was guessed"
                self._issue(state.clip_unknown_reason)
            return
        page_polygon = _as_ccw([_transform(state.ctm, point) for point in _rect_points(bbox)])
        if state.clip_unknown_reason is not None:
            return
        if state.clip_polygon is None:
            state.clip_polygon = page_polygon
        else:
            state.clip_polygon = _clip_convex(state.clip_polygon, page_polygon)
        state.clip_sources = (*state.clip_sources, f"{form_name} /BBox")
        state.clip_rule = "nonzero"

    def _do_xobject(
        self,
        state: _State,
        resources: DictionaryObject,
        name: str,
        content_stream_id: str,
        content_stream: StreamObject,
        operation_index: int,
        form_path: tuple[str, ...],
    ) -> None:
        xobjects = _resource_dict(resources, RES.XOBJECT)
        if xobjects is None or name not in xobjects:
            self._issue(f"{content_stream_id}: XObject {name} is not in /Resources/XObject")
            return
        entry = xobjects.get(name)
        if is_null_or_none(entry):
            self._issue(f"{content_stream_id}: XObject {name} is null")
            return
        xobject = entry.get_object()
        subtype = xobject.get(ImageAttributes.SUBTYPE, "") if isinstance(xobject, DictionaryObject) else ""
        if subtype == "/Image":
            raster_id, source_id, fingerprint, width, height, _byte_length = _image_metadata(
                xobject, xobject.indirect_reference if isinstance(xobject, DictionaryObject) else None
            )
            self._new_occurrence(
                image_name=name,
                resource_path=(*form_path, name),
                content_stream_id=content_stream_id,
                content_stream=content_stream,
                operation_index=operation_index,
                form_path=form_path,
                state=state,
                is_inline=False,
                indirect_reference=xobject.indirect_reference if isinstance(xobject, DictionaryObject) else None,
                soft_mask=isinstance(xobject, DictionaryObject)
                and not is_null_or_none(xobject.get(ImageAttributes.S_MASK)),
                raster_id=raster_id,
                source_id=source_id,
                content_fingerprint=fingerprint,
                pixel_width=width,
                pixel_height=height,
            )
            return
        if subtype != "/Form" or not isinstance(xobject, StreamObject):
            return

        form_id = id(xobject)
        if form_id in self._form_stack:
            self._issue(f"{content_stream_id}: recursive Form XObject {name} was not followed")
            return
        form_name = "/".join((*form_path, name))
        form_resources = _resolve_dict(xobject.get(PG.RESOURCES)) or resources
        matrix = _parse_matrix(xobject.get("/Matrix"))
        form_state = state.copy()
        if matrix is None:
            form_state.geometry_confirmed = False
            form_state.geometry_reason = f"form {form_name}: /Matrix is malformed; geometry was not confirmed"
            self._issue(form_state.geometry_reason)
            matrix = _IDENTITY
        form_state.ctm = _mult(matrix, form_state.ctm)
        self._apply_form_bbox(form_state, _parse_bbox(xobject.get("/BBox")), form_name)
        self._form_stack.append(form_id)
        try:
            self._execute_form_stream(
                xobject,
                form_state,
                form_resources,
                f"form:{form_name}",
                (*form_path, name),
            )
        finally:
            self._form_stack.pop()

    def _execute_operations(  # noqa: C901, PLR0912
        self,
        operations: list[tuple[Any, bytes]],
        state: _State,
        resources: DictionaryObject,
        content_stream_id: str,
        content_stream: StreamObject,
        form_path: tuple[str, ...],
        *,
        stack: list[_State] | None = None,
        path: _Path | None = None,
        pending_clip: tuple[_Path, Literal["nonzero", "evenodd"], str] | None = None,
    ) -> tuple[
        _State,
        list[_State],
        _Path,
        tuple[_Path, Literal["nonzero", "evenodd"], str] | None,
    ]:
        if stack is None:
            stack = []
        if path is None:
            path = _Path()
        for operation_index, (operands, operator) in enumerate(operations):
            if operator == b"q":
                stack.append(state.copy())
            elif operator == b"Q":
                if path.subpaths or path.current is not None:
                    path.malformed = True
                if pending_clip is not None:
                    pending_clip[0].malformed = True
                if stack:
                    state = stack.pop()
                else:
                    self._issue(f"{content_stream_id}: unmatched Q operator")
            elif operator == b"cm":
                if path.subpaths or path.current is not None:
                    path.malformed = True
                if pending_clip is not None:
                    pending_clip[0].malformed = True
                self._concat_matrix(state, operands, content_stream_id)
            elif operator == b"gs":
                if not operands:
                    self._issue(f"{content_stream_id}: gs without an ExtGState name")
                    continue
                gs_name = str(operands[0])
                ext_g_state = _resource_dict(resources, RES.EXT_G_STATE)
                gs = _resolve_dict(ext_g_state.get(gs_name)) if ext_g_state is not None else None
                if gs is None:
                    state.visibility_confirmed = False
                    state.visibility_reason = f"{content_stream_id}: ExtGState {gs_name} could not be resolved"
                    self._issue(state.visibility_reason)
                    continue
                state.ext_g_states = (*state.ext_g_states, gs_name)
                smask = gs.get("/SMask")
                if not is_null_or_none(smask) and str(smask) != "/None":
                    state.visibility_confirmed = False
                    state.visibility_reason = (
                        f"{content_stream_id}: ExtGState {gs_name} has a soft mask; "
                        "geometric clipping does not describe mask coverage"
                    )
            elif operator == b"re":
                if not isinstance(operands, (list, tuple)) or len(operands) < 4:
                    path.malformed = True
                    continue
                values = [self._number(value) for value in operands[:4]]
                if any(value is None for value in values):
                    path.malformed = True
                    continue
                x, y, width, height = cast(tuple[float, float, float, float], tuple(values))
                path.rectangle((min(x, x + width), min(y, y + height), max(x, x + width), max(y, y + height)))
            elif operator == b"m":
                if isinstance(operands, (list, tuple)) and len(operands) >= 2:
                    x = self._number(operands[0])
                    y = self._number(operands[1])
                    if x is not None and y is not None:
                        path.move_to((x, y))
                    else:
                        path.malformed = True
                else:
                    path.malformed = True
            elif operator == b"l":
                if isinstance(operands, (list, tuple)) and len(operands) >= 2:
                    x = self._number(operands[0])
                    y = self._number(operands[1])
                    if x is not None and y is not None:
                        path.line_to((x, y))
                    else:
                        path.malformed = True
                else:
                    path.malformed = True
            elif operator in (b"c", b"v", b"y"):
                if isinstance(operands, (list, tuple)) and len(operands) >= 2:
                    x = self._number(operands[-2])
                    y = self._number(operands[-1])
                    if x is not None and y is not None:
                        path.curve_to((x, y))
                    else:
                        path.malformed = True
                else:
                    path.malformed = True
            elif operator == b"h":
                path.close()
            elif operator in (b"W", b"W*"):
                pending_clip = (
                    _Path(
                        subpaths=[list(subpath) for subpath in path.subpaths],
                        current=None if path.current is None else list(path.current),
                        has_curve=path.has_curve,
                        malformed=path.malformed,
                    ),
                    "evenodd" if operator == b"W*" else "nonzero",
                    f"{content_stream_id} operation {operation_index}",
                )
            elif operator in (b"n", b"S", b"s", b"f", b"F", b"f*", b"B", b"B*", b"b", b"b*"):
                if pending_clip is not None:
                    clip_path, rule, source = pending_clip
                    self._apply_clip(state, clip_path, rule, source)
                pending_clip = None
                path.clear()
            elif operator == b"Do":
                if isinstance(operands, (list, tuple)) and operands:
                    self._do_xobject(
                        state,
                        resources,
                        str(operands[0]),
                        content_stream_id,
                        content_stream,
                        operation_index,
                        form_path,
                    )
            elif operator == b"BI":
                # ContentStream emits a single pseudo-operation for inline images.
                raster_id, source_id, fingerprint, width, height, _byte_length = _image_metadata(
                    None, None, inline_operands=operands, is_inline=True
                )
                self._new_occurrence(
                    image_name=f"~{self._inline_index}~",
                    resource_path=(),
                    content_stream_id=content_stream_id,
                    content_stream=content_stream,
                    operation_index=operation_index,
                    form_path=form_path,
                    state=state,
                    is_inline=True,
                    indirect_reference=None,
                    soft_mask=isinstance(operands, dict) and bool(operands.get("/SMask")),
                    raster_id=raster_id,
                    source_id=source_id,
                    content_fingerprint=fingerprint,
                    pixel_width=width,
                    pixel_height=height,
                )
                self._inline_index += 1
            elif operator == b"INLINE IMAGE":
                raster_id, source_id, fingerprint, width, height, _byte_length = _image_metadata(
                    None, None, inline_operands=operands, is_inline=True
                )
                self._new_occurrence(
                    image_name=f"~{self._inline_index}~",
                    resource_path=(),
                    content_stream_id=content_stream_id,
                    content_stream=content_stream,
                    operation_index=operation_index,
                    form_path=form_path,
                    state=state,
                    is_inline=True,
                    indirect_reference=None,
                    soft_mask=False,
                    raster_id=raster_id,
                    source_id=source_id,
                    content_fingerprint=fingerprint,
                    pixel_width=width,
                    pixel_height=height,
                )
                self._inline_index += 1
        return state, stack, path, pending_clip

    def _execute_form_stream(
        self,
        form: StreamObject,
        state: _State,
        resources: DictionaryObject,
        content_stream_id: str,
        form_path: tuple[str, ...],
    ) -> None:
        try:
            content = form if isinstance(form, ContentStream) else ContentStream(form, self.page.pdf)
            operations = content.operations
        except Exception as exception:
            self._issue(f"{content_stream_id}: could not parse form content stream ({exception})")
            return
        _state, _stack, _path, pending_clip = self._execute_operations(
            operations, state, resources, content_stream_id, form, form_path
        )
        if pending_clip is not None:
            self._issue(f"{content_stream_id}: W operator was not followed by a path-painting operator")

    def execute(self) -> None:
        resources = (
            _resolve_dict(self.page.get_inherited(PG.RESOURCES, default=DictionaryObject())) or DictionaryObject()
        )
        contents = self.page.get(PG.CONTENTS)
        if is_null_or_none(contents):
            return
        resolved = contents.get_object()
        streams: list[tuple[str, StreamObject]] = []
        if isinstance(resolved, ArrayObject):
            for index, item in enumerate(resolved):
                stream = item.get_object()
                if isinstance(stream, StreamObject) and not is_null_or_none(stream):
                    streams.append((f"/Contents[{index}]", stream))
        elif isinstance(resolved, StreamObject):
            streams.append(("/Contents", resolved))
        state = _State()
        stack: list[_State] = []
        path = _Path()
        pending_clip: tuple[_Path, Literal["nonzero", "evenodd"], str] | None = None
        for stream_id, stream in streams:
            try:
                content = stream if isinstance(stream, ContentStream) else ContentStream(stream, self.page.pdf)
                operations = content.operations
            except Exception as exception:
                self._issue(f"{stream_id}: could not parse content stream ({exception})")
                continue
            state, stack, path, pending_clip = self._execute_operations(
                operations,
                state,
                resources,
                stream_id,
                stream,
                (),
                stack=stack,
                path=path,
                pending_clip=pending_clip,
            )
        if pending_clip is not None:
            self._issue("W operator at end of page content was not followed by a path-painting operator")


def _collect_resources(
    resources: DictionaryObject,
    prefix: tuple[str, ...],
    *,
    form_stack: tuple[int, ...] = (),
) -> list[ImageResource]:
    result: list[ImageResource] = []
    xobjects = _resource_dict(resources, RES.XOBJECT)
    if xobjects is None:
        return result
    for raw_name, entry in xobjects.items():
        name = str(raw_name)
        if is_null_or_none(entry):
            continue
        xobject = entry.get_object()
        if not isinstance(xobject, DictionaryObject):
            continue
        subtype = xobject.get(ImageAttributes.SUBTYPE, "")
        path = (*prefix, name)
        if subtype == "/Image":
            reference = xobject.indirect_reference
            raster_id, source_id, fingerprint, width, height, byte_length = _image_metadata(xobject, reference)
            result.append(
                ImageResource(
                    resource_name=name,
                    resource_path=path,
                    indirect_reference=reference,
                    object_number=reference.idnum if reference is not None else None,
                    raster_id=raster_id,
                    source_id=source_id,
                    content_fingerprint=fingerprint,
                    width=width,
                    height=height,
                    byte_length=byte_length,
                )
            )
        elif subtype == "/Form" and isinstance(xobject, StreamObject):
            form_id = id(xobject)
            if form_id in form_stack:
                continue
            form_resources = _resolve_dict(xobject.get(PG.RESOURCES)) or resources
            result.extend(_collect_resources(form_resources, path, form_stack=(*form_stack, form_id)))
    return result


def build_image_evidence(page: PageObject) -> ImageEvidenceReport:
    """Build a fresh, read-only evidence report for ``page``."""
    interpreter = _Interpreter(page)
    interpreter.execute()
    resources = _collect_resources(
        _resolve_dict(page.get_inherited(PG.RESOURCES, default=DictionaryObject())) or DictionaryObject(),
        (),
    )
    by_path: dict[tuple[str, ...], ImageResource] = {resource.resource_path: resource for resource in resources}
    updates: dict[tuple[str, ...], list[str]] = {}
    for occurrence in interpreter.occurrences:
        if occurrence.is_inline:
            continue
        updates.setdefault(occurrence.resource_path, []).append(occurrence.occurrence_id)
    final_resources = []
    for resource in resources:
        ids = tuple(updates.get(resource.resource_path, ()))
        final_resources.append(
            ImageResource(
                resource_name=resource.resource_name,
                resource_path=resource.resource_path,
                indirect_reference=resource.indirect_reference,
                occurrence_ids=ids,
                object_number=resource.object_number,
                raster_id=resource.raster_id,
                source_id=resource.source_id,
                content_fingerprint=resource.content_fingerprint,
                width=resource.width,
                height=resource.height,
                byte_length=resource.byte_length,
            )
        )
    # Resources declared by an uncalled form are still listed, but their ids stay empty.
    for path, ids in updates.items():
        if path not in by_path:
            representative = next(
                occurrence for occurrence in interpreter.occurrences if occurrence.resource_path == path
            )
            final_resources.append(
                ImageResource(
                    resource_name=path[-1],
                    resource_path=path,
                    occurrence_ids=tuple(ids),
                    indirect_reference=representative.indirect_reference,
                    object_number=(
                        representative.indirect_reference.idnum
                        if representative.indirect_reference is not None
                        else None
                    ),
                    raster_id=representative.raster_id,
                    source_id=representative.source_id,
                    content_fingerprint=representative.content_fingerprint,
                    width=representative.pixel_width,
                    height=representative.pixel_height,
                )
            )
    return ImageEvidenceReport(
        occurrences=tuple(interpreter.occurrences),
        resources=tuple(final_resources),
        issues=tuple(interpreter.issues),
        page_box=interpreter._page_box(),
        page=page,
        page_number=page.page_number,
    )


def get_image_evidence(page: PageObject) -> ImageEvidenceReport:
    """Alias of :func:`build_image_evidence`."""
    return build_image_evidence(page)


def _overlap_evidence(image: ImageUsage) -> tuple[OverlapEvidence, ...]:
    result: list[OverlapEvidence] = []
    occurrences = image.occurrences
    for index, first in enumerate(occurrences):
        for second in occurrences[index + 1 :]:
            if first.page_number != second.page_number:
                continue
            intersection = _polygon_intersection(first.visible_polygon, second.visible_polygon)
            bbox = _polygon_bbox(intersection or [])
            area = _polygon_area(intersection)
            if area is None or area <= _EPSILON or bbox is None:
                continue
            smaller = min(first.visible_area or 0.0, second.visible_area or 0.0)
            ratio = None if smaller <= _EPSILON else min(1.0, area / smaller)
            reason = (
                f"same original raster {image.raster_id} is painted more than once "
                f"on page {first.page_number}; confirmed visible regions intersect"
            )
            result.append(
                OverlapEvidence(
                    raster_id=image.raster_id,
                    page_number=first.page_number,
                    occurrence_ids=(first.occurrence_id, second.occurrence_id),
                    intersection_polygon=intersection,
                    intersection_bbox=bbox,
                    intersection_area=area,
                    overlap_ratio=ratio,
                    reason=reason,
                )
            )
    return tuple(result)


def _image_usage_group(raster_id: str, occurrences: tuple[ImageOccurrence, ...]) -> ImageUsage:
    page_sets: dict[str, list[int]] = {}
    for occurrence in occurrences:
        if occurrence.page_number is None:
            continue
        key = "".join(occurrence.resource_path) if occurrence.resource_path else "inline"
        page_sets.setdefault(key, []).append(occurrence.page_number)
    shared_page_sets = tuple((key, tuple(sorted(set(pages)))) for key, pages in sorted(page_sets.items()))
    if len(shared_page_sets) > 1:
        common = set(shared_page_sets[0][1])
        for _key, pages in shared_page_sets[1:]:
            common.intersection_update(pages)
        common_pages = tuple(sorted(common))
        intersection_reason = (
            f"{len(shared_page_sets)} resource usages share original raster {raster_id}; "
            "the listed pages are their page-set intersection"
        )
    else:
        common_pages = tuple(sorted({page for _key, pages in shared_page_sets for page in pages}))
        intersection_reason = None
    image = ImageUsage(
        raster_id=raster_id,
        occurrences=occurrences,
        shared_page_sets=shared_page_sets,
        common_page_numbers=common_pages,
        intersection_reason=intersection_reason,
    )
    return ImageUsage(
        raster_id=image.raster_id,
        occurrences=image.occurrences,
        overlaps=_overlap_evidence(image),
        shared_page_sets=image.shared_page_sets,
        common_page_numbers=image.common_page_numbers,
        intersection_reason=image.intersection_reason,
    )


def build_document_image_evidence(document: Any) -> DocumentImageEvidence:
    """Build a read-only multi-page image usage report for a PDF document."""
    reports: list[ImageEvidenceReport] = []
    issues: list[str] = []
    for page in document.pages:
        report = build_image_evidence(page)
        reports.append(report)
        issues.extend(f"page {report.page_number}: {issue}" for issue in report.issues)

    grouped: dict[str, list[ImageOccurrence]] = {}
    for report in reports:
        for occurrence in report.occurrences:
            key = occurrence.raster_identifier
            grouped.setdefault(key, []).append(occurrence)
    images = tuple(_image_usage_group(raster_id, tuple(occurrences)) for raster_id, occurrences in grouped.items())
    return DocumentImageEvidence(pages=tuple(reports), images=images, issues=tuple(issues))


def get_document_image_evidence(document: Any) -> DocumentImageEvidence:
    """Alias of :func:`build_document_image_evidence`."""
    return build_document_image_evidence(document)


def build_preservation_report(document: Any) -> DocumentImageEvidence:
    """Alias of :func:`build_document_image_evidence`."""
    return build_document_image_evidence(document)


def get_image_evidence_report(document: Any) -> DocumentImageEvidence:
    """Alias of :func:`build_document_image_evidence`."""
    return build_document_image_evidence(document)


def build_image_usage_report(document: Any) -> DocumentImageEvidence:
    """Alias of :func:`build_document_image_evidence`."""
    return build_document_image_evidence(document)


def image_evidence(document_or_page: Any) -> DocumentImageEvidence | ImageEvidenceReport:
    """Build evidence for either a document or a single page."""
    if hasattr(document_or_page, "pages"):
        return build_document_image_evidence(document_or_page)
    return build_image_evidence(document_or_page)


PdfImageEvidence = DocumentImageEvidence
ImageUsageReport = ImageEvidenceReport
RasterUsage = ImageUsage
ImageEvidence = DocumentImageEvidence
ImagePlacement = ImageOccurrence
ImageResourceUsage = ImageUsage
ImagePreservationReport = DocumentImageEvidence
