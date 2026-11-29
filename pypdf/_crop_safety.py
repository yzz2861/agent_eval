"""Static verification of page clipping and retained content.

The PDF page boxes only control what a viewer displays. They do not remove
anything from the content streams. This module walks the content streams and
their form XObjects without rendering them and reports where extractable
content objects are located. It is deliberately conservative: whenever a shape
or transform cannot be resolved, the corresponding item is marked as unknown
instead of assuming that it is safe.

No OCR is performed. Text inside images is opaque to the text selectors used by
this module.
"""

from __future__ import annotations

import math
import re
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field, replace
from enum import Enum
from typing import Any, Literal

from ._configuration import get_configuration
from .constants import PageAttributes as PG
from .constants import Resources as RES
from .generic import (
    ArrayObject,
    ContentStream,
    DictionaryObject,
    NameObject,
    NullObject,
    StreamObject,
    is_null_or_none,
)
from .generic._font import Font

__all__ = [
    "BoundingBox",
    "CropAuditItem",
    "CropAuditReport",
    "CropSafetyItem",
    "CropSafetyReport",
    "CropVisibility",
    "DocumentCropSafetyReport",
    "audit_crop",
    "audit_page_crop",
    "verify_crop_safety",
    "verify_page_crop_safety",
]


_EPSILON = 1e-6
_IDENTITY = (1.0, 0.0, 0.0, 1.0, 0.0, 0.0)
_DEFAULT_GLYPH_BBOX = (-100.0, -200.0, 1000.0, 900.0)


class CropVisibility(str, Enum):
    """How an item relates to the visible page area."""

    VISIBLE = "visible"
    PARTIALLY_VISIBLE = "partially_visible"
    CLIPPED = "clipped"
    UNKNOWN = "unknown"

    OUTSIDE = "clipped"  # noqa: PIE796
    HIDDEN = "clipped"  # noqa: PIE796
    NOT_VISIBLE = "clipped"  # noqa: PIE796


@dataclass(frozen=True, slots=True, eq=False)
class BoundingBox:
    """An axis-aligned bounding box in default user space."""

    left: float
    bottom: float
    right: float
    top: float

    def __post_init__(self) -> None:
        values = (self.left, self.bottom, self.right, self.top)
        if not all(isinstance(value, (int, float)) and math.isfinite(value) for value in values):
            raise ValueError(f"Bounding box values must be finite numbers: {values!r}")
        left, right = sorted((float(self.left), float(self.right)))
        bottom, top = sorted((float(self.bottom), float(self.top)))
        object.__setattr__(self, "left", left)
        object.__setattr__(self, "bottom", bottom)
        object.__setattr__(self, "right", right)
        object.__setattr__(self, "top", top)

    @property
    def width(self) -> float:
        return self.right - self.left

    @property
    def height(self) -> float:
        return self.top - self.bottom

    @property
    def area(self) -> float:
        return max(0.0, self.width) * max(0.0, self.height)

    @property
    def lower_left(self) -> tuple[float, float]:
        return self.left, self.bottom

    @property
    def upper_right(self) -> tuple[float, float]:
        return self.right, self.top

    @property
    def is_empty(self) -> bool:
        return self.width <= _EPSILON or self.height <= _EPSILON

    def as_tuple(self) -> tuple[float, float, float, float]:
        return self.left, self.bottom, self.right, self.top

    def __iter__(self) -> Iterator[float]:
        return iter(self.as_tuple())

    def __len__(self) -> int:
        return 4

    def __getitem__(self, index: int) -> float:
        return self.as_tuple()[index]

    def __eq__(self, other: object) -> bool:
        if isinstance(other, BoundingBox):
            return self.as_tuple() == other.as_tuple()
        if isinstance(other, (tuple, list)):
            return self.as_tuple() == tuple(other)
        return NotImplemented

    def __hash__(self) -> int:
        return hash(self.as_tuple())

    def __repr__(self) -> str:
        return f"BoundingBox({self.left}, {self.bottom}, {self.right}, {self.top})"

    def union(self, other: BoundingBox) -> BoundingBox:
        return BoundingBox(
            min(self.left, other.left),
            min(self.bottom, other.bottom),
            max(self.right, other.right),
            max(self.top, other.top),
        )

    def intersection(self, other: BoundingBox, *, epsilon: float = _EPSILON) -> BoundingBox | None:
        left = max(self.left, other.left)
        bottom = max(self.bottom, other.bottom)
        right = min(self.right, other.right)
        top = min(self.top, other.top)
        if right < left - epsilon or top < bottom - epsilon:
            return None
        return BoundingBox(left, bottom, right, top)

    def contains(self, other: BoundingBox, *, epsilon: float = _EPSILON) -> bool:
        return (
            other.left >= self.left - epsilon
            and other.bottom >= self.bottom - epsilon
            and other.right <= self.right + epsilon
            and other.top <= self.top + epsilon
        )


@dataclass(slots=True)
class CropSafetyItem:
    """One content object found while statically walking the page.

    bounds is the conservative axis-aligned bounding box in page/default user
    space. display_bounds is the same box after applying the page rotation and
    translating the visible box to the origin. Both are computed without
    rendering the PDF.
    """

    kind: str
    object_path: str
    bounds: BoundingBox | None
    display_bounds: BoundingBox | None
    status: CropVisibility
    text: str | None = None
    object_id: str | None = None
    resource_name: str | None = None
    resource_path: tuple[str, ...] = ()
    bounds_exact: bool = False
    present_in_file: bool = True
    sensitive: bool = False
    opaque_to_text: bool = False
    details: str | None = None
    depth: int = 0
    release_blocked_reason: str | None = None

    @property
    def may_be_visible(self) -> bool | None:
        """True/False when the answer is known, otherwise None."""
        if self.status in (CropVisibility.VISIBLE, CropVisibility.PARTIALLY_VISIBLE):
            return True
        if self.status == CropVisibility.CLIPPED:
            return False
        return None

    @property
    def only_clipped(self) -> bool:
        """Whether the item is hidden by clipping but still stored in the file."""
        return self.status == CropVisibility.CLIPPED

    @property
    def visible(self) -> bool:
        return self.status in (CropVisibility.VISIBLE, CropVisibility.PARTIALLY_VISIBLE)

    @property
    def clipped(self) -> bool:
        return self.status == CropVisibility.CLIPPED

    @property
    def is_unknown(self) -> bool:
        return self.status == CropVisibility.UNKNOWN

    @property
    def safe_for_external_release(self) -> bool:
        return self.release_blocked_reason is None

    def as_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "object_path": self.object_path,
            "object_id": self.object_id,
            "resource_name": self.resource_name,
            "resource_path": list(self.resource_path),
            "text": self.text,
            "bounds": list(self.bounds.as_tuple()) if self.bounds is not None else None,
            "display_bounds": list(self.display_bounds.as_tuple()) if self.display_bounds is not None else None,
            "bounds_exact": self.bounds_exact,
            "status": self.status.value,
            "may_be_visible": self.may_be_visible,
            "only_clipped": self.only_clipped,
            "present_in_file": self.present_in_file,
            "sensitive": self.sensitive,
            "opaque_to_text": self.opaque_to_text,
            "details": self.details,
            "depth": self.depth,
            "safe_for_external_release": self.safe_for_external_release,
            "release_blocked_reason": self.release_blocked_reason,
        }


@dataclass(slots=True)
class CropSafetyReport:
    """Result of a static crop audit for one page."""

    items: list[CropSafetyItem]
    page_index: int | None = None
    media_box: BoundingBox | None = None
    crop_box: BoundingBox | None = None
    bleed_box: BoundingBox | None = None
    trim_box: BoundingBox | None = None
    art_box: BoundingBox | None = None
    visible_box: BoundingBox | None = None
    visible_empty: bool = False
    rotation: float = 0.0
    warnings: list[str] = field(default_factory=list)
    selectors: list[str] = field(default_factory=list)
    matched_selectors: list[str] = field(default_factory=list)
    unmatched_sensitive: list[str] = field(default_factory=list)
    text_selectors_present: bool = False

    @property
    def content_items(self) -> list[CropSafetyItem]:
        return self.items

    @property
    def visible_items(self) -> list[CropSafetyItem]:
        return [
            item
            for item in self.items
            if item.status in (CropVisibility.VISIBLE, CropVisibility.PARTIALLY_VISIBLE)
        ]

    @property
    def clipped_items(self) -> list[CropSafetyItem]:
        return [item for item in self.items if item.status == CropVisibility.CLIPPED]

    @property
    def sensitive_items(self) -> list[CropSafetyItem]:
        return [item for item in self.items if item.sensitive]

    @property
    def visible_sensitive_items(self) -> list[CropSafetyItem]:
        return [
            item
            for item in self.items
            if item.sensitive and item.status in (CropVisibility.VISIBLE, CropVisibility.PARTIALLY_VISIBLE)
        ]

    @property
    def clipped_sensitive_items(self) -> list[CropSafetyItem]:
        return [item for item in self.items if item.sensitive and item.status == CropVisibility.CLIPPED]

    @property
    def unknown_sensitive_items(self) -> list[CropSafetyItem]:
        return [item for item in self.items if item.sensitive and item.status == CropVisibility.UNKNOWN]

    @property
    def unknown_items(self) -> list[CropSafetyItem]:
        return [item for item in self.items if item.is_unknown]

    @property
    def opaque_text_items(self) -> list[CropSafetyItem]:
        return [item for item in self.items if item.opaque_to_text]

    @property
    def unsafe_items(self) -> list[CropSafetyItem]:
        return [item for item in self.items if not item.safe_for_external_release]

    @property
    def unsafe_materials(self) -> list[CropSafetyItem]:
        return self.unsafe_items

    @property
    def safe_for_external_release(self) -> bool:
        return not self.unsafe_items

    @property
    def safe(self) -> bool:
        return self.safe_for_external_release

    @property
    def release_reasons(self) -> list[str]:
        reasons: list[str] = []
        for item in self.unsafe_items:
            if item.release_blocked_reason is not None:
                reason = f"{item.object_path}: {item.release_blocked_reason}"
                if reason not in reasons:
                    reasons.append(reason)
        return reasons

    def as_dict(self) -> dict[str, Any]:
        return {
            "page_index": self.page_index,
            "rotation": self.rotation,
            "media_box": list(self.media_box.as_tuple()) if self.media_box is not None else None,
            "crop_box": list(self.crop_box.as_tuple()) if self.crop_box is not None else None,
            "bleed_box": list(self.bleed_box.as_tuple()) if self.bleed_box is not None else None,
            "trim_box": list(self.trim_box.as_tuple()) if self.trim_box is not None else None,
            "art_box": list(self.art_box.as_tuple()) if self.art_box is not None else None,
            "visible_box": list(self.visible_box.as_tuple()) if self.visible_box is not None else None,
            "visible_empty": self.visible_empty,
            "warnings": list(self.warnings),
            "selectors": list(self.selectors),
            "matched_selectors": list(self.matched_selectors),
            "unmatched_sensitive": list(self.unmatched_sensitive),
            "text_selectors_present": self.text_selectors_present,
            "safe_for_external_release": self.safe_for_external_release,
            "release_reasons": self.release_reasons,
            "items": [item.as_dict() for item in self.items],
        }


@dataclass(slots=True)
class DocumentCropSafetyReport:
    """Aggregate static crop audit for every page of a document."""

    pages: list[CropSafetyReport]
    unmatched_sensitive: list[str] = field(default_factory=list)

    @property
    def warnings(self) -> list[str]:
        return [warning for page in self.pages for warning in page.warnings]

    @property
    def items(self) -> list[CropSafetyItem]:
        return [item for page in self.pages for item in page.items]

    @property
    def content_items(self) -> list[CropSafetyItem]:
        return self.items

    @property
    def visible_items(self) -> list[CropSafetyItem]:
        return [item for page in self.pages for item in page.visible_items]

    @property
    def clipped_items(self) -> list[CropSafetyItem]:
        return [item for page in self.pages for item in page.clipped_items]

    @property
    def sensitive_items(self) -> list[CropSafetyItem]:
        return [item for item in self.items if item.sensitive]

    @property
    def unknown_items(self) -> list[CropSafetyItem]:
        return [item for item in self.items if item.is_unknown]

    @property
    def visible_sensitive_items(self) -> list[CropSafetyItem]:
        return [
            item
            for item in self.items
            if item.sensitive and item.status in (CropVisibility.VISIBLE, CropVisibility.PARTIALLY_VISIBLE)
        ]

    @property
    def clipped_sensitive_items(self) -> list[CropSafetyItem]:
        return [item for item in self.items if item.sensitive and item.status == CropVisibility.CLIPPED]

    @property
    def unsafe_items(self) -> list[CropSafetyItem]:
        return [item for item in self.items if not item.safe_for_external_release]

    @property
    def unsafe_materials(self) -> list[CropSafetyItem]:
        return self.unsafe_items

    @property
    def safe_for_external_release(self) -> bool:
        return all(page.safe_for_external_release for page in self.pages)

    @property
    def safe(self) -> bool:
        return self.safe_for_external_release

    @property
    def release_reasons(self) -> list[str]:
        return [reason for page in self.pages for reason in page.release_reasons]

    def as_dict(self) -> dict[str, Any]:
        return {
            "safe_for_external_release": self.safe_for_external_release,
            "unmatched_sensitive": list(self.unmatched_sensitive),
            "release_reasons": self.release_reasons,
            "pages": [page.as_dict() for page in self.pages],
        }


# Friendly aliases for callers using either spelling.
CropAuditItem = CropSafetyItem
CropAuditReport = CropSafetyReport


@dataclass(slots=True)
class _TextState:
    font_name: str | None = None
    font_size: float = 12.0
    char_scale: float = 1.0
    word_spacing: float = 0.0
    char_spacing: float = 0.0
    leading: float = 0.0
    rise: float = 0.0
    render_mode: int = 0
    tm: list[float] = field(default_factory=lambda: list(_IDENTITY))
    tlm: list[float] = field(default_factory=lambda: list(_IDENTITY))
    transform_valid: bool = True

    def clone(self) -> _TextState:
        return replace(self, tm=list(self.tm), tlm=list(self.tlm))


@dataclass(slots=True)
class _GraphicsState:
    ctm: list[float] = field(default_factory=lambda: list(_IDENTITY))
    ctm_valid: bool = True
    clip: BoundingBox | None = None
    clip_valid: bool = True
    clip_empty: bool = False
    text: _TextState = field(default_factory=_TextState)

    def clone(self) -> _GraphicsState:
        return replace(self, ctm=list(self.ctm), text=self.text.clone())


@dataclass(slots=True)
class _Selector:
    label: str
    value: str | None
    field: Literal["text", "objects", "paths", "any"]
    mode: Literal["contains", "exact", "regex"]
    case_sensitive: bool
    predicate: Callable[[CropSafetyItem], bool] | None = None
    matched: bool = False
    regex: re.Pattern[str] | None = None

    def _normalize(self, value: str) -> str:
        return value if self.case_sensitive else value.casefold()

    def _matches_value(self, candidate: str) -> bool:
        if self.value is None:
            return False
        if self.mode == "regex":
            if self.regex is None:
                self.regex = re.compile(self.value, 0 if self.case_sensitive else re.IGNORECASE)
            return self.regex.search(candidate) is not None
        haystack = self._normalize(candidate)
        needle = self._normalize(self.value)
        if self.mode == "exact":
            return haystack == needle
        return needle in haystack

    def _object_candidates(self, item: CropSafetyItem) -> Iterable[str]:
        yield item.object_path
        yield from item.resource_path
        if item.resource_name is not None:
            yield item.resource_name
        if item.object_id is not None:
            yield item.object_id

    def matches(self, item: CropSafetyItem) -> bool:
        if self.predicate is not None:
            result = bool(self.predicate(item))
            if result:
                self.matched = True
            return result

        candidates: list[str] = []
        if self.field in ("text", "any") and item.text is not None:
            candidates.append(item.text)
        if self.field in ("objects", "any"):
            candidates.extend(self._object_candidates(item))
        if self.field in ("paths", "any"):
            candidates.append(item.object_path)

        matched = any(self._matches_value(candidate) for candidate in candidates)
        if matched:
            self.matched = True
        return matched


def _is_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _as_float(value: Any) -> float | None:
    if not _is_number(value):
        return None
    result = float(value)
    return result if math.isfinite(result) else None


def _multiply_matrix(m: Sequence[float], n: Sequence[float]) -> list[float]:
    """Multiply compressed PDF matrices using the row-vector convention."""
    return [
        m[0] * n[0] + m[1] * n[2],
        m[0] * n[1] + m[1] * n[3],
        m[2] * n[0] + m[3] * n[2],
        m[2] * n[1] + m[3] * n[3],
        m[4] * n[0] + m[5] * n[2] + n[4],
        m[4] * n[1] + m[5] * n[3] + n[5],
    ]


def _parse_matrix(value: Any) -> list[float] | None:
    try:
        value = value.get_object()
    except AttributeError:
        pass
    if not isinstance(value, (ArrayObject, list, tuple)) or len(value) < 6:
        return None
    numbers = [_as_float(item) for item in value[:6]]
    if any(number is None for number in numbers):
        return None
    return [float(number) for number in numbers if number is not None]


def _parse_box(value: Any) -> BoundingBox | None:
    try:
        value = value.get_object()
    except AttributeError:
        pass
    if not isinstance(value, (ArrayObject, list, tuple)) or len(value) < 4:
        return None
    numbers = [_as_float(item) for item in value[:4]]
    if any(number is None for number in numbers):
        return None
    left, bottom, right, top = (float(number) for number in numbers if number is not None)
    return BoundingBox(left, bottom, right, top)


def _transform_point(matrix: Sequence[float], x: float, y: float) -> tuple[float, float]:
    return (
        matrix[0] * x + matrix[2] * y + matrix[4],
        matrix[1] * x + matrix[3] * y + matrix[5],
    )


def _transform_box(box: BoundingBox, matrix: Sequence[float]) -> BoundingBox:
    points = [
        _transform_point(matrix, x, y)
        for x in (box.left, box.right)
        for y in (box.bottom, box.top)
    ]
    xs = [point[0] for point in points]
    ys = [point[1] for point in points]
    return BoundingBox(min(xs), min(ys), max(xs), max(ys))


def _rotation_matrix(angle: float) -> list[float]:
    radians = math.radians(angle)
    cosine = math.cos(radians)
    sine = math.sin(radians)
    return [cosine, sine, -sine, cosine, 0.0, 0.0]


def _translation_matrix(tx: float, ty: float) -> list[float]:
    return [1.0, 0.0, 0.0, 1.0, tx, ty]


def _object_id(obj: Any) -> str | None:
    reference = getattr(obj, "indirect_reference", None)
    if reference is None:
        return None
    idnum = getattr(reference, "idnum", None)
    generation = getattr(reference, "generation", 0)
    if idnum is None:
        return None
    return f"{idnum} {generation} R"


def _resolve_dict(value: Any) -> DictionaryObject | None:
    try:
        value = value.get_object()
    except AttributeError:
        pass
    return value if isinstance(value, DictionaryObject) else None


def _iter_parent_chain(obj: Any) -> Iterable[DictionaryObject]:
    current = obj
    visited: set[int] = set()
    while isinstance(current, DictionaryObject):
        identity = id(current)
        if identity in visited:
            return
        visited.add(identity)
        yield current
        parent = current.get(PG.PARENT, NullObject())
        try:
            parent = parent.get_object()
        except AttributeError:
            return
        if not isinstance(parent, DictionaryObject):
            return
        current = parent


def _lookup_inherited(obj: Any, key: str) -> tuple[Any, bool, bool]:
    """Return (value, found, malformed) for an inheritable page attribute."""
    for node in _iter_parent_chain(obj):
        if key not in node:
            continue
        raw = node[key]
        try:
            resolved = raw.get_object()
        except AttributeError:
            resolved = raw
        if is_null_or_none(resolved):
            continue
        if key in (PG.MEDIABOX, "/CropBox", "/BleedBox", "/TrimBox", "/ArtBox"):
            box = _parse_box(resolved)
            return box, True, box is None
        return resolved, True, False
    return None, False, False


def _inherited_box(obj: Any, key: str) -> tuple[BoundingBox | None, bool, bool]:
    value, found, malformed = _lookup_inherited(obj, key)
    if isinstance(value, BoundingBox):
        return value, found, malformed
    return None, found, malformed


def _as_sequence(value: Any) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, (str, bytes)):
        return [value]
    if isinstance(value, Mapping):
        return [value]
    try:
        return list(value)
    except TypeError:
        return [value]


def _looks_like_object_selector(value: str) -> bool:
    stripped = value.strip()
    return (
        stripped.startswith(("/", "obj:", "page["))
        or re.fullmatch(r"\d+\s+\d+\s+R", stripped) is not None
    )


def _build_selectors(  # noqa: C901
    sensitive: Any,
    sensitive_text: Any,
    sensitive_objects: Any,
    sensitive_paths: Any,
    predicate: Callable[[CropSafetyItem], bool] | None,
    match: Literal["contains", "exact", "regex"],
    case_sensitive: bool,
) -> tuple[list[_Selector], bool]:
    if match not in ("contains", "exact", "regex"):
        raise ValueError("match must be 'contains', 'exact' or 'regex'")

    text_values: list[str] = []
    object_values: list[str] = []
    path_values: list[str] = []
    any_values: list[str] = []
    predicate_list: list[Callable[[CropSafetyItem], bool]] = []
    generic_text_present = False

    def add_generic(value: Any) -> None:
        nonlocal generic_text_present
        if isinstance(value, bytes):
            value = value.decode("latin-1", "replace")
        if isinstance(value, str):
            value = value.removeprefix("obj:")
            any_values.append(value)
            if not _looks_like_object_selector(value):
                generic_text_present = True
        elif callable(value):
            predicate_list.append(value)
        elif isinstance(value, Mapping):
            add_mapping(value)
        elif isinstance(value, Iterable):
            for entry in value:
                add_generic(entry)

    def add_mapping(value: Mapping[str, Any]) -> None:
        if "text" in value:
            for entry in _as_sequence(value["text"]):
                if isinstance(entry, bytes):
                    entry = entry.decode("latin-1", "replace")
                text_values.append(str(entry))
        if "objects" in value:
            for entry in _as_sequence(value["objects"]):
                object_values.append(str(entry).removeprefix("obj:"))  # noqa: PERF401
        if "paths" in value:
            for entry in _as_sequence(value["paths"]):
                path_values.append(str(entry))  # noqa: PERF401
        if "predicate" in value and callable(value["predicate"]):
            predicate_list.append(value["predicate"])
        if "sensitive" in value:
            add_generic(value["sensitive"])

    add_generic(sensitive)
    for entry in _as_sequence(sensitive_text):
        if isinstance(entry, bytes):
            entry = entry.decode("latin-1", "replace")
        text_values.append(str(entry))
    for entry in _as_sequence(sensitive_objects):
        object_values.append(str(entry).removeprefix("obj:"))  # noqa: PERF401
    for entry in _as_sequence(sensitive_paths):
        path_values.append(str(entry))  # noqa: PERF401
    if predicate is not None:
        predicate_list.append(predicate)

    text_selectors_present = bool(text_values) or generic_text_present

    selectors: list[_Selector] = []
    seen: set[tuple[str, str, str]] = set()
    for value in text_values:
        key = ("text", value, match)
        if key in seen:
            continue
        seen.add(key)
        selectors.append(_Selector(f"text:{value}", value, "text", match, case_sensitive))
    for value in object_values:
        key = ("objects", value, match)
        if key in seen:
            continue
        seen.add(key)
        selectors.append(_Selector(f"object:{value}", value, "objects", match, case_sensitive))
    for value in path_values:
        key = ("paths", value, match)
        if key in seen:
            continue
        seen.add(key)
        selectors.append(_Selector(f"path:{value}", value, "paths", match, case_sensitive))
    for value in any_values:
        key = ("any", value, match)
        if key in seen:
            continue
        seen.add(key)
        selectors.append(_Selector(f"sensitive:{value}", value, "any", match, case_sensitive))
    for index, callback in enumerate(predicate_list):
        selectors.append(_Selector(f"predicate[{index}]", None, "any", match, case_sensitive, callback))
    return selectors, text_selectors_present


class _PageAuditor:
    def __init__(
        self,
        page: Any,
        *,
        selectors: list[_Selector],
        text_selectors_present: bool,
        include_paths: bool,
        max_form_depth: int,
        page_index: int | None,
    ) -> None:
        self.page = page
        self.pdf = getattr(page, "pdf", None)
        self.selectors = selectors
        self.text_selectors_present = text_selectors_present
        self.include_paths = include_paths
        self.max_form_depth = max_form_depth
        self.page_index = page_index
        self.items: list[CropSafetyItem] = []
        self.warnings: list[str] = []
        self._font_cache: dict[tuple[int, str], Font | None] = {}
        self._form_operations: dict[int, list[tuple[Any, bytes]] | None] = {}
        self._form_invocations = 0
        self._form_invocation_limit = get_configuration().xform_maximum_invocations_per_extraction

        self.media_box, media_found, media_malformed = _inherited_box(page, PG.MEDIABOX)
        self.crop_box, _, crop_malformed = _inherited_box(page, "/CropBox")
        self.bleed_box, _, bleed_malformed = _inherited_box(page, "/BleedBox")
        self.trim_box, _, trim_malformed = _inherited_box(page, "/TrimBox")
        self.art_box, _, art_malformed = _inherited_box(page, "/ArtBox")

        if not media_found:
            self.warnings.append("Page has no inherited /MediaBox; page geometry is unknown.")
        elif media_malformed:
            self.warnings.append("Inherited /MediaBox is malformed; page geometry is unknown.")
        if crop_malformed:
            self.warnings.append("Inherited /CropBox is malformed; the visible area is unknown.")
        for name, malformed in (
            ("/BleedBox", bleed_malformed),
            ("/TrimBox", trim_malformed),
            ("/ArtBox", art_malformed),
        ):
            if malformed:
                self.warnings.append(f"Inherited {name} is malformed and was ignored.")

        if self.crop_box is None and not crop_malformed:
            self.crop_box = self.media_box
        if self.bleed_box is None:
            self.bleed_box = self.crop_box
        if self.trim_box is None:
            self.trim_box = self.crop_box
        if self.art_box is None:
            self.art_box = self.crop_box

        self.visible_box: BoundingBox | None = None
        self.visible_empty = False
        if self.media_box is not None and self.crop_box is not None:
            intersection = self.media_box.intersection(self.crop_box)
            if intersection is None:
                self.visible_empty = True
                self.visible_box = BoundingBox(0.0, 0.0, 0.0, 0.0)
                self.warnings.append("The /CropBox and /MediaBox do not overlap; nothing is visible.")
            else:
                self.visible_box = intersection
        elif self.media_box is None:
            self.warnings.append("Cannot determine the visible area without a valid /MediaBox.")
        else:
            self.warnings.append("Cannot determine the visible area without a valid /CropBox.")

        rotation_value, rotation_found, rotation_malformed = _lookup_inherited(page, PG.ROTATE)
        rotation = _as_float(rotation_value) if rotation_found else 0.0
        rotation_known = True
        if rotation is None:
            rotation = 0.0
            rotation_known = False
            self.warnings.append("Inherited /Rotate is malformed; assuming no page rotation.")
        elif rotation_malformed:
            rotation_known = False
            self.warnings.append("Inherited /Rotate is malformed; assuming no page rotation.")
        if abs(rotation % 90.0) > _EPSILON:
            self.warnings.append(
                f"Page rotation {rotation!r} is not a multiple of 90 degrees; display bounds use it as-is."
            )
        self.rotation = float(rotation % 360.0)
        self.display_matrix = self._build_display_matrix() if rotation_known else None

    def _build_display_matrix(self) -> list[float] | None:
        if self.visible_box is None or self.visible_empty:
            return None
        rotation = _rotation_matrix(-self.rotation)
        corners = [
            _transform_point(rotation, x, y)
            for x in (self.visible_box.left, self.visible_box.right)
            for y in (self.visible_box.bottom, self.visible_box.top)
        ]
        min_x = min(point[0] for point in corners)
        min_y = min(point[1] for point in corners)
        return _multiply_matrix(rotation, _translation_matrix(-min_x, -min_y))

    def _display_bounds(self, bounds: BoundingBox | None) -> BoundingBox | None:
        if bounds is None or self.display_matrix is None:
            return None
        return _transform_box(bounds, self.display_matrix)

    def _resources_stack(self) -> list[DictionaryObject]:
        resources = _resolve_dict(_lookup_inherited(self.page, PG.RESOURCES)[0])
        return [resources] if resources is not None else []

    def _lookup_resource(self, stack: Sequence[DictionaryObject], category: str, name: str) -> Any | None:
        for resources in stack:
            category_dict = _resolve_dict(resources.get(category, NullObject()))
            if category_dict is None:
                continue
            if name in category_dict:
                try:
                    return category_dict[name].get_object()
                except AttributeError:
                    return category_dict[name]
            for key, value in category_dict.items():
                if str(key) == name:
                    try:
                        return value.get_object()
                    except AttributeError:
                        return value
        return None

    def _get_font(self, stack: Sequence[DictionaryObject], name: str | None) -> tuple[Font | None, bool]:
        if name is None:
            return None, False
        for resources in stack:
            fonts = _resolve_dict(resources.get(RES.FONT, NullObject()))
            if fonts is None:
                continue
            raw = fonts.get(name)
            if raw is None:
                for key, value in fonts.items():
                    if str(key) == name:
                        raw = value
                        break
            if raw is None:
                continue
            try:
                font_object = raw.get_object()
            except AttributeError:
                font_object = raw
            cache_key = (id(font_object), name)
            if cache_key in self._font_cache:
                font = self._font_cache[cache_key]
                return font, font is not None
            if not isinstance(font_object, DictionaryObject):
                self._font_cache[cache_key] = None
                return None, False
            try:
                font = Font.from_font_resource(font_object)
            except Exception as exc:  # pragma: no cover - malformed fonts
                self.warnings.append(f"Could not read font {name!r}: {exc}")
                font = None
            self._font_cache[cache_key] = font
            return font, font is not None
        return None, False

    def _classify(
        self,
        bounds: BoundingBox | None,
        state: _GraphicsState,
        *,
        text_based: bool = False,
    ) -> CropVisibility:
        if bounds is None or not state.ctm_valid:
            return CropVisibility.UNKNOWN
        if text_based and not state.text.transform_valid:
            return CropVisibility.UNKNOWN
        if not state.clip_valid:
            return CropVisibility.UNKNOWN
        if state.clip_empty:
            return CropVisibility.CLIPPED
        if state.clip is None:
            return CropVisibility.UNKNOWN
        if state.clip.intersection(bounds) is None:
            return CropVisibility.CLIPPED
        if state.clip.contains(bounds):
            return CropVisibility.VISIBLE
        return CropVisibility.PARTIALLY_VISIBLE

    def _append_item(  # noqa: PLR0913
        self,
        *,
        kind: str,
        object_path: str,
        bounds: BoundingBox | None,
        state: _GraphicsState,
        text: str | None = None,
        object_id: str | None = None,
        resource_name: str | None = None,
        resource_path: Sequence[str] = (),
        bounds_exact: bool = False,
        opaque_to_text: bool = False,
        details: str | None = None,
        depth: int = 0,
        force_unknown: bool = False,
    ) -> CropSafetyItem:
        status = (
            CropVisibility.UNKNOWN
            if force_unknown
            else self._classify(bounds, state, text_based=kind == "text")
        )
        item = CropSafetyItem(
            kind=kind,
            object_path=object_path,
            bounds=bounds,
            display_bounds=self._display_bounds(bounds),
            status=status,
            text=text,
            object_id=object_id,
            resource_name=resource_name,
            resource_path=tuple(resource_path),
            bounds_exact=bounds_exact,
            opaque_to_text=opaque_to_text,
            details=details,
            depth=depth,
        )
        self.items.append(item)
        return item

    def _process_operations(  # noqa: C901, PLR0912, PLR0915
        self,
        operations: Sequence[tuple[Any, bytes]],
        stream_path: str,
        state: _GraphicsState,
        resources: Sequence[DictionaryObject],
        resource_path: Sequence[str],
        depth: int,
        ancestor_forms: frozenset[int],
        operation_paths: Sequence[str] | None = None,
    ) -> None:
        state_stack: list[_GraphicsState] = []
        path_points: list[tuple[float, float]] = []
        path_invalid = False

        def add_path_point(x: float, y: float, current_state: _GraphicsState) -> None:
            nonlocal path_invalid
            if not current_state.ctm_valid:
                path_invalid = True
                return
            path_points.append(_transform_point(current_state.ctm, x, y))

        def clear_path() -> None:
            nonlocal path_points, path_invalid
            path_points = []
            path_invalid = False

        def path_bounds() -> BoundingBox | None:
            if path_invalid or not path_points:
                return None
            xs = [point[0] for point in path_points]
            ys = [point[1] for point in path_points]
            return BoundingBox(min(xs), min(ys), max(xs), max(ys))

        for operation_index, (operands, operator) in enumerate(operations):
            operator_text = operator.decode("latin-1", "replace") if isinstance(operator, bytes) else str(operator)
            operation_path = (
                operation_paths[operation_index]
                if operation_paths is not None
                else f"{stream_path}/{operator_text}[{operation_index}]"
            )

            if operator == b"q":
                state_stack.append(state.clone())
            elif operator == b"Q":
                if state_stack:
                    state = state_stack.pop()
                else:
                    self.warnings.append(f"Unbalanced Q at {operation_path}; keeping the current state.")
            elif operator == b"cm":
                matrix = _parse_matrix(operands)
                if matrix is None:
                    state.ctm_valid = False
                    self.warnings.append(f"Malformed cm operands at {operation_path}; transforms are unknown.")
                else:
                    state.ctm = _multiply_matrix(matrix, state.ctm)
            elif operator == b"BT":
                state.text.tm = list(_IDENTITY)
                state.text.tlm = list(_IDENTITY)
                state.text.transform_valid = True
            elif operator == b"ET":
                pass
            elif operator == b"Tf":
                if len(operands) >= 2 and isinstance(operands[0], str):
                    state.text.font_name = str(operands[0])
                    size = _as_float(operands[1])
                    if size is not None:
                        state.text.font_size = size
            elif operator == b"Tz":
                scale = _as_float(operands[0]) if operands else None
                if scale is not None:
                    state.text.char_scale = scale / 100.0
            elif operator == b"Tw":
                spacing = _as_float(operands[0]) if operands else None
                if spacing is not None:
                    state.text.word_spacing = spacing
            elif operator == b"Tc":
                spacing = _as_float(operands[0]) if operands else None
                if spacing is not None:
                    state.text.char_spacing = spacing
            elif operator == b"TL":
                leading = _as_float(operands[0]) if operands else None
                if leading is not None:
                    state.text.leading = leading
            elif operator == b"Ts":
                rise = _as_float(operands[0]) if operands else None
                if rise is not None:
                    state.text.rise = rise
            elif operator == b"Tr":
                mode = _as_float(operands[0]) if operands else None
                if mode is not None:
                    state.text.render_mode = int(mode)
            elif operator == b"Td":
                tx = _as_float(operands[0]) if len(operands) >= 1 else None
                ty = _as_float(operands[1]) if len(operands) >= 2 else None
                if tx is None or ty is None:
                    state.text.transform_valid = False
                    self.warnings.append(f"Malformed Td operands at {operation_path}; text position is unknown.")
                else:
                    state.text.tlm = _multiply_matrix(_translation_matrix(tx, ty), state.text.tlm)
                    state.text.tm = list(state.text.tlm)
            elif operator == b"TD":
                tx = _as_float(operands[0]) if len(operands) >= 1 else None
                ty = _as_float(operands[1]) if len(operands) >= 2 else None
                if tx is None or ty is None:
                    state.text.transform_valid = False
                    self.warnings.append(f"Malformed TD operands at {operation_path}; text position is unknown.")
                else:
                    state.text.leading = -ty
                    state.text.tlm = _multiply_matrix(_translation_matrix(tx, ty), state.text.tlm)
                    state.text.tm = list(state.text.tlm)
            elif operator == b"Tm":
                matrix = _parse_matrix(operands)
                if matrix is None:
                    state.text.transform_valid = False
                    self.warnings.append(f"Malformed Tm operands at {operation_path}; text position is unknown.")
                else:
                    state.text.tm = matrix
                    state.text.tlm = list(matrix)
                    state.text.transform_valid = True
            elif operator == b"T*":
                state.text.tlm = _multiply_matrix(
                    _translation_matrix(0.0, -state.text.leading), state.text.tlm
                )
                state.text.tm = list(state.text.tlm)
            elif operator in (b"Tj", b"TJ", b"'", b'"'):
                if operator == b"'":
                    state.text.tlm = _multiply_matrix(
                        _translation_matrix(0.0, -state.text.leading), state.text.tlm
                    )
                    state.text.tm = list(state.text.tlm)
                    text_operands: Any = operands
                elif operator == b'"':
                    if len(operands) >= 3:
                        word_spacing = _as_float(operands[0])
                        char_spacing = _as_float(operands[1])
                        if word_spacing is not None:
                            state.text.word_spacing = word_spacing
                        if char_spacing is not None:
                            state.text.char_spacing = char_spacing
                    state.text.tlm = _multiply_matrix(
                        _translation_matrix(0.0, -state.text.leading), state.text.tlm
                    )
                    state.text.tm = list(state.text.tlm)
                    text_operands = operands[2:3]
                else:
                    text_operands = operands
                self._handle_text(
                    text_operands,
                    operation_path,
                    state,
                    resources,
                    resource_path,
                    depth,
                )
            elif operator in (b"m", b"l") and len(operands) >= 2:
                x, y = _as_float(operands[0]), _as_float(operands[1])
                if x is None or y is None:
                    path_invalid = True
                else:
                    add_path_point(x, y, state)
            elif operator in (b"c", b"v", b"y"):
                values = [_as_float(value) for value in operands]
                if len(values) < 4 or any(value is None for value in values):
                    path_invalid = True
                else:
                    for index in range(0, len(values) - 1, 2):
                        add_path_point(values[index], values[index + 1], state)  # type: ignore[arg-type]
            elif operator == b"re" and len(operands) >= 4:
                x, y, width, height = (_as_float(value) for value in operands[:4])
                if None in (x, y, width, height):
                    path_invalid = True
                else:
                    assert x is not None
                    assert y is not None
                    assert width is not None
                    assert height is not None
                    for px, py in ((x, y), (x + width, y), (x, y + height), (x + width, y + height)):
                        add_path_point(px, py, state)
            elif operator in (b"W", b"W*"):
                clip_bounds = path_bounds()
                if clip_bounds is None:
                    state.clip_valid = False
                    self.warnings.append(
                        f"Clip path at {operation_path} cannot be bounded; visibility is unknown."
                    )
                elif not state.clip_empty and state.clip_valid:
                    if state.clip is None:
                        state.clip = clip_bounds
                    else:
                        intersection = state.clip.intersection(clip_bounds)
                        if intersection is None:
                            state.clip_empty = True
                        else:
                            state.clip = intersection
            elif operator in (b"S", b"s", b"f", b"F", b"f*", b"B", b"B*", b"b", b"b*", b"n"):
                if operator != b"n" and self.include_paths:
                    bounds = path_bounds()
                    self._append_item(
                        kind="path",
                        object_path=operation_path,
                        bounds=bounds,
                        state=state,
                        resource_path=resource_path,
                        bounds_exact=False,
                        details=(
                            "conservative bounds from path construction points"
                            if bounds is not None
                            else "path shape could not be bounded"
                        ),
                        depth=depth,
                        force_unknown=bounds is None,
                    )
                clear_path()
            elif operator == b"h":
                pass
            elif operator == b"Do":
                self._handle_do(
                    operands,
                    operation_path,
                    state,
                    resources,
                    resource_path,
                    depth,
                    ancestor_forms,
                )
            elif operator == b"INLINE IMAGE":
                bounds = (
                    _transform_box(BoundingBox(0.0, 0.0, 1.0, 1.0), state.ctm)
                    if state.ctm_valid
                    else None
                )
                self._append_item(
                    kind="inline-image",
                    object_path=operation_path,
                    bounds=bounds,
                    state=state,
                    resource_path=resource_path,
                    bounds_exact=True,
                    opaque_to_text=True,
                    details="inline image; pixel content is not inspected (no OCR)",
                    depth=depth,
                )
            elif operator == b"sh":
                self._append_item(
                    kind="shading",
                    object_path=operation_path,
                    bounds=None,
                    state=state,
                    resource_path=resource_path,
                    details="shading bounds cannot be derived statically",
                    depth=depth,
                    force_unknown=True,
                )

    def _handle_text(
        self,
        operands: Any,
        operation_path: str,
        state: _GraphicsState,
        resources: Sequence[DictionaryObject],
        resource_path: Sequence[str],
        depth: int,
    ) -> None:
        text_state = state.text
        font, font_found = self._get_font(resources, text_state.font_name)
        descriptor = font.font_descriptor if font is not None else None
        if descriptor is not None:
            glyph_bbox = descriptor.bbox
            if (
                not isinstance(glyph_bbox, (tuple, list))
                or len(glyph_bbox) != 4
                or any(_as_float(value) is None for value in glyph_bbox)
            ):
                glyph_bbox = _DEFAULT_GLYPH_BBOX
                font_found = False
        else:
            glyph_bbox = _DEFAULT_GLYPH_BBOX
        bx0, by0, bx1, by1 = (float(value) for value in glyph_bbox)

        font_size = text_state.font_size
        char_scale = text_state.char_scale
        glyph_matrix = [
            font_size * char_scale / 1000.0,
            0.0,
            0.0,
            font_size / 1000.0,
            0.0,
            text_state.rise,
        ]
        matrix = _multiply_matrix(_multiply_matrix(glyph_matrix, text_state.tm), state.ctm)

        shown_parts: list[str] = []
        total_bounds: BoundingBox | None = None
        total_text_advance = 0.0
        total_glyph_advance = 0.0
        if font is not None:
            default_width = _as_float(font.character_widths.get("default", 500.0))
            if default_width is None:
                default_width = 500.0
            widths = [width for value in font.character_widths.values() if (width := _as_float(value)) is not None]
            fallback_width = max([default_width, *[width for width in widths if width > 0], 0.0])
        else:
            default_width = 500.0
            fallback_width = 500.0

        values: Iterable[Any]
        if isinstance(operands, (ArrayObject, list, tuple)):
            if len(operands) == 1 and isinstance(operands[0], (ArrayObject, list, tuple)):
                values = operands[0]
            else:
                values = operands
        else:
            values = [operands]

        for value in values:
            number = _as_float(value) if _is_number(value) else None
            if number is not None:
                total_text_advance -= number / 1000.0 * font_size * char_scale
                if abs(font_size * char_scale) > _EPSILON:
                    total_glyph_advance -= number
                continue
            if not isinstance(value, (str, bytes)) or isinstance(value, NameObject):
                continue
            if isinstance(value, bytes):
                shown = value.decode("latin-1", "replace")
            else:
                shown = value
            if not shown:
                continue
            shown_parts.append(shown)
            for char in shown:
                width = fallback_width
                if font is not None and char in font.character_widths:
                    width = _as_float(font.character_widths[char])
                    width = fallback_width if width is None else width
                bbox = BoundingBox(total_glyph_advance + bx0, by0, total_glyph_advance + bx1, by1)
                transformed = _transform_box(bbox, matrix)
                total_bounds = transformed if total_bounds is None else total_bounds.union(transformed)

                step_text = width / 1000.0 * font_size * char_scale
                if char == " ":
                    step_text += text_state.word_spacing * char_scale
                step_text += text_state.char_spacing * char_scale
                total_text_advance += step_text

                total_glyph_advance += width
                if abs(font_size * char_scale) > _EPSILON:
                    total_glyph_advance += (
                        (text_state.char_spacing + (text_state.word_spacing if char == " " else 0.0))
                        * 1000.0
                        / (font_size * char_scale)
                    )

        displayed_text = "".join(shown_parts)
        if not displayed_text:
            return

        text_state.tm = _multiply_matrix(
            _translation_matrix(total_text_advance, 0.0), text_state.tm
        )

        details: list[str] = []
        if not font_found:
            details.append("font metrics unavailable; glyph bounds use conservative defaults")
        if text_state.render_mode == 3:
            details.append("text rendering mode 3; the text is still extractable from the file")
        if abs(text_state.char_scale) < _EPSILON:
            details.append("zero horizontal text scale; bounds are degenerated")

        self._append_item(
            kind="text",
            object_path=operation_path,
            bounds=total_bounds,
            state=state,
            text=displayed_text,
            resource_path=resource_path,
            bounds_exact=False,
            details="; ".join(details) if details else None,
            depth=depth,
            force_unknown=not font_found,
        )

    def _handle_do(
        self,
        operands: Any,
        operation_path: str,
        state: _GraphicsState,
        resources: Sequence[DictionaryObject],
        resource_path: Sequence[str],
        depth: int,
        ancestor_forms: frozenset[int],
    ) -> None:
        if not operands:
            return
        name = str(operands[0])
        if not name.startswith("/"):
            name = f"/{name}"
        xobject = self._lookup_resource(resources, RES.XOBJECT, name)
        object_path = f"{operation_path}/XObject[{name.lstrip('/')}]"
        if not isinstance(xobject, StreamObject):
            self._append_item(
                kind="unknown",
                object_path=object_path,
                bounds=None,
                state=state,
                resource_name=name,
                resource_path=(*resource_path, name),
                details=f"XObject {name!r} is missing or is not a stream",
                depth=depth,
                force_unknown=True,
            )
            return

        subtype = str(xobject.get("/Subtype", ""))
        object_id = _object_id(xobject)
        if subtype == "/Image":
            bounds = (
                _transform_box(BoundingBox(0.0, 0.0, 1.0, 1.0), state.ctm)
                if state.ctm_valid
                else None
            )
            self._append_item(
                kind="image",
                object_path=object_path,
                bounds=bounds,
                state=state,
                object_id=object_id,
                resource_name=name,
                resource_path=(*resource_path, name),
                bounds_exact=True,
                opaque_to_text=True,
                details="image XObject; pixel content is not inspected (no OCR)",
                depth=depth,
            )
            return

        if subtype != "/Form":
            self._append_item(
                kind="unknown",
                object_path=object_path,
                bounds=None,
                state=state,
                object_id=object_id,
                resource_name=name,
                resource_path=(*resource_path, name),
                details=f"unsupported XObject subtype {subtype!r}",
                depth=depth,
                force_unknown=True,
            )
            return

        form_bbox = _parse_box(xobject.get("/BBox", NullObject()))
        matrix_value = xobject.get("/Matrix", NullObject())
        form_matrix = _parse_matrix(matrix_value)
        matrix_missing = is_null_or_none(matrix_value)
        matrix_valid = matrix_missing or form_matrix is not None
        if not matrix_valid:
            self.warnings.append(f"Malformed /Matrix on form {name!r}; nested transforms are unknown.")
        if form_matrix is None:
            form_matrix = list(_IDENTITY)
        child_ctm_valid = state.ctm_valid and matrix_valid
        child_ctm = _multiply_matrix(form_matrix, state.ctm) if child_ctm_valid else list(state.ctm)

        form_bounds = (
            _transform_box(form_bbox, child_ctm)
            if form_bbox is not None and child_ctm_valid
            else None
        )
        form_item = self._append_item(
            kind="form",
            object_path=object_path,
            bounds=form_bounds,
            state=state,
            object_id=object_id,
            resource_name=name,
            resource_path=(*resource_path, name),
            bounds_exact=True,
            details=None if form_bbox is not None else "form has no valid /BBox; its visible extent is unknown",
            depth=depth,
            force_unknown=form_bbox is None,
        )
        if form_bbox is None:
            form_item.opaque_to_text = True

        child_state = state.clone()
        child_state.ctm = child_ctm
        child_state.ctm_valid = child_ctm_valid
        if form_bbox is None or form_bounds is None:
            child_state.clip_valid = False
        elif not child_state.clip_empty and child_state.clip_valid:
            if child_state.clip is None:
                child_state.clip = form_bounds
            else:
                intersection = child_state.clip.intersection(form_bounds)
                if intersection is None:
                    child_state.clip_empty = True
                else:
                    child_state.clip = intersection

        form_identity = id(xobject)
        child_resource_path = (*resource_path, name)
        if form_identity in ancestor_forms:
            self.warnings.append(f"Cyclic form XObject reference at {object_path}; nested content was not audited.")
            self._append_item(
                kind="unknown",
                object_path=f"{object_path}/Contents",
                bounds=form_bounds,
                state=child_state,
                resource_name=name,
                resource_path=child_resource_path,
                details="cyclic form reference",
                depth=depth + 1,
                force_unknown=True,
            )
            return
        if depth >= self.max_form_depth:
            self.warnings.append(f"Form nesting depth limit reached at {object_path}.")
            self._append_item(
                kind="unknown",
                object_path=f"{object_path}/Contents",
                bounds=form_bounds,
                state=child_state,
                resource_name=name,
                resource_path=child_resource_path,
                details="form nesting depth limit reached",
                depth=depth + 1,
                force_unknown=True,
            )
            return
        self._form_invocations += 1
        if self._form_invocations > self._form_invocation_limit:
            self.warnings.append("Form invocation limit reached; remaining form content was not audited.")
            self._append_item(
                kind="unknown",
                object_path=f"{object_path}/Contents",
                bounds=form_bounds,
                state=child_state,
                resource_name=name,
                resource_path=child_resource_path,
                details="form invocation limit reached",
                depth=depth + 1,
                force_unknown=True,
            )
            return

        form_resources = _resolve_dict(xobject.get("/Resources", NullObject()))
        child_resources = ([form_resources] if form_resources is not None else []) + list(resources)
        form_cache_key = id(xobject)
        if form_cache_key not in self._form_operations:
            try:
                self._form_operations[form_cache_key] = ContentStream(xobject, self.pdf).operations
            except Exception as exc:
                self.warnings.append(f"Could not parse form {name!r}: {exc}")
                self._form_operations[form_cache_key] = None
        operations = self._form_operations[form_cache_key]
        if operations is None:
            self._append_item(
                kind="unknown",
                object_path=f"{object_path}/Contents",
                bounds=form_bounds,
                state=child_state,
                resource_name=name,
                resource_path=child_resource_path,
                details="form content stream could not be parsed",
                depth=depth + 1,
                force_unknown=True,
            )
            return

        self._process_operations(
            operations,
            f"{object_path}/Contents",
            child_state,
            child_resources,
            child_resource_path,
            depth + 1,
            ancestor_forms | {form_identity},
        )

    def run(self) -> CropSafetyReport:
        page_resources = self._resources_stack()
        initial_state = _GraphicsState(
            clip=self.visible_box if not self.visible_empty else BoundingBox(0.0, 0.0, 0.0, 0.0),
            clip_valid=self.visible_box is not None,
            clip_empty=self.visible_empty,
        )
        raw_contents = self.page.get(PG.CONTENTS, NullObject())
        try:
            raw_contents = raw_contents.get_object()
        except AttributeError:
            raw_contents = None

        if isinstance(raw_contents, ArrayObject):
            streams: list[Any] = list(raw_contents)
        elif isinstance(raw_contents, StreamObject):
            streams = [raw_contents]
        elif is_null_or_none(raw_contents):
            streams = []
        else:
            streams = []
            self.warnings.append("Page /Contents is not a stream or an array of streams.")

        base_path = f"page[{self.page_index}]" if self.page_index is not None else "page"
        combined_operations: list[tuple[Any, bytes]] = []
        combined_paths: list[str] = []
        for index, stream in enumerate(streams):
            if is_null_or_none(stream):
                continue
            try:
                stream_object = stream.get_object()
            except AttributeError:
                stream_object = stream
            if not isinstance(stream_object, StreamObject):
                self.warnings.append(f"Page content stream {index} is not a stream.")
                self._append_item(
                    kind="unknown",
                    object_path=f"{base_path}/Contents[{index}]",
                    bounds=None,
                    state=initial_state,
                    details="content stream entry is not a stream",
                    force_unknown=True,
                )
                continue
            stream_path = f"{base_path}/Contents[{index}]"
            try:
                operations = ContentStream(stream_object, self.pdf).operations
            except Exception as exc:
                self.warnings.append(f"Could not parse {stream_path}: {exc}")
                self._append_item(
                    kind="unknown",
                    object_path=stream_path,
                    bounds=None,
                    state=initial_state,
                    details=f"content stream could not be parsed: {exc}",
                    force_unknown=True,
                )
                continue
            for operation_index, (operands, operator) in enumerate(operations):
                operator_text = (
                    operator.decode("latin-1", "replace") if isinstance(operator, bytes) else str(operator)
                )
                combined_operations.append((operands, operator))
                combined_paths.append(f"{stream_path}/{operator_text}[{operation_index}]")

        if combined_operations:
            self._process_operations(
                combined_operations,
                f"{base_path}/Contents",
                initial_state,
                page_resources,
                (),
                0,
                frozenset(),
                combined_paths,
            )

        self._finalize_items()
        labels = [selector.label for selector in self.selectors]
        matched_labels = [selector.label for selector in self.selectors if selector.matched]
        unmatched = [label for label in labels if label not in matched_labels]
        return CropSafetyReport(
            items=self.items,
            page_index=self.page_index,
            media_box=self.media_box,
            crop_box=self.crop_box,
            bleed_box=self.bleed_box,
            trim_box=self.trim_box,
            art_box=self.art_box,
            visible_box=self.visible_box,
            visible_empty=self.visible_empty,
            rotation=self.rotation,
            warnings=self.warnings,
            selectors=labels,
            matched_selectors=matched_labels,
            unmatched_sensitive=unmatched,
            text_selectors_present=self.text_selectors_present,
        )

    def _finalize_items(self) -> None:
        for item in self.items:
            item.sensitive = False
            for selector in self.selectors:
                if selector.matches(item):
                    item.sensitive = True
            if item.sensitive:
                if item.status in (CropVisibility.VISIBLE, CropVisibility.PARTIALLY_VISIBLE):
                    item.release_blocked_reason = "sensitive content may be visible inside the visible page area"
                elif item.status == CropVisibility.CLIPPED:
                    item.release_blocked_reason = (
                        "sensitive content is outside the visible area but remains in the file; "
                        "cropping is not deletion"
                    )
                else:
                    item.release_blocked_reason = (
                        "sensitive content geometry is unknown; it must be treated as possibly visible"
                    )
            elif item.is_unknown:
                item.release_blocked_reason = (
                    "content shape or transform could not be computed; treat it as potentially sensitive"
                )
            elif item.opaque_to_text and self.text_selectors_present:
                item.release_blocked_reason = (
                    "image content was not inspected (no OCR); text-sensitive content cannot be ruled out"
                )


def verify_page_crop_safety(
    page: Any,
    sensitive: Any = None,
    *,
    sensitive_text: Any = None,
    sensitive_objects: Any = None,
    sensitive_paths: Any = None,
    predicate: Callable[[CropSafetyItem], bool] | None = None,
    check_all: bool = False,
    match: Literal["contains", "exact", "regex"] = "contains",
    case_sensitive: bool = True,
    include_paths: bool = False,
    max_form_depth: int = 64,
    page_index: int | None = None,
) -> CropSafetyReport:
    """Statically audit one page for retained content and crop visibility.

    Args:
        page: The page to inspect.
        sensitive: Text substrings, object names such as "/Fm0", object paths,
            a mapping with text/objects/paths/predicate keys, or a callable
            receiving a CropSafetyItem.
        sensitive_text: Text selectors (substring by default).
        sensitive_objects: Resource names, object ids or object path selectors.
        sensitive_paths: Object path selectors.
        predicate: Optional callable receiving each audited item.
        check_all: Mark every audited item as sensitive.
        match: "contains", "exact" or "regex".
        case_sensitive: Whether string matching is case-sensitive.
        include_paths: Also emit vector path paint operations as items.
        max_form_depth: Maximum nested form XObject depth.
        page_index: Optional page number used in object paths and the report.

    Returns:
        A CropSafetyReport. Visible and clipped sensitive items both make the
        document unsafe for external release because cropping does not remove
        anything from the file.
    """
    if not hasattr(page, "get"):
        raise TypeError("page must be a PageObject-like dictionary")
    selectors, text_selectors_present = _build_selectors(
        sensitive, sensitive_text, sensitive_objects, sensitive_paths, predicate, match, case_sensitive
    )
    if check_all:
        selectors.append(_Selector("check_all", None, "any", match, case_sensitive, lambda _item: True))
    auditor = _PageAuditor(
        page,
        selectors=selectors,
        text_selectors_present=text_selectors_present,
        include_paths=include_paths,
        max_form_depth=max_form_depth,
        page_index=page_index,
    )
    return auditor.run()


def verify_crop_safety(
    target: Any,
    sensitive: Any = None,
    **kwargs: Any,
) -> CropSafetyReport | DocumentCropSafetyReport:
    """Audit a page or every page of a document.

    For a PageObject a CropSafetyReport is returned. For a reader/writer a
    DocumentCropSafetyReport is returned. Keyword arguments are forwarded to
    verify_page_crop_safety.
    """
    if hasattr(target, "get_contents") and not hasattr(target, "pages"):
        return verify_page_crop_safety(target, sensitive, **kwargs)
    if not hasattr(target, "pages"):
        raise TypeError("target must be a PageObject, PdfReader or PdfWriter")

    reports: list[CropSafetyReport] = []
    all_labels: list[str] = []
    matched_labels: set[str] = set()
    for index, page in enumerate(target.pages):
        report = verify_page_crop_safety(page, sensitive, page_index=index, **kwargs)
        reports.append(report)
        for label in report.selectors:
            if label not in all_labels:
                all_labels.append(label)
        matched_labels.update(report.matched_selectors)
    return DocumentCropSafetyReport(
        pages=reports,
        unmatched_sensitive=[label for label in all_labels if label not in matched_labels],
    )


def audit_crop(target: Any, sensitive: Any = None, **kwargs: Any) -> CropSafetyReport | DocumentCropSafetyReport:
    """Alias for verify_crop_safety."""
    return verify_crop_safety(target, sensitive, **kwargs)


def audit_page_crop(page: Any, sensitive: Any = None, **kwargs: Any) -> CropSafetyReport:
    """Alias for verify_page_crop_safety."""
    return verify_page_crop_safety(page, sensitive, **kwargs)
