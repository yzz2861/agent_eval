from __future__ import annotations

import io
from dataclasses import dataclass
from dataclasses import field as dataclass_field
from enum import Enum
from typing import TYPE_CHECKING, Any, BinaryIO

from dissect.cstruct.types.base import EOF, BaseArray, _is_buffer_type
from dissect.cstruct.types.char import CharArray
from dissect.cstruct.types.enum import EnumMetaType
from dissect.cstruct.types.structure import StructureMetaType, UnionMetaType
from dissect.cstruct.types.wchar import WcharArray
from dissect.cstruct.util import normalize_endianness

if TYPE_CHECKING:
    from collections.abc import Iterator, Sequence

    from typing_extensions import Self

    from dissect.cstruct.types.base import BaseType


class EvidenceStatus(str, Enum):
    """The amount of evidence a parsed element has.

    ``COMPLETE`` elements were read in full. ``UNKNOWN`` elements have some or all of their bytes
    missing, but their position (or their dependency on the missing tail) is known. ``UNDEFINED``
    elements are wholly outside of the available data and can no longer be verified.
    """

    COMPLETE = "complete"
    UNKNOWN = "unknown"
    UNDEFINED = "undefined"

    # Common aliases, kept for readability in callers that think in terms of a parse state.
    DONE = "complete"  # noqa: PIE796
    PARTIAL = "unknown"  # noqa: PIE796
    MISSING = "undefined"  # noqa: PIE796
    complete = "complete"  # noqa: PIE796
    unknown = "unknown"  # noqa: PIE796
    undefined = "undefined"  # noqa: PIE796

    def __str__(self) -> str:
        return self.value


_MISSING = object()


@dataclass(eq=False, repr=False)
class EvidenceElement:
    """A field, array element or other value in an :class:`ReadEvidence` result."""

    name: str | None
    path: str
    kind: str
    type_name: str | None
    offset: int | None
    size: int | None
    status: EvidenceStatus
    value: Any = _MISSING
    data: bytes | None = None
    available: int = 0
    expected_size: int | None = None
    reason: str | None = None
    index: int | None = None
    bits: int | None = None
    count: int | None = None
    children: list[EvidenceElement] = dataclass_field(default_factory=list)

    @property
    def type(self) -> str | None:
        """The name of the cstruct type of this element."""
        return self.type_name

    @property
    def state(self) -> EvidenceStatus:
        """Alias for :attr:`status`."""
        return self.status

    @property
    def status_name(self) -> str:
        """The status as a plain string."""
        return self.status.value

    @property
    def complete(self) -> bool:
        """Whether this element was read in full."""
        return self.status is EvidenceStatus.COMPLETE

    completed = complete

    @property
    def is_complete(self) -> bool:
        """Alias for :attr:`complete`."""
        return self.complete

    @property
    def unknown(self) -> bool:
        """Whether this element depends on missing tail data."""
        return self.status is EvidenceStatus.UNKNOWN

    is_unknown = unknown

    @property
    def undefined(self) -> bool:
        """Whether this element is wholly outside of the available data."""
        return self.status is EvidenceStatus.UNDEFINED

    is_undefined = undefined

    @property
    def start(self) -> int | None:
        """The absolute start offset of this element."""
        return self.offset

    @property
    def end(self) -> int | None:
        """The absolute end offset of this element, if its size is known."""
        if self.offset is None or self.size is None:
            return None
        return self.offset + self.size

    @property
    def values(self) -> Any:
        """The parsed value, or the incomplete prefix value, of this element."""
        return None if self.value is _MISSING else self.value

    @property
    def length(self) -> int | None:
        """Alias for :attr:`size`."""
        return self.size

    @property
    def raw(self) -> bytes | None:
        """The bytes that are present for this element."""
        return self.data

    @property
    def partial(self) -> bool:
        """Whether some bytes of this element are present but the element is not complete."""
        return self.status is not EvidenceStatus.COMPLETE and self.available > 0

    def __bool__(self) -> bool:
        return self.complete

    def __repr__(self) -> str:
        location = "?" if self.offset is None else hex(self.offset)
        return f"<EvidenceElement {self.path} {self.status.value} @ {location}>"

    def __getitem__(self, key: str) -> Any:
        return getattr(self, key)

    def as_dict(self) -> dict[str, Any]:
        """Return a plain dictionary representation of this element."""
        return {
            "name": self.name,
            "path": self.path,
            "kind": self.kind,
            "type": self.type_name,
            "offset": self.offset,
            "size": self.size,
            "available": self.available,
            "expected_size": self.expected_size,
            "status": self.status.value,
            "value": None if self.value is _MISSING else self.value,
            "reason": self.reason,
            "index": self.index,
            "bits": self.bits,
            "count": self.count,
            "children": [child.as_dict() for child in self.children],
        }


class LastVerifiedPosition(int):
    """The end offset of the last verifiable element.

    This is an :class:`int` so it can be used directly as a position, while also exposing the
    element that was verified last.
    """

    element: EvidenceElement | None

    def __new__(cls, value: int, element: EvidenceElement | None = None) -> Self:
        obj = super().__new__(cls, value)
        obj.element = element
        return obj

    @property
    def offset(self) -> int:
        return self.element.offset if self.element is not None and self.element.offset is not None else int(self)

    @property
    def value(self) -> Any:
        return None if self.element is None else self.element.values

    @property
    def name(self) -> str | None:
        return None if self.element is None else self.element.name

    @property
    def path(self) -> str | None:
        return None if self.element is None else self.element.path


@dataclass(eq=False, repr=False)
class ReadEvidence:
    """The result of an evidence read.

    The result contains the same value a regular parse would have produced for the complete prefix,
    plus an ordered description of every field and array element. Surface elements are the top-level
    fields, with array fields expanded into their elements.
    """

    type: type[BaseType]
    value: Any
    data: bytes
    offset: int
    fields: list[EvidenceElement]
    elements: list[EvidenceElement]
    nodes: list[EvidenceElement]
    status: EvidenceStatus
    endian: str
    reason: str | None = None

    @property
    def state(self) -> EvidenceStatus:
        """Alias for :attr:`status`."""
        return self.status

    @property
    def status_name(self) -> str:
        """The status as a plain string."""
        return self.status.value

    @property
    def complete(self) -> bool:
        """Whether all surface elements were read in full."""
        return self.status is EvidenceStatus.COMPLETE

    @property
    def is_complete(self) -> bool:
        """Alias for :attr:`complete`."""
        return self.complete

    @property
    def truncated(self) -> bool:
        """Whether any part of the value could not be verified."""
        return not self.complete

    @property
    def completed(self) -> list[EvidenceElement]:
        """Surface elements that were read in full."""
        return [element for element in self.elements if element.complete]

    @property
    def unknown(self) -> list[EvidenceElement]:
        """Surface elements that depend on the missing tail and are currently unknown."""
        return [element for element in self.elements if element.unknown]

    @property
    def undefined(self) -> list[EvidenceElement]:
        """Surface elements that are wholly outside of the available data."""
        return [element for element in self.elements if element.undefined]

    @property
    def completed_elements(self) -> list[EvidenceElement]:
        """Alias for :attr:`completed`."""
        return self.completed

    @property
    def complete_elements(self) -> list[EvidenceElement]:
        """Alias for :attr:`completed`."""
        return self.completed

    @property
    def done(self) -> list[EvidenceElement]:
        """Alias for :attr:`completed`."""
        return self.completed

    @property
    def completed_values(self) -> dict[str, Any]:
        """A mapping of element paths to the values that were read in full."""
        return {element.path: element.values for element in self.completed}

    @property
    def completed_names(self) -> list[str]:
        """The paths of all surface elements that were read in full."""
        return [element.path for element in self.completed]

    @property
    def unknown_elements(self) -> list[EvidenceElement]:
        """Alias for :attr:`unknown`."""
        return self.unknown

    @property
    def pending(self) -> list[EvidenceElement]:
        """Alias for :attr:`unknown`."""
        return self.unknown

    @property
    def unknown_paths(self) -> list[str]:
        """The paths of all surface elements that depend on the missing tail."""
        return [element.path for element in self.unknown]

    @property
    def undefined_tail(self) -> list[EvidenceElement]:
        """Alias for :attr:`undefined`: the definitively undefined tail."""
        return self.undefined

    @property
    def undefined_elements(self) -> list[EvidenceElement]:
        """Alias for :attr:`undefined`."""
        return self.undefined

    @property
    def missing(self) -> list[EvidenceElement]:
        """Alias for :attr:`undefined`."""
        return self.undefined

    @property
    def undefined_paths(self) -> list[str]:
        """The paths of all surface elements in the definitively undefined tail."""
        return [element.path for element in self.undefined]

    @property
    def unverified(self) -> list[EvidenceElement]:
        """All surface elements that were not read in full."""
        return [*self.unknown, *self.undefined]

    @property
    def last_verified_element(self) -> EvidenceElement | None:
        """The last surface element that was read in full."""
        completed = self.completed
        return completed[-1] if completed else None

    @property
    def last_verified(self) -> LastVerifiedPosition:
        """The absolute end offset of the last verifiable value."""
        element = self.last_verified_element
        end = element.end if element is not None and element.end is not None else self.offset
        return LastVerifiedPosition(end, element)

    @property
    def last_verified_offset(self) -> int:
        """The absolute end offset of the last verifiable value, as an ``int``."""
        return int(self.last_verified)

    @property
    def last_verified_position(self) -> int:
        """Alias for :attr:`last_verified_offset`."""
        return self.last_verified_offset

    @property
    def last_verifiable(self) -> int:
        """Alias for :attr:`last_verified_offset`."""
        return self.last_verified_offset

    @property
    def last_verifiable_offset(self) -> int:
        """Alias for :attr:`last_verified_offset`."""
        return self.last_verified_offset

    @property
    def last_valid_offset(self) -> int:
        """Alias for :attr:`last_verified_offset`."""
        return self.last_verified_offset

    @property
    def verifiable_end(self) -> int:
        """Alias for :attr:`last_verified_offset`."""
        return self.last_verified_offset

    @property
    def last_verified_value(self) -> EvidenceElement | None:
        """Alias for :attr:`last_verified_element`."""
        return self.last_verified_element

    @property
    def last_complete(self) -> EvidenceElement | None:
        """Alias for :attr:`last_verified_element`."""
        return self.last_verified_element

    @property
    def last_verified_value_position(self) -> int:
        """Alias for :attr:`last_verified_offset`."""
        return self.last_verified_offset

    @property
    def evidence(self) -> list[EvidenceElement]:
        """All surface elements, in parse order."""
        return self.elements

    @property
    def last_verified_start(self) -> int | None:
        """The absolute start offset of the last verifiable value, if any."""
        element = self.last_verified_element
        return None if element is None else element.offset

    @property
    def verified_size(self) -> int:
        """The number of bytes covered by verified values."""
        return self.last_verified_offset - self.offset

    @property
    def size(self) -> int:
        """The number of bytes supplied to the evidence read."""
        return len(self.data)

    @property
    def end(self) -> int:
        """The absolute end offset of the supplied data."""
        return self.offset + len(self.data)

    @property
    def values(self) -> dict[str, Any]:
        """The values of top-level fields that have at least a partial value."""
        return {
            element.name: element.values
            for element in self.fields
            if element.name is not None and element.value is not _MISSING
        }

    @property
    def field_values(self) -> dict[str, Any]:
        """Alias for :attr:`values`."""
        return self.values

    @property
    def statuses(self) -> dict[str, str]:
        """A mapping of element paths to their status name."""
        return {element.path: element.status.value for element in self.nodes}

    @property
    def tail(self) -> list[EvidenceElement]:
        """The definitively undefined tail elements."""
        return self.undefined_tail

    @property
    def tail_bytes(self) -> bytes:
        """The unverified bytes after the last verifiable value."""
        return self.data[max(0, self.last_verified_offset - self.offset) :]

    @property
    def remaining(self) -> bytes:
        """Alias for :attr:`tail_bytes`."""
        return self.tail_bytes

    @property
    def undefined_ranges(self) -> list[tuple[int, int]]:
        """Absolute ranges of the definitively undefined tail, merged where contiguous."""
        ranges = sorted(
            (element.start, element.end)
            for element in self.undefined
            if element.start is not None and element.end is not None
        )
        merged: list[tuple[int, int]] = []
        for start, end in ranges:
            if merged and start <= merged[-1][1]:
                merged[-1] = (merged[-1][0], max(merged[-1][1], end))
            else:
                merged.append((start, end))
        return merged

    @property
    def __evidence__(self) -> ReadEvidence:
        return self

    def __len__(self) -> int:
        return len(self.elements)

    def __repr__(self) -> str:
        return (
            f"<ReadEvidence {self.type.__name__} {self.status.value} "
            f"last_verified={self.last_verified_offset} "
            f"complete={len(self.completed)} unknown={len(self.unknown)} undefined={len(self.undefined)}>"
        )

    def __iter__(self) -> Iterator[EvidenceElement]:
        return iter(self.elements)

    def __getitem__(self, key: int | str) -> Any:
        if isinstance(key, int):
            return self.elements[key]

        if key in ("complete", "completed", "done"):
            return self.completed
        if key in ("unknown", "pending"):
            return self.unknown
        if key in ("undefined", "missing", "tail", "undefined_tail"):
            return self.undefined
        if key in ("last_verified", "last_verified_offset", "last_verified_position"):
            return self.last_verified_offset

        for element in self.nodes:
            if element.path == key or element.name == key:
                return element

        if key in self.values:
            return self.values[key]

        raise KeyError(key)

    def __getattr__(self, name: str) -> Any:
        value = self.__dict__.get("value")
        if value is not None and hasattr(value, name):
            return getattr(value, name)
        raise AttributeError(name)

    def as_dict(self) -> dict[str, Any]:
        """Return a plain dictionary representation of this result."""
        return {
            "type": self.type.__name__,
            "offset": self.offset,
            "size": self.size,
            "end": self.end,
            "status": self.status.value,
            "last_verified": self.last_verified_offset,
            "elements": [element.as_dict() for element in self.elements],
        }


def _static_size(type_: type[BaseType]) -> int | None:
    size = getattr(type_, "__size__", None)
    return size if isinstance(size, int) else None


def _type_name(type_: type[BaseType]) -> str | None:
    return getattr(type_, "__name__", None)


class _EvidenceReader:
    def __init__(self, type_: type[BaseType], data: bytes, offset: int, endian: str):
        self.type = type_
        self.data = data
        self.base = offset
        self.endian = endian
        self.limit = len(data)

    def parse(self) -> ReadEvidence:
        root, _, _ = self._parse_type(
            self.type,
            0,
            {},
            name=self.type.__name__,
            path=self.type.__name__,
            kind="root",
        )

        if isinstance(self.type, StructureMetaType):
            fields = root.children
            elements = self._surface_elements(fields)
        elif issubclass(self.type, BaseArray):
            fields = []
            elements = root.children or [root]
        else:
            fields = []
            elements = [root]

        nodes = list(self._iter_nodes(root))
        if root.kind == "root":
            nodes = [node for node in nodes if node is not root]

        if any(element.unknown for element in elements):
            status = EvidenceStatus.UNKNOWN
        elif any(element.undefined for element in elements):
            status = (
                EvidenceStatus.UNKNOWN
                if any(element.complete for element in elements) or root.unknown
                else EvidenceStatus.UNDEFINED
            )
        else:
            status = root.status

        reason = root.reason
        if reason is None and status is not EvidenceStatus.COMPLETE:
            reason = next(
                (
                    element.reason
                    for element in elements
                    if element.status is not EvidenceStatus.COMPLETE and element.reason
                ),
                None,
            )

        return ReadEvidence(
            type=self.type,
            value=root.values,
            data=self.data,
            offset=self.base,
            fields=fields,
            elements=elements,
            nodes=nodes,
            status=status,
            endian=self.endian,
            reason=reason,
        )

    def _surface_elements(self, fields: Sequence[EvidenceElement]) -> list[EvidenceElement]:
        """Return fields with array fields expanded into their top-level elements."""
        elements = []
        for element in fields:
            if element.kind == "field" and element.children and _is_expanded_array(element):
                elements.extend(child for child in element.children if child.kind != "terminator")
            else:
                elements.append(element)
        return elements

    def _iter_nodes(self, node: EvidenceElement) -> Iterator[EvidenceElement]:
        yield node
        for child in node.children:
            yield from self._iter_nodes(child)

    def _parse_type(
        self,
        type_: type[BaseType],
        pos: int,
        context: dict[str, Any],
        *,
        name: str | None,
        path: str,
        kind: str,
        index: int | None = None,
        bits: int | None = None,
    ) -> tuple[EvidenceElement, int | None, Any]:
        if isinstance(type_, StructureMetaType):
            if isinstance(type_, UnionMetaType):
                return self._parse_union(type_, pos, context, name=name, path=path, kind=kind, index=index)
            return self._parse_structure(type_, pos, context, name=name, path=path, kind=kind, index=index)

        if issubclass(type_, BaseArray):
            return self._parse_array(type_, pos, context, name=name, path=path, kind=kind, index=index)

        return self._parse_leaf(type_, pos, context, name=name, path=path, kind=kind, index=index, bits=bits)

    def _parse_leaf(
        self,
        type_: type[BaseType],
        pos: int,
        context: dict[str, Any],
        *,
        name: str | None,
        path: str,
        kind: str,
        index: int | None = None,
        bits: int | None = None,
    ) -> tuple[EvidenceElement, int | None, Any]:
        expected = _static_size(type_)
        available = max(0, min(self.limit - pos, expected if expected is not None else self.limit - pos))

        if pos >= self.limit and expected != 0:
            node = EvidenceElement(
                name=name,
                path=path,
                kind=kind,
                type_name=_type_name(type_),
                offset=self.base + pos,
                size=expected,
                status=EvidenceStatus.UNDEFINED,
                available=0,
                expected_size=expected,
                reason="element starts outside of the available data",
                index=index,
                bits=bits,
            )
            return node, pos + expected if expected is not None else None, _MISSING

        buf = io.BytesIO(self.data[pos:])
        try:
            value = type_._read(buf, context=context, endian=self.endian)
        except EOFError as e:
            partial_value = self.data[pos : pos + available] if issubclass(type_, CharArray) else _MISSING
            node = EvidenceElement(
                name=name,
                path=path,
                kind=kind,
                type_name=_type_name(type_),
                offset=self.base + pos,
                size=expected,
                status=EvidenceStatus.UNKNOWN,
                value=partial_value,
                data=self.data[pos : pos + available],
                available=available,
                expected_size=expected,
                reason=str(e),
                index=index,
                bits=bits,
            )
            return node, pos + expected if expected is not None else None, _MISSING
        except Exception as e:
            partial_value = self.data[pos : pos + available] if issubclass(type_, CharArray) else _MISSING
            node = EvidenceElement(
                name=name,
                path=path,
                kind=kind,
                type_name=_type_name(type_),
                offset=self.base + pos,
                size=expected,
                status=EvidenceStatus.UNKNOWN,
                value=partial_value,
                data=self.data[pos : pos + available],
                available=available,
                expected_size=expected,
                reason=str(e),
                index=index,
                bits=bits,
            )
            return node, pos + expected if expected is not None else None, _MISSING

        consumed = buf.tell()
        node = EvidenceElement(
            name=name,
            path=path,
            kind=kind,
            type_name=_type_name(type_),
            offset=self.base + pos,
            size=consumed,
            status=EvidenceStatus.COMPLETE,
            value=value,
            data=self.data[pos : pos + consumed],
            available=consumed,
            expected_size=expected if expected is not None else consumed,
            index=index,
            bits=bits,
        )
        return node, pos + consumed, value

    def _parse_structure(
        self,
        type_: type[StructureMetaType],
        pos: int,
        context: dict[str, Any],
        *,
        name: str | None,
        path: str,
        kind: str,
        index: int | None = None,
    ) -> tuple[EvidenceElement, int | None, Any]:
        struct_start = pos
        cursor: int | None = pos
        children: list[EvidenceElement] = []
        values: dict[str, Any] = {}
        object_values: dict[str, Any] = {}
        sizes: dict[str, int] = {}
        fields = type_.__fields__
        bit_type: type[BaseType] | None = None
        bit_storage_start: int | None = None
        bit_remaining = 0

        for struct_field in fields:
            field_pos: int | None
            if struct_field.offset is not None:
                field_pos = struct_start + struct_field.offset
            elif cursor is None:
                field_pos = None
            else:
                field_pos = cursor
                if type_.__align__:
                    absolute = self.base + field_pos
                    field_pos = absolute + (-absolute & (struct_field.alignment - 1)) - self.base

            field_path = f"{path}.{struct_field._name}" if path else struct_field._name

            if struct_field.bits:
                read_type = (
                    struct_field.type.__type__ if isinstance(struct_field.type, EnumMetaType) else struct_field.type
                )
                storage_size = _static_size(read_type)

                if struct_field.offset is not None:
                    field_pos = struct_start + struct_field.offset
                    if (
                        storage_size is None
                        or bit_type is not read_type
                        or bit_remaining == 0
                        or field_pos != bit_storage_start
                    ):
                        bit_type = read_type
                        bit_storage_start = field_pos
                        bit_remaining = (storage_size or 0) * 8
                elif bit_type is read_type and bit_remaining > 0 and bit_storage_start is not None:
                    field_pos = bit_storage_start
                elif cursor is not None:
                    field_pos = cursor
                    bit_type = read_type
                    bit_storage_start = field_pos
                    bit_remaining = (storage_size or 0) * 8

                bit_offset = (
                    0
                    if bit_storage_start is None or field_pos != bit_storage_start
                    else (storage_size or 0) * 8 - bit_remaining
                )
                node, next_pos, value = self._parse_bits(struct_field, field_pos, bit_offset, storage_size, field_path)
                children.append(node)
                if node.complete:
                    values[struct_field._name] = value
                if node.status is not EvidenceStatus.UNDEFINED and node.value is not _MISSING:
                    object_values[struct_field._name] = node.value
                bit_remaining -= struct_field.bits
                if field_pos is not None and node.size is not None:
                    cursor = max(cursor if cursor is not None else field_pos, field_pos + node.size)
                elif node.unknown:
                    cursor = next_pos
                continue

            if field_pos is None:
                expected = _static_size(struct_field.type)
                node = EvidenceElement(
                    name=struct_field._name,
                    path=field_path,
                    kind="field",
                    type_name=_type_name(struct_field.type),
                    offset=None,
                    size=expected,
                    status=EvidenceStatus.UNKNOWN,
                    available=0,
                    expected_size=expected,
                    reason="field position depends on a missing element",
                )
                children.append(node)
                cursor = None
                continue

            node, next_pos, value = self._parse_type(
                struct_field.type,
                field_pos,
                values,
                name=struct_field._name,
                path=field_path,
                kind="field",
            )
            children.append(node)

            if node.complete:
                values[struct_field._name] = value
                if struct_field.type.__dynamic__ and next_pos is not None:
                    sizes[struct_field._name] = next_pos - field_pos
            elif node.unknown and node.available:
                sizes[struct_field._name] = node.available

            if node.status is not EvidenceStatus.UNDEFINED and node.value is not _MISSING:
                object_values[struct_field._name] = node.value

            cursor = next_pos

        struct_end = cursor
        if struct_end is not None and type_.__align__:
            absolute = self.base + struct_end
            struct_end = absolute + (-absolute & (type_.__alignment__ - 1)) - self.base

        status, reason = self._aggregate_status(children, pos, struct_end, self.limit)
        value = self._structure_value(type_, pos, struct_end, object_values, sizes, status)

        node = EvidenceElement(
            name=name,
            path=path,
            kind=kind,
            type_name=_type_name(type_),
            offset=self.base + pos,
            size=None if struct_end is None else max(0, struct_end - pos),
            status=status,
            value=value,
            data=self.data[pos : min(self.limit, pos + (struct_end - pos if struct_end is not None else 0))],
            available=max(0, min(self.limit - pos, struct_end - pos if struct_end is not None else self.limit - pos)),
            expected_size=None if struct_end is None else max(0, struct_end - pos),
            reason=reason,
            index=index,
            children=children,
        )
        return node, struct_end, value

    def _parse_bits(
        self,
        field: Any,
        field_pos: int | None,
        bit_offset: int,
        storage_size: int | None,
        path: str,
    ) -> tuple[EvidenceElement, int | None, Any]:
        field_type = field.type

        if field_pos is None or storage_size is None:
            return (
                EvidenceElement(
                    name=field._name,
                    path=path,
                    kind="field",
                    type_name=_type_name(field_type),
                    offset=None,
                    size=storage_size,
                    status=EvidenceStatus.UNKNOWN,
                    expected_size=storage_size,
                    reason="bit field position depends on a missing element",
                    bits=field.bits,
                ),
                None,
                _MISSING,
            )

        available = max(0, min(self.limit - field_pos, storage_size))
        if field_pos >= self.limit:
            return (
                EvidenceElement(
                    name=field._name,
                    path=path,
                    kind="field",
                    type_name=_type_name(field_type),
                    offset=self.base + field_pos,
                    size=storage_size,
                    status=EvidenceStatus.UNDEFINED,
                    available=0,
                    expected_size=storage_size,
                    reason="bit field storage starts outside of the available data",
                    bits=field.bits,
                ),
                field_pos + storage_size,
                _MISSING,
            )

        if available < storage_size:
            return (
                EvidenceElement(
                    name=field._name,
                    path=path,
                    kind="field",
                    type_name=_type_name(field_type),
                    offset=self.base + field_pos,
                    size=storage_size,
                    status=EvidenceStatus.UNKNOWN,
                    data=self.data[field_pos : field_pos + available],
                    available=available,
                    expected_size=storage_size,
                    reason="bit field storage extends beyond the available data",
                    bits=field.bits,
                ),
                field_pos + storage_size,
                _MISSING,
            )

        raw = int.from_bytes(self.data[field_pos : field_pos + storage_size], "little" if self.endian == "<" else "big")
        total_bits = storage_size * 8
        shift = bit_offset if self.endian == "<" else total_bits - bit_offset - field.bits
        value = (raw >> shift) & ((1 << field.bits) - 1)
        if isinstance(field_type, EnumMetaType) or not isinstance(value, field_type):
            value = field_type(value)

        return (
            EvidenceElement(
                name=field._name,
                path=path,
                kind="field",
                type_name=_type_name(field_type),
                offset=self.base + field_pos,
                size=storage_size,
                status=EvidenceStatus.COMPLETE,
                value=value,
                data=self.data[field_pos : field_pos + storage_size],
                available=storage_size,
                expected_size=storage_size,
                bits=field.bits,
            ),
            field_pos + storage_size,
            value,
        )

    def _parse_union(
        self,
        type_: type[UnionMetaType],
        pos: int,
        context: dict[str, Any],
        *,
        name: str | None,
        path: str,
        kind: str,
        index: int | None = None,
    ) -> tuple[EvidenceElement, int | None, Any]:
        children: list[EvidenceElement] = []
        values: dict[str, Any] = {}
        object_values: dict[str, Any] = {}
        sizes: dict[str, int] = {}

        for union_field in type_.__fields__:
            field_path = f"{path}.{union_field._name}" if path else union_field._name
            field_pos = pos + (union_field.offset or 0)
            node, next_pos, value = self._parse_type(
                union_field.type,
                field_pos,
                values,
                name=union_field._name,
                path=field_path,
                kind="member",
            )
            children.append(node)
            if node.complete:
                values[union_field._name] = value
                if union_field.type.__dynamic__ and next_pos is not None:
                    sizes[union_field._name] = next_pos - field_pos
            if node.status is not EvidenceStatus.UNDEFINED and node.value is not _MISSING:
                object_values[union_field._name] = node.value

        union_size = _static_size(type_)
        if union_size is None:
            ends = [child.end - self.base for child in children if child.end is not None]
            union_size = max(0, max(ends, default=pos) - pos)

        status, reason = self._aggregate_status(children, pos, pos + union_size, self.limit)
        value = self._structure_value(type_, pos, pos + union_size, object_values, sizes, status)
        node = EvidenceElement(
            name=name,
            path=path,
            kind=kind,
            type_name=_type_name(type_),
            offset=self.base + pos,
            size=union_size,
            status=status,
            value=value,
            data=self.data[pos : min(self.limit, pos + union_size)],
            available=max(0, min(self.limit - pos, union_size)),
            expected_size=union_size,
            reason=reason,
            index=index,
            children=children,
        )
        return node, pos + union_size, value

    def _parse_array(
        self,
        type_: type[BaseArray],
        pos: int,
        context: dict[str, Any],
        *,
        name: str | None,
        path: str,
        kind: str,
        index: int | None = None,
    ) -> tuple[EvidenceElement, int | None, Any]:
        element_type = getattr(type_, "__type__", None)
        if element_type is None:
            return self._parse_leaf(type_, pos, context, name=name, path=path, kind=kind, index=index)

        if issubclass(type_, (CharArray, WcharArray)):
            return self._parse_leaf(type_, pos, context, name=name, path=path, kind=kind, index=index)

        if getattr(type_, "__null_terminated__", False):
            return self._parse_null_terminated_array(type_, pos, context, name=name, path=path, kind=kind, index=index)

        num_entries = getattr(type_, "__num_entries__", 0)
        count: int | None
        eof = num_entries is None or num_entries == EOF

        if isinstance(num_entries, int):
            count = None if eof else max(0, num_entries)
        elif num_entries is None:
            count = None
        elif getattr(num_entries, "expression", None) == "EOF":
            count = None
            eof = True
        else:
            try:
                count = max(0, num_entries.evaluate(type_.__cs__, context))
            except Exception as e:
                node = EvidenceElement(
                    name=name,
                    path=path,
                    kind=kind,
                    type_name=_type_name(type_),
                    offset=self.base + pos,
                    size=None,
                    status=EvidenceStatus.UNKNOWN,
                    available=max(0, min(self.limit - pos, self.limit - pos)),
                    expected_size=None,
                    reason=f"array length depends on a missing element: {e}",
                    index=index,
                )
                return node, None, _MISSING

        element_size = _static_size(element_type)
        children: list[EvidenceElement] = []
        values: list[Any] = []

        if eof:
            cursor: int | None = pos
            if element_size is None:
                while cursor is not None and cursor < self.limit:
                    child, next_pos, value = self._parse_type(
                        element_type,
                        cursor,
                        context,
                        name=f"[{len(children)}]",
                        path=f"{path}[{len(children)}]",
                        kind="element",
                        index=len(children),
                    )
                    children.append(child)
                    if child.complete:
                        values.append(value)
                    cursor = next_pos
            elif element_size == 0:
                cursor = pos
            else:
                complete_count = (self.limit - pos) // element_size if pos <= self.limit else 0
                for i in range(complete_count):
                    child, _, value = self._parse_type(
                        element_type,
                        pos + i * element_size,
                        context,
                        name=f"[{i}]",
                        path=f"{path}[{i}]",
                        kind="element",
                        index=i,
                    )
                    children.append(child)
                    values.append(value)
                if pos <= self.limit and (self.limit - pos) % element_size:
                    partial_pos = pos + complete_count * element_size
                    child, _, _ = self._parse_type(
                        element_type,
                        partial_pos,
                        context,
                        name=f"[{complete_count}]",
                        path=f"{path}[{complete_count}]",
                        kind="element",
                        index=complete_count,
                    )
                    children.append(child)
                cursor = self.limit if cursor is None or cursor <= self.limit else cursor

            status, reason = self._array_status(children, pos, self.limit, eof=True)
            return (
                EvidenceElement(
                    name=name,
                    path=path,
                    kind=kind,
                    type_name=_type_name(type_),
                    offset=self.base + pos,
                    size=None if cursor is None else max(0, cursor - pos),
                    status=status,
                    value=values,
                    data=self.data[pos : min(self.limit, cursor if cursor is not None else self.limit)],
                    available=max(0, min(self.limit - pos, cursor - pos if cursor is not None else self.limit - pos)),
                    expected_size=None if cursor is None else max(0, cursor - pos),
                    reason=reason,
                    index=index,
                    count=None,
                    children=children,
                ),
                cursor,
                values,
            )

        assert count is not None
        cursor = pos
        for i in range(count):
            element_path = f"{path}[{i}]"
            if cursor is None:
                child = EvidenceElement(
                    name=f"[{i}]",
                    path=element_path,
                    kind="element",
                    type_name=_type_name(element_type),
                    offset=None,
                    size=element_size,
                    status=EvidenceStatus.UNKNOWN,
                    available=0,
                    expected_size=element_size,
                    reason="element position depends on a missing element",
                    index=i,
                )
                children.append(child)
                continue

            child, next_pos, value = self._parse_type(
                element_type,
                cursor,
                context,
                name=f"[{i}]",
                path=element_path,
                kind="element",
                index=i,
            )
            children.append(child)
            if child.complete:
                values.append(value)
            cursor = next_pos

        status, reason = self._array_status(children, pos, self.limit, eof=False)
        return (
            EvidenceElement(
                name=name,
                path=path,
                kind=kind,
                type_name=_type_name(type_),
                offset=self.base + pos,
                size=None if cursor is None else max(0, cursor - pos),
                status=status,
                value=values,
                data=self.data[pos : min(self.limit, cursor if cursor is not None else self.limit)],
                available=max(0, min(self.limit - pos, cursor - pos if cursor is not None else self.limit - pos)),
                expected_size=None if cursor is None else max(0, cursor - pos),
                reason=reason,
                index=index,
                count=count,
                children=children,
            ),
            cursor,
            values,
        )

    def _parse_null_terminated_array(
        self,
        type_: type[BaseArray],
        pos: int,
        context: dict[str, Any],
        *,
        name: str | None,
        path: str,
        kind: str,
        index: int | None = None,
    ) -> tuple[EvidenceElement, int | None, Any]:
        element_type = type_.__type__
        element_size = _static_size(element_type)
        children: list[EvidenceElement] = []
        values: list[Any] = []
        cursor: int | None = pos

        while cursor is not None and cursor < self.limit:
            child, next_pos, value = self._parse_type(
                element_type,
                cursor,
                context,
                name=f"[{len(children)}]",
                path=f"{path}[{len(children)}]",
                kind="element",
                index=len(children),
            )
            children.append(child)

            if not child.complete:
                cursor = next_pos
                break

            if value == 0:
                child.kind = "terminator"
                cursor = next_pos
                status, reason = self._array_status(children, pos, self.limit, eof=True)
                return (
                    EvidenceElement(
                        name=name,
                        path=path,
                        kind=kind,
                        type_name=_type_name(type_),
                        offset=self.base + pos,
                        size=None if cursor is None else max(0, cursor - pos),
                        status=status,
                        value=values,
                        data=self.data[pos : min(self.limit, cursor if cursor is not None else self.limit)],
                        available=max(
                            0, min(self.limit - pos, cursor - pos if cursor is not None else self.limit - pos)
                        ),
                        expected_size=None if cursor is None else max(0, cursor - pos),
                        reason=reason,
                        index=index,
                        children=children,
                    ),
                    cursor,
                    values,
                )

            values.append(value)
            cursor = next_pos

            if element_size and child.size is not None and child.size < element_size:
                break

        status = EvidenceStatus.UNKNOWN if pos < self.limit else EvidenceStatus.UNDEFINED
        reason = "null terminator is outside of the available data"
        return (
            EvidenceElement(
                name=name,
                path=path,
                kind=kind,
                type_name=_type_name(type_),
                offset=self.base + pos,
                size=None,
                status=status,
                value=values,
                data=self.data[pos : min(self.limit, cursor if cursor is not None else self.limit)],
                available=max(0, min(self.limit - pos, cursor - pos if cursor is not None else self.limit - pos)),
                expected_size=None,
                reason=reason,
                index=index,
                children=children,
            ),
            None,
            values,
        )

    def _aggregate_status(
        self, children: Sequence[EvidenceElement], pos: int, end: int | None, limit: int
    ) -> tuple[EvidenceStatus, str | None]:
        if end is not None and end <= limit and all(child.complete for child in children):
            return EvidenceStatus.COMPLETE, None

        if end is not None and end > limit:
            reason = "value extends beyond the available data"
        elif pos >= limit:
            reason = "value starts outside of the available data"
        else:
            reason = "value depends on missing tail data"

        if any(child.complete for child in children) or pos < limit:
            return EvidenceStatus.UNKNOWN, reason
        return EvidenceStatus.UNDEFINED, reason

    def _array_status(
        self, children: Sequence[EvidenceElement], pos: int, limit: int, *, eof: bool
    ) -> tuple[EvidenceStatus, str | None]:
        if all(child.complete for child in children):
            return EvidenceStatus.COMPLETE, None
        if any(child.complete for child in children) or pos < limit:
            return EvidenceStatus.UNKNOWN, "array extends beyond the available data"
        return EvidenceStatus.UNDEFINED, "array starts outside of the available data"

    def _structure_value(
        self,
        type_: type[StructureMetaType],
        pos: int,
        end: int | None,
        values: dict[str, Any],
        sizes: dict[str, int],
        status: EvidenceStatus,
    ) -> Any:
        if status is EvidenceStatus.COMPLETE and end is not None and end <= self.limit:
            try:
                return type_._read(io.BytesIO(self.data[pos:end]), endian=self.endian)
            except Exception:
                pass

        obj = object.__new__(type_)
        for key, value in values.items():
            object.__setattr__(obj, key, value)
        object.__setattr__(obj, "__dynamic_sizes__", sizes)
        return obj


def _is_expanded_array(element: EvidenceElement) -> bool:
    return element.kind == "field" and any(child.kind == "element" for child in element.children)


def read_evidence(
    type_: type[BaseType],
    obj: BinaryIO | bytes | memoryview | bytearray,
    *,
    endian: str | None = None,
    offset: int | None = None,
) -> ReadEvidence:
    """Read a value while recording which parts are verifiable.

    Unlike a regular read, an evidence read does not raise :class:`EOFError` for a truncated value.
    It returns the complete prefix and describes every field or array element as ``complete``,
    ``unknown`` or ``undefined``.

    Args:
        type_: The cstruct type to read.
        obj: Data to parse. Can be a bytes-like object or a file-like object.
        endian: The endianness to use when parsing. Defaults to the cstruct instance endianness.
        offset: Optional absolute offset of the first byte. Defaults to the stream position for
            file-like objects and ``0`` for bytes-like objects.

    Returns:
        A :class:`ReadEvidence` result with the partial value and element states.
    """
    if _is_buffer_type(obj):
        data = bytes(obj)
        base = 0 if offset is None else offset
    elif hasattr(obj, "read"):
        base = obj.tell() if offset is None else offset
        data = obj.read()
        if not isinstance(data, (bytes, bytearray, memoryview)):
            raise TypeError("Invalid object type")
        data = bytes(data)
    else:
        raise TypeError("Invalid object type")

    endian = normalize_endianness(endian) if endian is not None else type_.__cs__.endian
    return _EvidenceReader(type_, data, base, endian).parse()


def reads_evidence(
    type_: type[BaseType], data: bytes | memoryview | bytearray, *, endian: str | None = None, offset: int = 0
) -> ReadEvidence:
    """Read evidence from a bytes-like object."""
    return read_evidence(type_, data, endian=endian, offset=offset)


evidence_read = read_evidence


# Descriptive aliases for callers that prefer a different spelling.
Evidence = ReadEvidence
EvidenceResult = ReadEvidence
EvidenceRead = ReadEvidence
EvidenceReadResult = ReadEvidence
ReadEvidenceResult = ReadEvidence
EvidenceField = EvidenceElement
FieldEvidence = EvidenceElement
ElementEvidence = EvidenceElement
EvidenceState = EvidenceStatus
ElementStatus = EvidenceStatus


__all__ = [
    "ElementEvidence",
    "ElementStatus",
    "Evidence",
    "EvidenceElement",
    "EvidenceField",
    "EvidenceRead",
    "EvidenceReadResult",
    "EvidenceResult",
    "EvidenceState",
    "EvidenceStatus",
    "FieldEvidence",
    "LastVerifiedPosition",
    "ReadEvidence",
    "ReadEvidenceResult",
    "evidence_read",
    "read_evidence",
    "reads_evidence",
]
