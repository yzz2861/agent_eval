from __future__ import annotations

import json
from dataclasses import dataclass
from dataclasses import field as dataclass_field
from enum import Enum
from types import MappingProxyType
from typing import TYPE_CHECKING, Any

from dissect.cstruct.types.base import BaseArray
from dissect.cstruct.types.enum import EnumMetaType
from dissect.cstruct.types.structure import Structure, Union, UnionProxy
from dissect.cstruct.util import normalize_endianness

if TYPE_CHECKING:
    from collections.abc import Iterable, Mapping

    from dissect.cstruct.cstruct import AllowedEndianness, Endianness
    from dissect.cstruct.types.structure import Field, StructureMetaType


_BIT_ENDIANNESS = "<"


def _serialize_value(value: Any) -> Any:
    """Return a deterministic, JSON-friendly representation of a field value."""
    if isinstance(value, Enum):
        return value.name if value.name is not None else value.value
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value).hex()
    if isinstance(value, list):
        return [_serialize_value(item) for item in value]
    if isinstance(value, (Structure, UnionProxy)):
        return None
    return value


@dataclass(frozen=True)
class FieldLocation:
    """The endian-aware physical location and meaning of one field occurrence.

    Bit positions use the common LSB-first numbering: bit zero is the least significant bit of the first byte.
    ``bit_offset`` is the physical bit offset within the field's storage unit. ``bits`` is the width of the value.
    """

    path: str
    name: str | None
    kind: str
    type_name: str | None
    offset: int | None
    storage_size: int | None
    bit_offset: int | None
    bits: int | None
    bit_start: int | None
    bit_end: int | None
    value: Any = dataclass_field(default=None, compare=False, repr=False)
    field: Field | None = dataclass_field(default=None, compare=False, repr=False)

    @property
    def is_bitfield(self) -> bool:
        return self.field is not None and self.field.bits is not None

    @property
    def span(self) -> tuple[int, int] | None:
        return None if self.bit_start is None or self.bit_end is None else (self.bit_start, self.bit_end)

    @property
    def bit_range(self) -> tuple[int, int] | None:
        return self.span

    @property
    def byte_start(self) -> int | None:
        return None if self.bit_start is None else self.bit_start // 8

    @property
    def byte_end(self) -> int | None:
        return None if self.bit_end is None else (self.bit_end + 7) // 8

    @property
    def byte_range(self) -> tuple[int, int] | None:
        return None if self.byte_start is None or self.byte_end is None else (self.byte_start, self.byte_end)

    @property
    def role(self) -> str:
        return self.path

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "name": self.name,
            "kind": self.kind,
            "type": self.type_name,
            "offset": self.offset,
            "storage_size": self.storage_size,
            "bit_offset": self.bit_offset,
            "bits": self.bits,
            "bit_start": self.bit_start,
            "bit_end": self.bit_end,
            "byte_start": self.byte_start,
            "byte_end": self.byte_end,
            "value": _serialize_value(self.value),
        }


@dataclass(frozen=True)
class BitRegion:
    """One physical bit range, with every declared interpretation of those same bits."""

    bit_start: int
    bit_end: int
    aliases: tuple[FieldLocation, ...]

    @property
    def span(self) -> tuple[int, int]:
        return (self.bit_start, self.bit_end)

    @property
    def bits(self) -> int:
        return self.bit_end - self.bit_start

    @property
    def offset(self) -> int:
        return self.bit_start // 8

    @property
    def bit_offset(self) -> int:
        return self.bit_start - self.offset * 8

    @property
    def byte_start(self) -> int:
        return self.bit_start // 8

    @property
    def byte_end(self) -> int:
        return (self.bit_end + 7) // 8

    @property
    def byte_range(self) -> tuple[int, int]:
        return (self.byte_start, self.byte_end)

    @property
    def paths(self) -> tuple[str, ...]:
        return tuple(alias.path for alias in self.aliases)

    @property
    def names(self) -> tuple[str, ...]:
        return tuple(alias.name for alias in self.aliases if alias.name is not None)

    @property
    def roles(self) -> tuple[str, ...]:
        return self.paths

    @property
    def values(self) -> tuple[Any, ...]:
        return tuple(alias.value for alias in self.aliases)

    @property
    def has_conflicting_values(self) -> bool:
        values = [alias.value for alias in self.aliases if alias.value is not None]
        return len({repr(value) for value in values}) > 1

    def to_dict(self) -> dict[str, Any]:
        return {
            "offset": self.offset,
            "bit_offset": self.bit_offset,
            "bit_start": self.bit_start,
            "bit_end": self.bit_end,
            "bits": self.bits,
            "byte_start": self.byte_start,
            "byte_end": self.byte_end,
            "roles": list(self.roles),
            "aliases": [alias.to_dict() for alias in self.aliases],
            "has_conflicting_values": self.has_conflicting_values,
        }


@dataclass(frozen=True)
class FieldMap:
    """A read-only map of field values to their physical bit regions and aliases."""

    type: type[Structure]
    endianness: Endianness
    fields: tuple[FieldLocation, ...]
    regions: tuple[BitRegion, ...]
    data: bytes | None = dataclass_field(default=None, repr=False, compare=False)
    _by_path: Mapping[str, FieldLocation] = dataclass_field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        object.__setattr__(self, "_by_path", MappingProxyType({location.path: location for location in self.fields}))

    def __iter__(self):
        return iter(self.fields)

    def __len__(self) -> int:
        return len(self.fields)

    def __getitem__(self, path: str) -> FieldLocation:
        return self.get(path)

    def get(self, path: str) -> FieldLocation:
        """Look up a field by full path, or by a unique short field name."""
        if (location := self._by_path.get(path)) is not None:
            return location

        matches = self.by_name(path)
        if len(matches) == 1:
            return matches[0]
        if matches:
            raise KeyError(f"Ambiguous field name {path!r}: {', '.join(item.path for item in matches)}")
        raise KeyError(f"Unknown field {path!r}")

    def by_name(self, name: str) -> tuple[FieldLocation, ...]:
        """Return all field occurrences with this short name, regardless of their path."""
        return tuple(location for location in self.fields if location.name == name or location.path == name)

    def where(self, value: Any) -> tuple[FieldLocation, ...]:
        """Return all fields that decoded to ``value``."""
        return tuple(location for location in self.fields if location.value == value)

    def region(self, field: str | FieldLocation) -> BitRegion:
        """Return the physical region that contains this field's exact bit range."""
        location = self.get(field) if isinstance(field, str) else field
        if location.span is None:
            raise ValueError(f"Field {location.path!r} has no known physical range")
        for region in self.regions:
            if region.span == location.span:
                return region
        raise KeyError(f"No region for field {location.path!r}")

    def aliases(self, field: str | FieldLocation) -> tuple[FieldLocation, ...]:
        """Return every interpretation of the same physical bits as ``field``."""
        return self.region(field).aliases

    def roles(self, field: str | FieldLocation) -> tuple[str, ...]:
        """Return the field paths that share the physical region of ``field``."""
        return self.region(field).roles

    def at(self, bit_start: int, bit_end: int | None = None) -> tuple[BitRegion, ...]:
        """Find regions at an exact bit range, or containing a bit position when ``bit_end`` is omitted."""
        if bit_end is None:
            return tuple(region for region in self.regions if region.bit_start <= bit_start < region.bit_end)
        return tuple(region for region in self.regions if region.span == (bit_start, bit_end))

    def read(self, field: str | FieldLocation | BitRegion) -> bytes:
        """Return the bytes actually touched by a field or region, when the input bytes are available."""
        if self.data is None:
            raise ValueError("No input bytes are available for this field map")

        if isinstance(field, BitRegion):
            start, end = field.byte_range
        else:
            location = self.get(field) if isinstance(field, str) else field
            if location.byte_range is None:
                raise ValueError(f"Field {location.path!r} has no known physical range")
            start, end = location.byte_range
        return self.data[start:end]

    def to_dict(self) -> dict[str, Any]:
        return {
            "type": self.type.__name__,
            "endianness": self.endianness,
            "fields": [location.to_dict() for location in self.fields],
            "regions": [region.to_dict() for region in self.regions],
        }

    def to_json(self, **kwargs: Any) -> str:
        return json.dumps(self.to_dict(), **kwargs)


class _Walker:
    def __init__(self, endianness: Endianness):
        self.endianness = endianness
        self.fields: list[FieldLocation] = []

    def walk(self, cls: StructureMetaType, value: Structure | None) -> None:
        self._walk_structure(cls, 0, value, "")

    def _add(
        self,
        path: str,
        name: str | None,
        kind: str,
        type_name: str | None,
        offset: int | None,
        storage_size: int | None,
        bit_offset: int | None,
        bits: int | None,
        bit_start: int | None,
        bit_end: int | None,
        value: Any,
        field: Field | None = None,
    ) -> FieldLocation:
        location = FieldLocation(
            path=path,
            name=name,
            kind=kind,
            type_name=type_name,
            offset=offset,
            storage_size=storage_size,
            bit_offset=bit_offset,
            bits=bits,
            bit_start=bit_start,
            bit_end=bit_end,
            value=value,
            field=field,
        )
        self.fields.append(location)
        return location

    def _walk_structure(self, cls: StructureMetaType, base: int | None, value: Structure | None, path: str) -> None:
        is_union = issubclass(cls, Union)
        cursor = base
        bit_type = None
        bit_storage_offset: int | None = None
        bit_remaining = 0
        bit_count = 0

        for field in cls.__fields__:
            if field.offset is not None and base is not None:
                offset = base + field.offset
            elif is_union:
                offset = base
            elif cls.__align__ and cursor is not None:
                offset = cursor + (-cursor & (field.alignment - 1))
            else:
                offset = cursor

            if field.bits and bit_remaining and field.offset is None:
                # Continuation bit fields have no byte offset of their own; they stay in the current storage unit.
                offset = bit_storage_offset

            field_path = _join(path, field._name)
            field_value = getattr(value, field._name) if value is not None else None

            if field.bits:
                field_type = field.type.__type__ if isinstance(field.type, EnumMetaType) else field.type
                storage_bits = field_type.__size__ * 8 if field_type.__size__ is not None else None

                if storage_bits is None:
                    self._add(
                        field_path,
                        field.name,
                        "bitfield",
                        field.type.__name__,
                        offset,
                        None,
                        None,
                        field.bits,
                        None,
                        None,
                        field_value,
                        field,
                    )
                    continue

                if bit_remaining == 0 or field_type is not bit_type:
                    bit_type = field_type
                    bit_storage_offset = offset
                    bit_remaining = bit_count = storage_bits
                    if offset is not None:
                        cursor = offset + field_type.__size__

                declared_bit_offset = field.bit_offset if field.bit_offset is not None else bit_count - bit_remaining
                if self.endianness == _BIT_ENDIANNESS:
                    physical_bit_offset = declared_bit_offset
                else:
                    physical_bit_offset = storage_bits - declared_bit_offset - field.bits

                bit_start = None if offset is None else offset * 8 + physical_bit_offset
                bit_end = None if bit_start is None else bit_start + field.bits
                self._add(
                    field_path,
                    field.name,
                    "bitfield",
                    field.type.__name__,
                    offset,
                    field_type.__size__,
                    physical_bit_offset,
                    field.bits,
                    bit_start,
                    bit_end,
                    field_value,
                    field,
                )
                bit_remaining -= field.bits
                continue

            bit_type = None
            bit_storage_offset = None
            bit_remaining = bit_count = 0

            size = _field_size(cls, field, value)
            if issubclass(field.type, BaseArray):
                self._walk_array(field, field_path, offset, size, field_value)
            elif issubclass(field.type, Structure):
                kind = "union" if issubclass(field.type, Union) else "struct"
                bit_start = None if offset is None else offset * 8
                bit_end = None if bit_start is None or size is None else bit_start + size * 8
                self._add(
                    field_path,
                    field.name,
                    kind,
                    field.type.__name__,
                    offset,
                    size,
                    0 if bit_start is not None else None,
                    None if size is None else size * 8,
                    bit_start,
                    bit_end,
                    field_value,
                    field,
                )
                nested_value = _unwrap(field_value)
                self._walk_structure(field.type, offset, nested_value, field_path)
            else:
                bit_start = None if offset is None else offset * 8
                bit_end = None if bit_start is None or size is None else bit_start + size * 8
                self._add(
                    field_path,
                    field.name,
                    "value",
                    field.type.__name__,
                    offset,
                    size,
                    0 if bit_start is not None else None,
                    None if size is None else size * 8,
                    bit_start,
                    bit_end,
                    field_value,
                    field,
                )

            if offset is not None and size is not None:
                cursor = offset + size
            elif offset is not None:
                cursor = None

    def _walk_array(self, field: Field, path: str, offset: int | None, size: int | None, value: Any) -> None:
        element_type = field.type
        dimensions = []
        while issubclass(element_type, BaseArray):
            dimensions.append(element_type.__num_entries__)
            element_type = element_type.__type__

        dimensions_text = "".join(f"[{'' if dim is None else dim}]" for dim in dimensions)
        if issubclass(element_type, Structure):
            bit_start = None if offset is None else offset * 8
            bit_end = None if bit_start is None or size is None else bit_start + size * 8
            self._add(
                path,
                field.name,
                "array",
                f"{element_type.__name__}{dimensions_text}",
                offset,
                size,
                0 if bit_start is not None else None,
                None if size is None else size * 8,
                bit_start,
                bit_end,
                value,
                field,
            )
            self._walk_array_elements(element_type, dimensions, offset, value, path)
            return

        bit_start = None if offset is None else offset * 8
        bit_end = None if bit_start is None or size is None else bit_start + size * 8
        self._add(
            path,
            field.name,
            "value",
            f"{element_type.__name__}{dimensions_text}",
            offset,
            size,
            0 if bit_start is not None else None,
            None if size is None else size * 8,
            bit_start,
            bit_end,
            value,
            field,
        )

    def _walk_array_elements(
        self,
        element_type: StructureMetaType,
        dimensions: list[Any],
        offset: int | None,
        value: Any,
        path: str,
    ) -> None:
        if not dimensions:
            return

        count = dimensions[0]
        if value is not None and isinstance(value, list):
            elements = value
        else:
            elements = [None] * (count if isinstance(count, int) else 0)

        for index, element in enumerate(elements):
            element_path = f"{path}[{index}]"
            element_offset = offset
            if element_offset is not None:
                element_offset += index * element_type.__size__ if element_type.__size__ is not None else 0
            if len(dimensions) > 1:
                self._walk_array_elements(element_type, dimensions[1:], element_offset, element, element_path)
                continue

            element_value = _unwrap(element)
            element_size = _actual_size(element, element_type.__size__)
            bit_start = None if element_offset is None else element_offset * 8
            bit_end = None if bit_start is None or element_size is None else bit_start + element_size * 8
            self._add(
                element_path,
                None,
                "union" if issubclass(element_type, Union) else "struct",
                element_type.__name__,
                element_offset,
                element_size,
                0 if bit_start is not None else None,
                None if element_size is None else element_size * 8,
                bit_start,
                bit_end,
                element,
            )
            self._walk_structure(element_type, element_offset, element_value, element_path)


def _join(parent: str, name: str) -> str:
    return f"{parent}.{name}" if parent else name


def _unwrap(value: Any) -> Any:
    return value.__target__ if isinstance(value, UnionProxy) else value


def _actual_size(value: Any, fallback: int | None) -> int | None:
    if isinstance(value, Structure):
        return len(value)
    return fallback


def _field_size(cls: StructureMetaType, field: Field, value: Structure | None) -> int | None:
    if value is not None and (size := value.__sizes__.get(field._name)) is not None:
        return size
    return field.type.__size__


def _coerce_data(data: Any) -> bytes:
    if isinstance(data, (bytes, bytearray, memoryview)):
        return bytes(data)
    if hasattr(data, "read"):
        return data.read()
    raise TypeError("data must be bytes-like or a readable binary stream")


def field_map(
    target: type[Structure] | Structure,
    data: bytes | bytearray | memoryview | Any | None = None,
    *,
    endian: AllowedEndianness | None = None,
) -> FieldMap:
    """Build a read-only map of field values, physical bit ranges and aliases.

    The same physical bits can have multiple declared meanings, for example when an old and a new firmware layout
    both describe one bit field. They are returned as aliases of one :class:`BitRegion`; their physical positions are
    never duplicated. The result is immutable and can be queried by field path or by a unique short field name.

    Args:
        target: A parsed structure instance or a structure class.
        data: Optional bytes-like object (or readable binary stream) to parse. When omitted for a class, only the
            declared layout is reported and values are ``None``.
        endian: Endianness override for reading ``data`` and translating bit positions. Defaults to the endianness
            of the cstruct instance the structure belongs to.
    """
    if isinstance(target, Structure):
        cls = target.__class__
        parsed = target
        source = _coerce_data(data) if data is not None else target.dumps()
        endianness = normalize_endianness(endian) if endian is not None else cls.__cs__.endian
    elif isinstance(target, type) and issubclass(target, Structure):
        cls = target
        endianness = normalize_endianness(endian) if endian is not None else cls.__cs__.endian
        source = _coerce_data(data) if data is not None else None
        parsed = cls.reads(source, endian=endianness) if source is not None else None
    else:
        raise TypeError("target must be a Structure instance or a Structure subclass")

    walker = _Walker(endianness)
    walker.walk(cls, parsed)

    fields = tuple(sorted(walker.fields, key=lambda item: item.path))
    regions = _make_regions(fields)
    return FieldMap(cls, endianness, fields, regions, source)


def _make_regions(fields: Iterable[FieldLocation]) -> tuple[BitRegion, ...]:
    grouped: dict[tuple[int, int], list[FieldLocation]] = {}
    for location in fields:
        if location.span is not None:
            grouped.setdefault(location.span, []).append(location)

    return tuple(
        BitRegion(start, end, tuple(sorted(aliases, key=lambda item: item.path)))
        for (start, end), aliases in sorted(grouped.items())
    )


__all__ = [
    "BitRegion",
    "FieldLocation",
    "FieldMap",
    "field_map",
]
