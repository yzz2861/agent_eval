"""Bridge to dissect.cstruct: drive the compiled and interpreted paths.

The oracle layout is derived from the cstruct field metadata (offsets,
bit widths, storage unit types); the bit arithmetic itself stays fully
independent in :mod:`bitfield_evidence.oracle`.
"""

from __future__ import annotations

from dissect.cstruct.compiler import _get_bit_buffer_type, _get_bits_type
from dissect.cstruct.cstruct import cstruct

from .layout import BitOrder, ByteOrder, FieldSpec, Layout


def layout_from_struct(cls: type) -> Layout:
    """Build an oracle :class:`Layout` from a cstruct Structure class.

    Mirrors the storage-unit grouping of cstruct (see
    ``Structure.__fields__`` construction and ``BitBuffer``): the first
    bit field of a storage unit carries the unit's byte offset,
    continuation fields have ``offset is None`` and consume the
    remaining bits of the current unit.  Straddling a unit boundary is
    rejected, exactly like cstruct does.
    """
    endian = cls.__cs__.endian
    if endian == "<":
        byte_order, bit_order = ByteOrder.LITTLE, BitOrder.LSB0
    elif endian in (">", "!"):
        byte_order, bit_order = ByteOrder.BIG, BitOrder.MSB0
    else:
        raise ValueError(f"unsupported endianness for oracle layout: {endian!r}")

    specs: list[FieldSpec] = []
    bits_type = None
    bits_remaining = 0
    unit_start_bit = 0
    unit_bits = 0
    for field in cls.__fields__:
        if not field.bits:
            bits_type = None
            bits_remaining = 0
            continue
        buffer_type = _get_bit_buffer_type(field)
        if field.offset is not None:
            # First bit field of a new storage unit
            bits_type = buffer_type
            unit_bits = bits_type.__size__ * 8
            bits_remaining = unit_bits
            unit_start_bit = field.offset * 8
        elif bits_type is None:
            raise ValueError(f"{field.name}: bit field without a storage unit")
        consumed = unit_bits - bits_remaining
        signed = bool(getattr(_get_bits_type(field), "signed", False))
        specs.append(FieldSpec(field._name, unit_start_bit + consumed, field.bits, signed))
        bits_remaining -= field.bits
        if bits_remaining < 0:
            raise ValueError(f"{field.name}: straddled bit fields are unsupported")
    return Layout(
        fields=tuple(specs),
        unit_bits=unit_bits or 8,
        byte_order=byte_order,
        bit_order=bit_order,
    )


def read_cstruct(
    cdef: str, struct_name: str, data: bytes, *, endian: str = "<"
) -> tuple[dict[str, dict[str, int]], Layout]:
    """Read one struct with both cstruct paths; return values + oracle layout.

    The result maps ``"interpreted"`` and ``"compiled"`` to dicts of
    bit-field values, alongside the independent oracle :class:`Layout`.
    """
    values: dict[str, dict[str, int]] = {}
    layout = None
    for compiled in (False, True):
        cs = cstruct(endian=endian)
        cs.load(cdef, compiled=compiled)
        cls = getattr(cs, struct_name)
        obj = cls(data)
        path = "compiled" if compiled else "interpreted"
        values[path] = {f._name: int(getattr(obj, f._name)) for f in cls.__fields__ if f.bits}
        if layout is None:
            layout = layout_from_struct(cls)
    return values, layout
