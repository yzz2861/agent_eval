"""Bit-field interpretation evidence toolkit.

Three independent readers for the same bit-field layout:

* cstruct *interpreted* path (``BitBuffer``)
* cstruct *compiled* path (generated code)
* :func:`extract_oracle` -- independent bit-by-bit arithmetic oracle

Every oracle extraction returns an :class:`Evidence` record capturing
byte order, bit order, field width, sign extension and the exact bit
slices (with padding explicitly excluded), so any value can be traced
back to the raw bits and the interpretation steps that produced it.
"""

from __future__ import annotations

from .bits import place_field
from .cstruct_bridge import layout_from_struct, read_cstruct
from .evidence import BitSlice, Evidence, rederive
from .layout import (
    BitOrder,
    ByteOrder,
    FieldSpec,
    Layout,
    position_to_bit,
    value_bit_index,
)
from .oracle import extract_oracle


def trace_value(data: bytes, layout: Layout, field_name: str) -> str:
    """Render the full bit-slice trace for one field of a buffer."""
    return extract_oracle(data, layout, layout.field(field_name)).render()


__all__ = [
    "BitOrder",
    "BitSlice",
    "ByteOrder",
    "Evidence",
    "FieldSpec",
    "Layout",
    "extract_oracle",
    "layout_from_struct",
    "place_field",
    "position_to_bit",
    "read_cstruct",
    "rederive",
    "trace_value",
    "value_bit_index",
]
