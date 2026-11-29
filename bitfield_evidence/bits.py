"""Buffer construction: place a raw field value into a byte buffer.

Used to build firmware images for testing and to reconstruct the bit
slices a recorded value came from.  Bits not covered by the placed
fields keep the fill pattern, so padding can be poisoned on purpose.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from .layout import position_to_bit, value_bit_index

if TYPE_CHECKING:
    from .layout import FieldSpec, Layout


def place_field(
    layout: Layout,
    fspec: FieldSpec,
    raw: int,
    base: bytes | None = None,
    fill: int = 0x00,
) -> bytes:
    """Return a buffer with ``raw`` (unsigned, ``fspec.width`` bits) placed.

    ``base`` provides the starting bytes (other fields already placed);
    every other bit is set from ``fill`` (replicated byte pattern).
    """
    if not 0 <= raw < (1 << fspec.width):
        raise ValueError(f"raw 0x{raw:x} does not fit in {fspec.width} bits")
    if not 0 <= fill <= 0xFF:
        raise ValueError("fill must be a byte")
    size = max(layout.padded_bytes, len(base) if base else 0)
    buf = bytearray([fill] * size)
    if base is not None:
        buf[: len(base)] = base
    for k in range(fspec.width):
        pos = fspec.offset + k
        byte_idx, bit_idx = position_to_bit(layout, pos)
        vbit = value_bit_index(layout, k, fspec.width)
        bit = (raw >> vbit) & 1
        if bit:
            buf[byte_idx] |= 1 << bit_idx
        else:
            buf[byte_idx] &= ~(1 << bit_idx) & 0xFF
    return bytes(buf)
