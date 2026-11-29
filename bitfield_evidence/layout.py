"""Bit-field layout model.

Position model
--------------
A buffer is a sequence of *storage units* of 'unit_bits' bits
(8/16/32/64).  Each storage unit is read as one integer honouring
'byte_order'.  Every bit a field may occupy is identified by a global
*position* 'p':

* 'unit = p // unit_bits' and 'q = p % unit_bits'
* LSB0 bit order: position 'q' is bit 'q' of the unit's integer
  value (bit 0 = least significant).
* MSB0 bit order: position 'q' is bit 'unit_bits - 1 - q' of the
  unit's integer value (position 0 = most significant bit).

The absolute byte and bit-in-byte follow from the integer value's bit
index and the byte order, so a big-endian unit has its most
significant byte at the lowest address.

Field value assembly
--------------------
A field occupies positions ``offset .. offset + width - 1``.  The bit at
position ``offset + k`` feeds value bit ``k`` under LSB0 (C little-endian
convention) or value bit ``width - 1 - k`` under MSB0 (network bitstream
convention).  A field may freely cross byte and storage-unit boundaries;
the extractor combines the per-byte chunks accordingly.

Bits of a storage unit not covered by any field are *padding*: they are
undefined and must never contribute to a field value.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from itertools import pairwise

VALID_UNIT_BITS = (8, 16, 32, 64)


class ByteOrder(Enum):
    LITTLE = "little"
    BIG = "big"


class BitOrder(Enum):
    LSB0 = "lsb0"
    MSB0 = "msb0"


@dataclass(frozen=True)
class FieldSpec:
    name: str
    offset: int  # global bit position of the first field bit
    width: int  # field width in bits, >= 1
    signed: bool = False

    def __post_init__(self) -> None:
        if self.offset < 0:
            raise ValueError(f"{self.name}: negative offset {self.offset}")
        if self.width < 1:
            raise ValueError(f"{self.name}: width must be >= 1, got {self.width}")


@dataclass(frozen=True)
class Layout:
    fields: tuple[FieldSpec, ...]
    unit_bits: int = 8
    byte_order: ByteOrder = ByteOrder.LITTLE
    bit_order: BitOrder = BitOrder.LSB0

    def __post_init__(self) -> None:
        if self.unit_bits not in VALID_UNIT_BITS:
            raise ValueError(f"unit_bits must be one of {VALID_UNIT_BITS}")
        names = [f.name for f in self.fields]
        if len(names) != len(set(names)):
            raise ValueError(f"duplicate field names: {names}")
        spans = sorted((f.offset, f.offset + f.width, f.name) for f in self.fields)
        for (_, hi, name), (nlo, _, nname) in pairwise(spans):
            if hi > nlo:
                raise ValueError(f"fields {name!r} and {nname!r} overlap")

    @property
    def total_bits(self) -> int:
        if not self.fields:
            return 0
        return max(f.offset + f.width for f in self.fields)

    @property
    def total_bytes(self) -> int:
        bits = self.total_bits
        return (bits + 7) // 8

    @property
    def padded_bytes(self) -> int:
        """Buffer size rounded up to whole storage units."""
        per_unit = self.unit_bits // 8
        return ((self.total_bytes + per_unit - 1) // per_unit) * per_unit

    def field(self, name: str) -> FieldSpec:
        for f in self.fields:
            if f.name == name:
                return f
        raise KeyError(name)


def position_to_bit(layout: Layout, pos: int) -> tuple[int, int]:
    """Map a global bit position to (absolute byte index, bit-in-byte)."""
    unit, q = divmod(pos, layout.unit_bits)
    bytes_per_unit = layout.unit_bits // 8
    bit_in_unit = q if layout.bit_order is BitOrder.LSB0 else layout.unit_bits - 1 - q
    byte_of_value = bit_in_unit // 8
    if layout.byte_order is ByteOrder.LITTLE:
        abs_byte = unit * bytes_per_unit + byte_of_value
    else:
        abs_byte = unit * bytes_per_unit + (bytes_per_unit - 1 - byte_of_value)
    return abs_byte, bit_in_unit % 8


def value_bit_index(layout: Layout, k: int, width: int) -> int:
    """Which value bit the k-th field bit (position offset+k) feeds."""
    if layout.bit_order is BitOrder.LSB0:
        return k
    return width - 1 - k
