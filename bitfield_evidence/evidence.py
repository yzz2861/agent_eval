"""Extraction evidence: every value can be traced back to raw bit slices."""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .layout import FieldSpec


@dataclass(frozen=True)
class BitSlice:
    """The bits one byte contributed to a field value.

    ``bit_indices``/``positions``/``bits``/``value_bits`` are parallel
    tuples in extraction order.  ``excluded_bits`` lists the bit indices
    of the same byte that were read but masked out (padding or other
    fields) -- proof that undefined padding never entered the value.
    """

    byte_index: int
    bit_indices: tuple[int, ...]
    positions: tuple[int, ...]
    bits: tuple[int, ...]
    value_bits: tuple[int, ...]
    chunk_value: int
    excluded_bits: tuple[int, ...]


@dataclass(frozen=True)
class Evidence:
    """Full interpretation record for one extracted field value."""

    field: FieldSpec
    unit_bits: int
    byte_order: str
    bit_order: str
    slices: tuple[BitSlice, ...]
    raw_unsigned: int
    sign_bit: int | None
    value: int
    steps: tuple[str, ...]

    def render(self) -> str:
        f = self.field
        lines = [
            f"field {f.name!r}: offset={f.offset} width={f.width} {'signed' if f.signed else 'unsigned'}",
            f"  layout: unit={self.unit_bits}bits byte_order={self.byte_order} bit_order={self.bit_order}",
        ]
        for s in self.slices:
            bits = ",".join(str(b) for b in s.bits)
            excl = ",".join(str(b) for b in s.excluded_bits) or "-"
            lines.append(
                f"  byte[{s.byte_index}] bits[{','.join(map(str, s.bit_indices))}]"
                f" = {bits} -> value bits {s.value_bits}"
                f" (chunk=0x{s.chunk_value:x}, excluded/padding bits: {excl})"
            )
        lines.append(f"  raw unsigned = 0x{self.raw_unsigned:x} ({self.raw_unsigned})")
        lines.extend(f"  step: {step}" for step in self.steps)
        lines.append(f"  value = {self.value}")
        return "\n".join(lines)


def rederive(ev: Evidence) -> int:
    """Independently recompute the value from recorded slices only.

    Used to prove the evidence is sufficient to trace every value back
    to its original bit slices and interpretation steps.
    """
    raw = 0
    for s in ev.slices:
        for bit, vbit in zip(s.bits, s.value_bits, strict=True):
            if bit not in (0, 1):
                raise ValueError("recorded slice holds a non-bit")
            raw |= bit << vbit
    if raw != ev.raw_unsigned:
        raise AssertionError(f"slices re-assemble to 0x{raw:x}, evidence says 0x{ev.raw_unsigned:x}")
    if ev.field.signed and ev.sign_bit:
        return raw - (1 << ev.field.width)
    return raw
