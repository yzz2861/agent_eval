"""Oracle extractor: independent bit-by-bit arithmetic, no struct/ctypes.

Every value is built one bit at a time from the recorded position
mapping, and sign extension is plain two's-complement arithmetic on the
*field width* (never on any container width).
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from .evidence import BitSlice, Evidence
from .layout import position_to_bit, value_bit_index

if TYPE_CHECKING:
    from .layout import FieldSpec, Layout


def extract_oracle(data: bytes, layout: Layout, fspec: FieldSpec) -> Evidence:
    if len(data) * 8 < fspec.offset + fspec.width:
        raise ValueError(f"{fspec.name}: field spans past end of {len(data)}-byte buffer")

    steps: list[str] = []
    per_byte: dict[int, dict[str, list[int]]] = {}
    raw = 0

    for k in range(fspec.width):
        pos = fspec.offset + k
        byte_idx, bit_idx = position_to_bit(layout, pos)
        bit = (data[byte_idx] >> bit_idx) & 1
        vbit = value_bit_index(layout, k, fspec.width)
        raw |= bit << vbit
        entry = per_byte.setdefault(
            byte_idx,
            {"bit_indices": [], "positions": [], "bits": [], "value_bits": []},
        )
        entry["bit_indices"].append(bit_idx)
        entry["positions"].append(pos)
        entry["bits"].append(bit)
        entry["value_bits"].append(vbit)

    slices: list[BitSlice] = []
    for byte_idx in sorted(per_byte):
        entry = per_byte[byte_idx]
        used = set(entry["bit_indices"])
        excluded = tuple(b for b in range(8) if b not in used)
        chunk = 0
        for bit, vbit in zip(entry["bits"], entry["value_bits"], strict=True):
            chunk |= bit << vbit
        slices.append(
            BitSlice(
                byte_index=byte_idx,
                bit_indices=tuple(entry["bit_indices"]),
                positions=tuple(entry["positions"]),
                bits=tuple(entry["bits"]),
                value_bits=tuple(entry["value_bits"]),
                chunk_value=chunk,
                excluded_bits=excluded,
            )
        )
        steps.append(
            f"byte[{byte_idx}] contributes chunk 0x{chunk:x} from bits {entry['bit_indices']} (padding masked out)"
        )

    steps.append(f"assemble {fspec.width} bits -> raw 0x{raw:x}")

    sign_bit: int | None = None
    value = raw
    if fspec.signed:
        sign_bit = (raw >> (fspec.width - 1)) & 1
        if sign_bit:
            value = raw - (1 << fspec.width)
            steps.append(
                f"sign bit (value bit {fspec.width - 1}) = 1 -> "
                f"two's-complement over {fspec.width} bits: "
                f"0x{raw:x} - 0x{1 << fspec.width:x} = {value}"
            )
        else:
            steps.append(f"sign bit (value bit {fspec.width - 1}) = 0 -> value stays {value}")
    else:
        steps.append("unsigned field: no sign extension")

    return Evidence(
        field=fspec,
        unit_bits=layout.unit_bits,
        byte_order=layout.byte_order.value,
        bit_order=layout.bit_order.value,
        slices=tuple(slices),
        raw_unsigned=raw,
        sign_bit=sign_bit,
        value=value,
        steps=tuple(steps),
    )
