"""Cross-check cstruct's compiled and interpreted paths against an
independent bit-operation oracle, and record interpretation evidence.

The oracle (:mod:`bitfield_evidence`) extracts every field bit by bit
with its own position mapping and plain two's-complement sign
extension.  The expected values below are computed with a third,
independent one-liner, so all three readers are checked against plain
arithmetic -- never against each other alone.
"""

from __future__ import annotations

import random

import pytest

from bitfield_evidence import (
    extract_oracle,
    layout_from_struct,
    place_field,
    rederive,
    trace_value,
)
from dissect.cstruct.cstruct import cstruct


def type_name(unit_bits: int, signed: bool) -> str:
    return f"{'int' if signed else 'uint'}{unit_bits}"


def expected_value(raw: int, width: int, signed: bool) -> int:
    """Plain two's-complement sign extension over the field width."""
    if signed and raw >= (1 << (width - 1)):
        return raw - (1 << width)
    return raw


class Harness:
    """Load one cdef once, read many buffers with both cstruct paths."""

    def __init__(self, cdef: str, name: str, endian: str) -> None:
        self.classes = {}
        for compiled in (False, True):
            cs = cstruct(endian=endian)
            cs.load(cdef, compiled=compiled)
            self.classes["compiled" if compiled else "interpreted"] = getattr(cs, name)
        self.layout = layout_from_struct(self.classes["interpreted"])

    def read(self, data: bytes, field: str) -> dict[str, int]:
        return {path: int(getattr(cls(data), field)) for path, cls in self.classes.items()}


def offsets_for(unit_bits: int, width: int) -> list[int]:
    hi = unit_bits - width
    candidates = {0, 1, unit_bits // 4, unit_bits // 2, hi - 1, hi}
    return sorted(c for c in candidates if 0 <= c <= hi)


def raws_for(width: int) -> range | list[int]:
    if width <= 8:
        return range(1 << width)  # exhaustive over every field bit pattern
    sign = 1 << (width - 1)
    return sorted({0, 1, sign - 1, sign, sign + 1, (1 << width) - 1, 0xA5A5 & ((1 << width) - 1)})


def check(harness: Harness, field: str, raw: int, width: int, signed: bool, fill: int) -> None:
    fspec = harness.layout.field(field)
    data = place_field(harness.layout, fspec, raw, fill=fill)
    want = expected_value(raw, width, signed)

    evidence = extract_oracle(data, harness.layout, fspec)
    assert evidence.value == want, f"oracle: {data.hex()} got {evidence.value} want {want}"
    assert rederive(evidence) == want, "evidence must re-assemble to the same value"

    for path, got in harness.read(data, field).items():
        assert got == want, f"{path}: {fspec} raw={raw:#x} fill={fill:#02x} data={data.hex()} got {got} want {want}"

    if fill == 0x00:
        # With zero padding the written image must reproduce the input
        for cls in harness.classes.values():
            assert cls(data).dumps() == data


@pytest.mark.parametrize("unit_bits", [8, 16, 32, 64])
@pytest.mark.parametrize("endian", ["<", ">"])
@pytest.mark.parametrize("signed", [False, True])
@pytest.mark.parametrize("width", list(range(1, 9)))
def test_paths_match_oracle_small(unit_bits: int, endian: str, signed: bool, width: int) -> None:
    name = type_name(unit_bits, signed)
    for offset in offsets_for(unit_bits, width):
        pad = f"{name} _pad : {offset};" if offset else ""
        harness = Harness(f"struct fw {{ {pad} {name} v : {width}; }};", "fw", endian)
        for raw in raws_for(width):
            for fill in (0x00, 0xFF):
                check(harness, "v", raw, width, signed, fill)


@pytest.mark.parametrize("unit_bits", [8, 16, 32, 64])
@pytest.mark.parametrize("endian", ["<", ">"])
@pytest.mark.parametrize("signed", [False, True])
@pytest.mark.parametrize("width", [9, 12, 13, 16, 20, 24, 31, 32, 48, 63, 64])
def test_paths_match_oracle_wide(unit_bits: int, endian: str, signed: bool, width: int) -> None:
    if width > unit_bits:
        pytest.skip("width exceeds storage unit")
    name = type_name(unit_bits, signed)
    for offset in offsets_for(unit_bits, width):
        pad = f"{name} _pad : {offset};" if offset else ""
        harness = Harness(f"struct fw {{ {pad} {name} v : {width}; }};", "fw", endian)
        for raw in raws_for(width):
            for fill in (0x00, 0xFF):
                check(harness, "v", raw, width, signed, fill)


FW_CDEF = """
struct fw {
    uint8   tag;
    int8    version : 4;
    int8    mode : 4;
    int16   temperature : 12;
    int16   _pad0 : 4;
    uint16  sequence;
    int32   altitude : 20;
    int32   _pad1 : 12;
    uint32  crc;
};
"""


@pytest.mark.parametrize("endian", ["<", ">"])
def test_firmware_struct_random_buffers(endian: str) -> None:
    """A firmware-style struct mixing regular fields and signed bit fields."""
    harness = Harness(FW_CDEF, "fw", endian)
    size = len(harness.classes["interpreted"])
    rng = random.Random(0xF17E)
    bit_fields = list(harness.layout.fields)
    for _ in range(200):
        data = rng.randbytes(size)
        obj = {path: cls(data) for path, cls in harness.classes.items()}
        for fspec in bit_fields:
            evidence = extract_oracle(data, harness.layout, fspec)
            assert rederive(evidence) == evidence.value
            for path, o in obj.items():
                got = int(getattr(o, fspec.name))
                assert got == evidence.value, (
                    f"{path}: {fspec.name} data={data.hex()} got {got} oracle {evidence.value}"
                )
        # Both paths must round-trip their own reads
        for o in obj.values():
            again = type(o)(o.dumps())
            for fspec in bit_fields:
                assert int(getattr(again, fspec.name)) == int(getattr(o, fspec.name))


def test_trace_value_renders_full_evidence() -> None:
    """Every value can be traced back to its bit slices and the steps taken."""
    harness = Harness("struct fw { int16 v : 12; };", "fw", "<")
    text = trace_value(b"\xbc\x0a", harness.layout, "v")
    assert "width=12" in text
    assert "byte_order=little" in text
    assert "bit_order=lsb0" in text
    assert "byte[0]" in text
    assert "byte[1]" in text
    assert "excluded/padding bits" in text
    assert "0xabc - 0x1000 = -1348" in text
    assert "value = -1348" in text


def test_padding_never_enters_value() -> None:
    """The same field bits with different padding must give the same value."""
    harness = Harness("struct fw { int8 v : 4; };", "fw", "<")
    fspec = harness.layout.field("v")
    for raw in range(16):
        values = set()
        for fill in (0x00, 0xFF, 0xA5):
            data = place_field(harness.layout, fspec, raw, fill=fill)
            evidence = extract_oracle(data, harness.layout, fspec)
            assert evidence.slices[0].excluded_bits  # padding bits were seen and masked out
            values.add(evidence.value)
            for got in harness.read(data, "v").values():
                values.add(got)
        assert values == {expected_value(raw, 4, True)}
