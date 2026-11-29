"""Regression tests for signed bit-field interpretation.

Each case is a minimal counterexample for a discrepancy that was found
between the compiled path, the interpreted path and C semantics (signed
bit fields were read as unsigned, and negative values could not be
written back).  The independent bit-operation oracle and the exhaustive
cross-checks live in ``bitfield_evidence`` and ``test_bitfield_oracle.py``.
"""

from __future__ import annotations

from dissect.cstruct.cstruct import cstruct
from tests.util import verify_compiled


def test_signed_bitfield_minimal(cs: cstruct, compiled: bool) -> None:
    """Minimal counterexample: a 1-bit signed field read as +1 instead of -1."""
    cdef = "struct fw { int8 a : 1; };"
    cs.load(cdef, compiled=compiled)

    assert verify_compiled(cs.fw, compiled)
    assert len(cs.fw) == 1

    assert cs.fw(b"\x01").a == -1
    assert cs.fw(b"\x00").a == 0
    # Undefined padding bits must never enter the field value
    assert cs.fw(b"\x81").a == -1
    assert cs.fw(b"\x80").a == 0


def test_signed_bitfield_sign_extension_width(cs: cstruct, compiled: bool) -> None:
    """Sign extension must use the field width, not the storage unit width."""
    cdef = "struct fw { int8 a : 4; };"
    cs.load(cdef, compiled=compiled)

    assert verify_compiled(cs.fw, compiled)

    assert cs.fw(b"\x08").a == -8  # field sign bit set
    assert cs.fw(b"\x88").a == -8  # same field bits, padding poisoned
    assert cs.fw(b"\x07").a == 7  # largest positive value
    assert cs.fw(b"\xf0").a == 0  # padding alone must not flip the sign


def test_signed_bitfield_cross_byte(cs: cstruct, compiled: bool) -> None:
    """A 12-bit signed field crossing a byte boundary inside a 16-bit unit."""
    cdef = "struct fw { int16 v : 12; };"
    cs.load(cdef, compiled=compiled)

    assert verify_compiled(cs.fw, compiled)

    obj = cs.fw(b"\xbc\x0a")
    assert obj.v == -1348  # raw 0xabc, sign-extended over 12 bits
    assert obj.dumps() == b"\xbc\x0a"

    assert cs.fw(b"\xbc\xfa").v == -1348  # padding poisoned


def test_signed_bitfield_big_endian(compiled: bool) -> None:
    """Big-endian storage units consume bits most-significant-first."""
    cdef = "struct fw { int16 a : 4; int16 b : 12; };"
    cs = cstruct(endian=">")
    cs.load(cdef, compiled=compiled)

    assert verify_compiled(cs.fw, compiled)

    obj = cs.fw(b"\xf0\x01")
    assert obj.a == -1  # top 4 bits 0b1111
    assert obj.b == 1  # low 12 bits 0x001
    assert obj.dumps() == b"\xf0\x01"


def test_signed_bitfield_roundtrip(cs: cstruct, compiled: bool) -> None:
    """Negative values must survive a read/write round trip."""
    cdef = """
    struct fw {
        int8   a : 3;
        int8   b : 5;
        uint8  c : 4;
        int8   d : 4;
        int16  e : 12;
        int16  f : 4;
    };
    """
    cs.load(cdef, compiled=compiled)

    assert verify_compiled(cs.fw, compiled)

    buf = b"\xff\x0f\x0f\xff\xff"
    obj = cs.fw(buf)
    assert (obj.a, obj.b, obj.c, obj.d, obj.e, obj.f) == (-1, -1, 15, -1, -1, -1)
    # Writing used to fail: the raw unit pattern 0xff did not fit the signed
    # pack format of int8 ('b' format requires -128 <= number <= 127)
    assert obj.dumps() == buf

    obj = cs.fw(b"\x00\x00\x00\x00\x00")
    assert (obj.a, obj.b, obj.c, obj.d, obj.e, obj.f) == (0, 0, 0, 0, 0, 0)
    assert obj.dumps() == b"\x00\x00\x00\x00\x00"
