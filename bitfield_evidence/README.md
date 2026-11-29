# bitfield_evidence — bit-field interpretation evidence

A small toolkit for pinning down *why* a bit field reads differently
under different read paths (e.g. positive in one, negative in another).
It records, for every extracted value, the full interpretation evidence:
byte order, bit order, field width, sign extension and the exact bit
slices the value was assembled from — so every value can be traced back
to the raw bits and the steps that produced it.

## Readers under test, and the oracle

* `dissect.cstruct` **interpreted** path (`BitBuffer`) and **compiled**
  path (generated code) are the two implementations under test, driven
  through `bitfield_evidence.cstruct_bridge`.
* `bitfield_evidence.oracle` is the ground-truth **oracle**: it extracts
  every field bit by bit with its own position mapping and does sign
  extension as plain two's-complement arithmetic over the *field width*.
  It shares no arithmetic with either implementation.

## Position model

A buffer is a sequence of storage units of `unit_bits` bits (8/16/32/64),
each read as one integer honouring `byte_order`. A field occupies global
bit positions `offset .. offset + width - 1`; position `q` within a unit
is bit `q` of the unit's integer value under LSB0 bit order, or bit
`unit_bits - 1 - q` under MSB0. Fields may cross byte boundaries inside a
unit; chunks are combined in position order. Bits of a unit not covered
by any field are *padding*: undefined, and never part of a field value
(the evidence lists them per byte as `excluded/padding bits`).

## Evidence example

```python
from bitfield_evidence import read_cstruct, trace_value

values, layout = read_cstruct("struct fw { int16 v : 12; };", "fw", b"\xbc\x0a")
# {'interpreted': {'v': -1348}, 'compiled': {'v': -1348}}
print(trace_value(b"\xbc\x0a", layout, "v"))
```

```
field 'v': offset=0 width=12 signed
  layout: unit=16bits byte_order=little bit_order=lsb0
  byte[0] bits[0,1,2,3,4,5,6,7] = 0,0,1,1,1,1,0,1 -> value bits (0, 1, 2, 3, 4, 5, 6, 7) (chunk=0xbc, excluded/padding bits: -)
  byte[1] bits[0,1,2,3] = 0,1,0,1 -> value bits (8, 9, 10, 11) (chunk=0xa00, excluded/padding bits: 4,5,6,7)
  raw unsigned = 0xabc (2748)
  step: byte[0] contributes chunk 0xbc from bits [0, 1, 2, 3, 4, 5, 6, 7] (padding masked out)
  step: byte[1] contributes chunk 0xa00 from bits [0, 1, 2, 3] (padding masked out)
  step: assemble 12 bits -> raw 0xabc
  step: sign bit (value bit 11) = 1 -> two's-complement over 12 bits: 0xabc - 0x1000 = -1348
  value = -1348
```

`bitfield_evidence.rederive(evidence)` re-assembles the value from the
recorded slices alone, proving the evidence is sufficient for trace-back.

## Findings that this harness pinned down

Cross-checking both cstruct paths against the oracle (exhaustive for
widths 1–8 over every bit pattern, sampled up to 64 bits, both byte
orders, padding poisoned with 0xff) found, and the fixes verified:

* **Signed bit fields were never sign-extended** — both paths returned
  the unsigned bit pattern. Minimal counterexample: `int8 a : 1;` with
  byte `0x01` read as `+1` where C semantics give `-1`
  (`tests/test_bitfield_signed.py`).
* **Negative bit field values could not be written** — the raw unit
  pattern (e.g. `0xff`) did not fit the signed pack format
  (`'b' format requires -128 <= number <= 127`). Values are now masked
  to the field width and the unit pattern is converted to its signed
  value before packing.

Padding never enters a field value: the same field bits with padding
poisoned to all-ones must yield the same value
(`test_padding_never_enters_value`).
