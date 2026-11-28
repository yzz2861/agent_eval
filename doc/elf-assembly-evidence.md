# ELF firmware-assembly evidence plan

This plan defines a read-only evidence package for a firmware-assembly claim.
It uses ELF section and relocation interfaces, not the complete symbol table,
and keeps enough provenance for an external reviewer to decide the claim.

The package can prove **structure and references** in a relocatable object. It
cannot, by itself, prove that a final linked image was produced from that object.
That second claim also needs a final-artifact binding, a section-to-image map,
and proof that undefined symbols were resolved.

## Claim boundary

Write the claim as a finite, checkable statement before extracting data. A good
claim names all of the following:

- the artifact digest and ELF identity (`EI_CLASS`, `EI_DATA`, `e_type`,
  `e_machine`, `e_flags`);
- the target section by index, not only by name;
- the complete relocation set for that target, including the number of entries;
- the allowed relocation type codes and the ABI edition that defines them;
- the selected symbol rows and the expected binding, type, visibility, and
  defining section;
- whether the claim is about an `ET_REL` object, a linked image, or both.

Do not use section names as identity. ELF permits duplicate names, and names in
`.shstrtab` are conventions, not the semantic key. Use section indices and
`sh_type`/`sh_flags`; carry names only as human-readable labels.

## Minimum evidence model

The externally retained manifest should contain the following records. Keep raw
numeric values where an ABI enumeration could change meaning.

### ELF identity

`class`, `data_encoding`, `osabi`, `e_type`, `e_machine`, `e_flags`,
`e_shentsize`, `e_shnum`, `e_shstrndx`, and the whole-artifact SHA-256.

### Target section descriptor

`index`, `sh_name` (optional label), `sh_type`, `sh_flags` (raw bit mask),
`sh_addr`, `sh_offset`, `sh_size`, `sh_link`, `sh_info`, `sh_addralign`,
`sh_entsize`, and a digest of the section data. Disclose data bytes only when
the claim needs them; otherwise use a digest plus a bounded excerpt rule.

### Relocation section descriptor

`index`, `sh_type` (`SHT_REL`, `SHT_RELA`, or `SHT_RELR`), `sh_link`,
`sh_info`, `sh_offset`, `sh_size`, `sh_entsize`, entry count, and a digest of the
complete relocation table. Include every relocation section whose `sh_info`
points at the claimed target section. Do not stop at the first match.

### Relocation entry

For a `SHT_REL` or `SHT_RELA` entry, preserve at least:

- `entry_index`;
- raw `r_offset`, plus `offset_basis` (`section_relative` for an `ET_REL`
  section relocation; `virtual_address` for a dynamic relocation);
- raw `r_info`, decoded `r_info_sym` and `r_info_type`;
- `r_addend` when the section is `SHT_RELA`, otherwise the ABI rule for the
  implicit addend and a digest or excerpt of the bytes at `r_offset`;
- the target section index and the relocation section index;
- any architecture extension fields, such as MIPS `r_type2`, `r_type3`, and
  `r_ssym`.

For ELF32, `r_info_sym = r_info >> 8` and `r_info_type = r_info & 0xff`.
For ELF64, `r_info_sym = r_info >> 32` and
`r_info_type = r_info & 0xffffffff`. These are bit-layout rules, not a promise
that the type code means the same thing on two machines.

`SHT_RELR` entries carry locations, not per-entry symbol/type pairs. If the claim
depends on symbol references, RELR cannot supply that part of the evidence.

### Selected symbol rows

Disclose only symbols referenced by the claimed relocation entries, plus any
symbol that explicitly names the claimed target range. For each row retain:
`symbol_index`, `name` or a name commitment, `st_value`, `st_size`, `st_info`
(type and binding), `st_other` visibility, and `st_shndx`.

Also retain the symbol table descriptor (`index`, `sh_type`, `sh_offset`,
`sh_size`, `sh_entsize`, `sh_link`, `sh_info`) and a symbol-table commitment.
The descriptor lets a reviewer check entry sizing and index validity without
receiving the whole table. An optional row-level Merkle root and inclusion proof
lets the reviewer verify selected rows against that commitment.

### Decision record

Retain the claim identifier, manifest schema and verifier version, ABI/type-table
version, result (`PASS`, `FAIL`, or `INCONCLUSIVE`), machine-readable reasons,
and the signer or attestation reference. A manifest without a verified binding
to the artifact is an assertion, not independent evidence.

## Extraction procedure

1. Open the artifact read-only. Reject truncation, malformed section headers,
   out-of-range section indices, and inconsistent entry sizes before using any
   field.
2. Resolve the target section by index. Check that it is not `SHT_NULL` and that
   the claimed range `[sh_offset, sh_offset + sh_size)` is within the file (or is
   a legitimate `SHT_NOBITS` section).
3. Enumerate all sections, but select relocation candidates only by
   `isinstance(section, RelocationSection)` and `section['sh_info'] == target_index`.
   A name such as `.rel.text` is not sufficient, and multiple relocation sections
   may target one section.
4. For each candidate, verify `sh_link` resolves to a `SHT_SYMTAB` (or the ABI-
   allowed dynamic symbol table), and check that `sh_size % sh_entsize == 0` and
   `sh_entsize` matches the class-specific `Elf_Rel`/`Elf_Rela` size.
5. Decode every entry. Check `r_info_sym < symbol_count` and that `r_offset` is
   inside the target section for a section-relative relocation. For a raw
   address relocation, check it against the loadable segment or final-image map.
6. Collect all entries, not a representative sample. A subset cannot support a
   negative claim such as "there are no other references".
7. Record the complete set of referenced symbol indices. Fetch only those rows.
   If a row is needed to establish the target range (for example the function
   symbol that spans `.text`), fetch that row too.
8. Look up each relocation type against the exact machine, class, endianness,
   and ABI edition. Record whether the semantics are present, named but
   unsupported, or unknown.
9. Hash the artifact, the claimed sections, and the complete relocation tables.
   For a `SHT_REL` claim that needs the encoded result, preserve the exact bytes
   consumed by the implicit-addend rule. Sign the manifest or include a verified
   attestation reference.
10. Emit `INCONCLUSIVE`, never `PASS`, if a claimed target has an unmodeled
    relocation type, if a dynamic relocation is not attributable to the section,
    or if final-link closure is outside the supplied evidence.

A compact extraction skeleton using the library interfaces is:

```python
from elftools.elf.relocation import RelocationSection
from elftools.elf.sections import SymbolTableSection

target = elf.get_section(target_index)
relocation_sections = [
    section for section in elf.iter_sections()
    if isinstance(section, RelocationSection)
    and section['sh_info'] == target_index
]

for relsec in relocation_sections:
    symtab = elf.get_section(relsec['sh_link'])
    assert isinstance(symtab, SymbolTableSection)
    for reloc in relsec.iter_relocations():
        assert 0 <= reloc['r_offset'] < target['sh_size']
        symbol = symtab.get_symbol(reloc['r_info_sym'])
        # Record raw r_info, decoded type/symbol, addend rule, and bytes needed.
```

`RelocationHandler.find_relocations_for_section` is a convenience helper that
returns one matching relocation section. Evidence extraction should use the
enumeration above so that a second relocation section cannot be omitted.

## What may leave the supplier

| Material | Share | Reason |
| --- | --- | --- |
| ELF header tuple and whole-file digest | Yes | Needed to bind the claim and machine ABI. |
| Claimed section descriptors and data digests | Yes | Non-secret structural evidence. |
| Complete relocation tables for claimed sections | Yes | Required for completeness and positions. |
| Referenced symbol rows only | Yes, with names redacted if needed | Minimal attribution of references. |
| Name commitments instead of names | Optional | Supports integrity while reducing disclosure. |
| Entire `.symtab` and `.strtab` | No | Unnecessary and exposes unrelated symbols. |
| Full `.text` or debug data | Normally no | Use a digest, bounded relocation excerpts, or a separately approved proof. |
| Unneeded debug/section data | No | Excluded unless the claim names it. |

For `SHT_REL`, the implicit addend is in the bytes at the relocation site. If
those bytes are too sensitive to share, disclose the derived addend plus a keyed
or unkeyed digest and have a trusted verifier reproduce it. That is weaker than
sharing the exact word, because the external reviewer cannot independently
derive the addend. For an unknown relocation type, even the width of the needed
excerpt is unknown, so this shortcut is not available.

## Validated fixture A: x86-64 RELA

Fixture: `test/testfiles_for_readelf/gcc48-simple.o`, with source
`test/testfiles_for_readelf/gcc48-simple.src.c`.

Observed identity: ELF64, little-endian, `ET_REL`, `EM_X86_64`, `e_flags=0`,
22 sections, section-header entry size 64. The target section has:

| Field | Value |
| --- | --- |
| `.text` index | 1 |
| `sh_type` / `sh_flags` | `SHT_PROGBITS` / `0x6` (`ALLOC|EXECINSTR`) |
| `sh_offset` / `sh_size` / `sh_addralign` | `0x40` / `0x68` / 4 |
| `.rela.text` index | 2 |
| `sh_type` / `sh_entsize` | `SHT_RELA` / 24 |
| `sh_link` / `sh_info` | 20 (`SHT_SYMTAB`) / 1 (`.text`) |
| relocation count | `sh_size / sh_entsize = 0x60 / 24 = 4` |

Complete reference set for the target section:

| Entry | `r_offset` | raw `r_info` | type | sym | `r_addend` | symbol |
| --- | --- | --- | --- | --- | --- | --- |
| 0 | `0x14` | `0x000f00000002` | 2 (`R_X86_64_PC32`) | 15 | -4 | `bar` |
| 1 | `0x2a` | `0x000f00000002` | 2 (`R_X86_64_PC32`) | 15 | -4 | `bar` |
| 2 | `0x36` | `0x000f00000002` | 2 (`R_X86_64_PC32`) | 15 | -4 | `bar` |
| 3 | `0x43` | `0x001000000002` | 2 (`R_X86_64_PC32`) | 16 | -4 | `baz` |

Selected symbol rows (the rest of the 17-row table is not needed):

| Index | Name | `st_value` | `st_size` | Type / bind | `st_shndx` |
| --- | --- | --- | --- | --- | --- |
| 14 | `foo` | 0 | 104 | `STT_FUNC` / `STB_GLOBAL` | 1 |
| 15 | `bar` | 0 | 0 | `STT_NOTYPE` / `STB_GLOBAL` | `SHN_UNDEF` |
| 16 | `baz` | 0 | 0 | `STT_NOTYPE` / `STB_GLOBAL` | `SHN_UNDEF` |

The target is fully described by `foo` (`0x0..0x68`), and all four relocation
sites are inside that range. `R_X86_64_PC32` has a four-byte field and formula
`S + A - P`; its addend is explicit in this RELA section. The structure supports
the object-level claim "`foo` contains three PC32 references to `bar` and one to
`baz` at the listed positions".

It does **not** support "the firmware contains implementations of `bar` and
`baz`" or "the final image is complete": both symbols are `SHN_UNDEF`. Those
claims remain `INCONCLUSIVE` until link resolution or another object defining
them is supplied.

## Validated fixture B: ARM REL

Fixture: `test/testfiles_for_unittests/arm_reloc_unrelocated.o`, with source
`test/testfiles_for_unittests/arm_reloc_source.c`.

Observed identity: ELF32, little-endian, `ET_REL`, `EM_ARM`,
`e_flags=0x05000000` (EABI5), 10 sections, section-header entry size 40. The
target section has:

| Field | Value |
| --- | --- |
| `.text` index | 2 |
| `sh_type` / `sh_flags` | `SHT_PROGBITS` / `0x6` (`ALLOC|EXECINSTR`) |
| `sh_offset` / `sh_size` / `sh_addralign` | `0x34` / `0x1a0` / 4 |
| `.rel.text` index | 3 |
| `sh_type` / `sh_entsize` | `SHT_REL` / 8 |
| `sh_link` / `sh_info` | 9 (`SHT_SYMTAB`) / 2 (`.text`) |
| relocation count | `sh_size / sh_entsize = 0x38 / 8 = 7` |

Complete reference set for the target section:

| Entry | `r_offset` | raw `r_info` | type | sym | symbol |
| --- | --- | --- | --- | --- | --- |
| 0 | `0xc0` | `0x0000041c` | 28 (`R_ARM_CALL`) | 4 | `add` |
| 1 | `0xd8` | `0x0000071c` | 28 (`R_ARM_CALL`) | 7 | `sub` |
| 2 | `0xf0` | `0x0000061c` | 28 (`R_ARM_CALL`) | 6 | `mul` |
| 3 | `0x144` | `0x0000041c` | 28 (`R_ARM_CALL`) | 4 | `add` |
| 4 | `0x15c` | `0x0000071c` | 28 (`R_ARM_CALL`) | 7 | `sub` |
| 5 | `0x174` | `0x0000061c` | 28 (`R_ARM_CALL`) | 6 | `mul` |
| 6 | `0x18c` | `0x0000081c` | 28 (`R_ARM_CALL`) | 8 | `triple` |

Selected symbol rows (the rest of the nine-row table is not needed):

| Index | Name | `st_value` | `st_size` | Type / bind | `st_shndx` |
| --- | --- | --- | --- | --- | --- |
| 4 | `add` | `0x0` | 48 | `STT_FUNC` / `STB_GLOBAL` | 2 |
| 5 | `main` | `0x104` | 156 | `STT_FUNC` / `STB_GLOBAL` | 2 |
| 6 | `mul` | `0x60` | 52 | `STT_FUNC` / `STB_GLOBAL` | 2 |
| 7 | `sub` | `0x30` | 48 | `STT_FUNC` / `STB_GLOBAL` | 2 |
| 8 | `triple` | `0x94` | 112 | `STT_FUNC` / `STB_GLOBAL` | 2 |

The positions map cleanly onto the claimed functions: `triple` spans
`[0x94,0x104)` and owns the references at `0xc0`, `0xd8`, and `0xf0`; `main`
spans `[0x104,0x1a0)` and owns `0x144`, `0x15c`, `0x174`, and `0x18c`. All seven
targets are defined in section 2 and lie within `.text`. The object-level claim
"`triple` calls `add`, `sub`, and `mul`; `main` calls those three plus `triple`"
passes on the reference graph.

`R_ARM_CALL` is a REL type, so the addend is implicit in the four-byte
instruction word at each site. The metadata alone proves the positions and
symbol indices, but a reviewer needs the exact words plus the ARM ABI definition
to reproduce the encoded branch targets. This fixture intentionally excludes
`.rel.ARM.exidx` (five `R_ARM_PREL31` references at `0x0, 0x8, 0x10, 0x18,
0x20` to the `.text` section symbol). If the claim includes unwind metadata,
those entries and `.ARM.exidx` bytes become mandatory; the current claim is
limited to `.text`.

## Decision rules

- `PASS`: the artifact binding verifies; the target section exists with the
  claimed type/flags; every relocation section targeting it is included; entry
  counts and sizes validate; all offsets are in range; the referenced symbol set
  matches the claim; all required type semantics and implicit bytes are present.
- `FAIL`: any required structural relation is contradicted, such as an
  out-of-range relocation, a missing target, a `sh_link` that is not a symbol
  table, or a required symbol/reference that is absent.
- `INCONCLUSIVE`: a referenced relocation type has no exact ABI semantics, a
  dynamic relocation cannot be attributed through `sh_info`, `SHT_RELR` is being
  used to support a symbol-reference claim, the REL bytes needed for the addend
  are absent, or the claim extends to final-link closure without a final-image
  map.

An unknown type is not a failure of the firmware. It is a failure of the evidence
package to prove or disprove the affected part of the claim.

## Unknown relocation types: the missing evidence

The library can expose a numeric type and, for some machines, a display name.
Neither is enough to compute a relocation. The following evidence is missing
when a type is unknown to the reviewer or has no supported recipe:

1. The exact ABI and revision that defines the type code for this machine,
   class, and endianness.
2. The field address, width, alignment, endianness, and any instruction bit
   mask or split encoding.
3. The relocation expression, including whether the place `P` is section-
   relative or a virtual address, and whether overflow is wrapped or rejected.
4. The addend source: explicit `r_addend` for RELA, or the exact rule and bytes
   for extracting it from a REL site.
5. The symbol resolution value `S`, or the final address from a linker map if
   the claim concerns a linked image.
6. For MIPS composed entries, the meanings and order of `r_type2`, `r_type3`,
   and `r_ssym`; a zero primary type is not automatically a no-op when a later
   operation is non-zero.
7. For RELR, a separate symbol/type description; the format supplies only
   relative locations.

Without these, the reviewer can truthfully say only "an entry at offset X with
raw `r_info` R references symbol index S". The reviewer cannot establish the
field width, the associated instruction or data slot, the computed value, or
whether the reference implements the claimed call/data relationship. The proper
result is `INCONCLUSIVE`, with the raw entry and the missing items recorded.

Do not treat an unknown numeric zero as `NONE`. A no-op is a machine-specific ABI
meaning; this library deliberately recognizes only the known `NONE` codes for
each architecture. Also do not infer type semantics from a display name alone:
the name may exist while the application recipe is unsupported, for example an
x86-64 TLS relocation that is named but absent from the relocation handler's
recipe table.

A concrete check is `test/testfiles_for_unittests/tls_relocs_x64_gcc.o`. Its
`.rela.text` contains type 23, which the description layer names
`R_X86_64_TPOFF32`, while `RelocationHandler.apply_section_relocations` raises
`Unsupported relocation type: 23 (R_X86_64_TPOFF32) for x64`. The name alone
does not supply the missing field width, TLS address rule, or final-layout
evidence needed to adjudicate the affected claim.

## Final-assembly gap

The two fixtures are `ET_REL` objects. Their relocation entries are
section-relative and describe references to be consumed by a linker. If the
firmware claim concerns the final image, retain additionally:

- the final image digest and its ELF header/program headers;
- the section-to-segment and `sh_addr` mapping, or an equivalent linker map;
- proof that every required `SHN_UNDEF` symbol was resolved, and from which
  object/version;
- any dynamic relocation tags and `PT_DYNAMIC` data, because `sh_info == 0`
  relocations are not attributable to a section;
- a reproducible-build recipe or a signed linker record if the claim is about
  build provenance rather than only bytes and references.

These are not optional if the wording says "the firmware was assembled from ...".
They are outside the minimum object-level package and must be declared as such.
