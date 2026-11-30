# Interface length-parameter review

`pycparser.interface_review` compares a generated C interface header against
caller-supplied definitions (a reference header or a JSON target model).  It is
pure static analysis: input is only read and parsed.  No C preprocessor,
compiler, linker or generated binary is invoked, and no input is executed.
`#include` directives are recorded but never followed, so the review is limited
to declarations explicitly provided by the caller.

## Benign unit difference (locatable testimony)

The generated wrapper calls its input length `in_bytes`, while the reference ABI
defines it as an element count.  The types agree, so the release is still
`pass`, but the unit difference is reported with both source locations and the
original source line:

```
python -m pycparser.interface_review \
  --interface examples/interface_review/generated.h \
  --definitions examples/interface_review/reference.h
```

Relevant output:

```
Verdict: PASS (1 matched, 0 mismatched, 0 unresolved, 1 warning)

[OK] GEN_READ  (generated.h:8:5 -> reference.h:7:5)
  matched via alias: GEN_READ -> read
  - [warning] length_unit_mismatch: length in_bytes is measured in bytes in the interface but elements in the target
      interface generated.h:8:46  int GEN_READ(const unsigned char *in, size_t in_bytes,
        interface unit=bytes (name-token); size_t in_bytes
      definition reference.h:8:41  int read(const unsigned char *in, size_t in_count,
        definition unit=elements (name-token); size_t in_count
```

Each evidence record carries `file`, `line`, `column`, `excerpt`, the detected
`unit`, and how it was found (`name-token`, `annotation`, or `model`), so the
claim can be checked without trusting the tool.

## Parameter reordering

`generated_reordered.h` keeps the same types but swaps the input/output pairs.
This is an ABI-semantic error even when the positional type list is unchanged:

```
python -m pycparser.interface_review \
  --interface examples/interface_review/generated_reordered.h \
  --definitions examples/interface_review/reference.h
```

The report contains `parameter_reordered` with the `i -> j` moves and evidence
for every moved parameter.

## JSON target model

A model can make units authoritative and can declare symbol aliases:

```
python -m pycparser.interface_review \
  --interface examples/interface_review/generated.h \
  --model examples/interface_review/model.json --format json
```

Model shape:

```json
{
  "aliases": {"GEN_READ": "read"},
  "functions": {
    "read": {
      "return": "int",
      "params": [
        {"name": "in", "type": "const unsigned char *"},
        {"name": "in_count", "type": "size_t", "length": true, "unit": "elements"}
      ]
    }
  }
}
```

`unit` is normalized to `bytes`, `elements`, `chars`, `bits`, `words`, `units`,
or `pages`.  Without a model, units are inferred only from explicit annotations
(`/* @unit bytes */`, `/* unit: elements */`) or conservative name tokens.
Ambiguous names such as `len`, `length` and `size` deliberately stay unknown;
comparing one against a known unit produces `length_unit_unverified`, not a
guess.

## Verdict and exit codes

* `pass` (exit 0): every interface function has a compatible target and there
  are no errors.  Warnings such as unit differences may still be present.
* `fail` (exit 1): a type/arity mismatch, parameter reordering, conflicting
  declaration, or parse/tool error.
* `incomplete` (exit 2): at least one declaration has no target definition; it
  is kept `unresolved` rather than assumed correct.
* `--fail-on error|warning|never` changes the non-zero threshold; tool errors
  always exit 4.

## Scope and limits

The checker only sees declarations in the supplied text.  It does not follow
`#include`, read system headers, evaluate function bodies or call sites, or
resolve conditional compilation against an external build environment.  Those
limitations are reported as diagnostics, and an unknown target is always
`unresolved`, never `pass`.

pycparser needs typedef names to parse declarations.  When the reviewed text
does not define common fixed-width names, the tool adds small parser shims
(for example `size_t -> unsigned long` on the LP64 model).  These are parsing
aids, not inferred ABI definitions; pass `--prelude` with the caller's real
typedefs when the target platform uses a different model.

Reordering detection uses parameter names, types and units.  An unnamed target
prototype can therefore hide a swap of identically typed parameters; provide a
JSON model with names (and `length_for`) when that distinction matters.
