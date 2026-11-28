# Registry Contract Analysis

`dlint.registry` answers a release-review question that a normal lint rule
cannot: does a static configuration register only the packages that the
release contract allows?

The analysis is intentionally narrow. It follows values through literals,
module constants, and simple helper functions, and it finds registration
points expressed as function calls or registry container writes. If a value or
a registration site is outside that inferable subset, the result is
`needs-review`, never `proven`.

## What is proven

A registration is independently provable when the analysis can recover every
value at the registration point and the contract is fully resolved. The
following are in the inferable subset:

* String, integer, float, boolean, and `None` literals.
* Tuple, list, and set literals, including `+` concatenation and `*` repetition.
* Module-level constants and aliases such as `BASE = "acme.billing"` and
  `PACKAGES = (BASE, BASE + ".exports")`.
* Simple helper functions that assign local constants and return a value.
* Helper wrappers that call a registration function, including parameter
  propagation such as `install("acme.billing")` calling `register(package)`.
* Loops over a fully resolved literal container, such as
  `for package in PLUGIN_PACKAGES: register(package)`.
* Subscripts with a statically known index, such as `PACKAGES[1]`.
* Registry containers configured by name, including `REGISTRY.add(value)`,
  `REGISTRY.update(values)`, and `REGISTRY[key] = value`.

For a configured registration function, every positional argument and every
value-like keyword argument (`package`, `name`, `module`, `target`, and similar)
is treated as a registered object. Starred arguments are expanded from resolved
containers. Obvious control keywords such as `dry_run` and `priority` are
ignored. Registry container names may be supplied with `--registry`; initial
literal assignments, `add`, `append`, `extend`, `update`, `register`, `insert`,
and subscript writes are recognized.

The contract itself may be passed explicitly with `--allow`, or resolved from
a module constant/helper with `--allow-const`. Contract entries are package
prefixes by default: `acme.billing` allows `acme.billing` and
`acme.billing.invoices`. An entry ending in `.*` matches subpackages, and `*`
allows every package.

## What needs review

These forms are reported as `needs-review` because a static reader cannot
prove the final value or the call path:

* Values imported from another module, including `from acme.config import
  configured_packages`.
* Calls to functions that are not defined in the analyzed module, such as
  `load_allowed_packages()` or environment lookups.
* Function parameters at a registration point that has no statically known
  call site.
* Functions exposed as registration APIs but never called in the module.
* Conditional or loop values whose alternatives cannot be enumerated.
* Decorated value helpers, nested-function or class/instance method dispatch,
  `**kwargs` expansion, and dynamic attribute access. Calls whose target is
  selected through a literal such as `getattr(policy, 'register')` or
  `globals()['register']` are detected and sent to review.
* A contract that itself cannot be fully resolved. Every registration then
  needs review because an unknown allowlist entry could cover it.
* A file with no detected registration point. Absence of evidence is not proof
  that a release policy is correctly configured.

## Business-source fixtures

The fixtures under `tests/fixtures/registry/` are ordinary service
configuration, not Dlint-specific code. They show the intended split between
proof and review:

| Fixture | What it contains | Result |
| --- | --- | --- |
| `proven_constants.py` | Two literal registrations checked against a literal allowlist | `proven` |
| `proven_function_flow.py` | A wrapper and a loop passing module constants into `register` | `proven` |
| `violation_extra_package.py` | One literal registration outside the allowlist | `violation` |
| `needs_review_dynamic.py` | Imported package list plus an externally-called wrapper | `needs-review` |
| `needs_review_contract.py` | Allowlist loaded by a function from another module | `needs-review` |

The tests in `tests/test_registry.py` assert the status and the exact values
for each fixture. They also cover registry container writes, unreached
wrappers, JSON output, and command-line exit codes.

## CLI

```
python -m dlint.registry \
    --allow-const ALLOWED_PACKAGES \
    --register register \
    --registry REGISTRY \
    release_policy.py
```

Use `--allow PACKAGE` instead of `--allow-const` when the contract lives
outside the source file. Both options accept repeated values or a comma
separated list. If both are supplied, `--allow` is used. `--allow-const` may
name a module constant or a zero-argument local helper that returns one.
`--register` and `--registry` are also repeatable.

Exit codes are suitable for a release gate:

| Code | Meaning |
| --- | --- |
| `0` | Every registration is inside the resolved contract |
| `1` | At least one registration is outside the contract |
| `2` | At least one registration or the contract needs human review |
| `3` | A file could not be read or parsed |

`--exit-zero` always returns `0`; `--json` emits a machine-readable report
with the status, counts, contract, findings, value sources, and notes.

## Library API

```python
import dlint

report = dlint.registry.analyze(
    source,
    register_functions=('register',),
    registry_names=('REGISTRY',),
    allow_constant='ALLOWED_PACKAGES',
)

assert report.status in (
    dlint.registry.PROVEN,
    dlint.registry.VIOLATION,
    dlint.registry.NEEDS_REVIEW,
)

for finding in report.findings:
    print(finding.lineno, finding.status, finding.value, finding.reason)
    for source in finding.sources:
        print(source.kind, source.label, source.lineno)
```

`findings[n].sources` is the provenance chain, for example constant
assignment -> name reference -> helper parameter -> registration argument.
This is the evidence a reviewer needs when a result is not `proven`.

For lower-level use, `dlint.scope.ModuleScope` exposes the same resolution
engine. `resolve_name` and `evaluate` return a `Resolution` containing
concrete values and `Unresolved` reasons. `dlint.scope.expand_resolution`
flattens resolved containers into their registered elements.

## Design rule

The analysis never executes the target module. When the syntax leaves room for
more than one value, or when a value crosses a module boundary, it records an
`Unresolved` reason and the caller must review that registration. This keeps a
release gate from turning a gap in static analysis into a false approval.
