python-json-patch
=================

[![PyPI version](https://img.shields.io/pypi/v/jsonpatch.svg)](https://pypi.org/project/jsonpatch/)
[![Supported Python versions](https://img.shields.io/pypi/pyversions/jsonpatch.svg)](https://pypi.org/project/jsonpatch/)
[![Build Status](https://github.com/stefankoegl/python-json-patch/actions/workflows/test.yaml/badge.svg?branch=master)](https://github.com/stefankoegl/python-json-patch/actions/workflows/test.yaml)
[![Coverage Status](https://coveralls.io/repos/github/stefankoegl/python-json-patch/badge.svg?branch=master)](https://coveralls.io/github/stefankoegl/python-json-patch?branch=master)

Applying JSON Patches in Python
-------------------------------

Library to apply JSON Patches according to
[RFC 6902](https://datatracker.ietf.org/doc/html/rfc6902)

See the [tutorial](https://python-json-patch.readthedocs.io/en/latest/tutorial.html)
for examples.

* Website: https://github.com/stefankoegl/python-json-patch
* Repository: https://github.com/stefankoegl/python-json-patch.git
* Documentation: https://python-json-patch.readthedocs.io/
* PyPI: https://pypi.org/project/jsonpatch/
* CI: https://github.com/stefankoegl/python-json-patch/actions
* Coveralls: https://coveralls.io/github/stefankoegl/python-json-patch

String append extension
-----------------------
`JsonPatchWithAppend` is a drop-in replacement for `JsonPatch` with a
non-RFC string `append` operation. Its `from_diff()` method sends only the
new suffix when an object member's string grows. `JsonPatch`, `make_patch()`
and `apply_patch()` retain their standard RFC 6902 behavior.

See the [tutorial](https://python-json-patch.readthedocs.io/en/latest/tutorial.html#string-append-extension)
for examples.
Both sender and receiver must support the extension.

Ordering concurrent patches
---------------------------

When two collaborators each produce a patch against the same document, all
of their `test` operations can hold on the original document even though an
array `move` (or `add`/`remove`) in one patch shifts the indices referenced
by the other patch's later paths. `jsonpatch.analyze_patch_order()` queries
the composable ordering of two or more patches, marks cross-patch
dependencies and command pairs that cannot be swapped in both orders, and
returns a `PatchOrderReport` carrying a path-rewritten `merged` `JsonPatch`
that applies to the original document:

    import jsonpatch

    report = jsonpatch.analyze_patch_order([patch_a, patch_b], document=doc)
    report.commutative             # True for disjoint, unrelated edits
    report.dependencies            # e.g. /parts/1/id -> /parts/0/id
    report.order_sensitive_pairs   # commands not interchangeable raw
    report.merged.apply(doc)       # the applicable merged patch

    merged = jsonpatch.merge_patches([patch_a, patch_b], document=doc)

`JsonPatch` also provides `analyze_order(other, document=doc)` and
`merge_with(other, document=doc)`. The `jsonpatch-order` console script prints
the merged patch, or the full analysis with `--report`:

    jsonpatch-order base.json patch-a.json patch-b.json --report

`verify_parts_drawing.py` exercises one unrelated-edit group and one
array-move dependency group on a parts drawing; the merged patches and
report are written to `verify_output/`.

Type hints
----------
jsonpatch ships type stubs (in the `jsonpatch-stubs` directory, as
jsonpatch.py is a single-file module), so type checkers such as mypy and
pyright work with it without further setup. JSON documents are typed as `Any`.

When changing the public API of jsonpatch.py, update
`jsonpatch-stubs/__init__.pyi` as well. These check that both agree, and that
typical usage in `typetests/usage.py` type-checks:

    pip install mypy .
    python -m mypy.stubtest --mypy-config-file pyproject.toml jsonpatch
    cd typetests && mypy --config-file ../pyproject.toml usage.py

Running tests
-------------
    pip install -r requirements.txt -r requirements-dev.txt
    python tests.py

Running external tests
----------------------
To run external tests (such as those from https://github.com/json-patch/json-patch-tests) use ext_tests.py

    ./ext_tests.py ../json-patch-tests/tests.json

Running property-based tests
----------------------------
Property-based tests using [Hypothesis](https://hypothesis.readthedocs.io/)
are in property_tests.py.

    pip install hypothesis
    python property_tests.py

Set `HYPOTHESIS_PROFILE=thorough` to run many more examples.
