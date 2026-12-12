# Pywasm: A WebAssembly interpreter written in pure Python.

A WebAssembly interpreter written in pure Python, no third-party libraries are used.

![img](./res/pywasm.jpg)

The `wasm` version currently in use is: [WebAssembly Specification, Release 2.0 (Draft 2025-04-25)](https://webassembly.github.io/spec/core/).

The `wasi` version currently in use is: [WASI Preview 1](https://github.com/WebAssembly/WASI/blob/main/legacy/README.md).

Also requires Python version >= 3.12.

# Installation

```sh
$ pip install pywasm
```

# Some simple examples

1. First we need a wasm module! Grab our `example/fibonacci/bin/fibonacci.wasm` file and save a copy in a new directory on your local machine.

2. Now, instantiate WebAssembly modules directly from underlying sources. This is achieved using the `Runtime.instance_from_file` method.

```py
import pywasm
pywasm.log.lvl = 1

runtime = pywasm.core.Runtime()
m = runtime.instance_from_file('example/fibonacci/bin/fibonacci.wasm')
r = runtime.invocate(m, 'fibonacci', [10])
print(f'fibonacci(10) = {r[0]}')
```

A brief description for `example`

|           File            |                             Description                              |
| ------------------------- | -------------------------------------------------------------------- |
| example/blake2b.py        | Blake2b hashing algorithm                                            |
| example/blake2b_direct.py | Make the hash result returned as a value, not as an output parameter |
| example/blake2b_iter.py   | A benchmarking example using the blake2b hash function               |
| example/blake2b_simd.py   | Use SIMD instructions to accelerate the blake2b hash function        |
| example/fibonacci.py      | Fibonacci, which contains loop and recursion                         |
| example/fibonacci_env.py  | Call python/native function in wasm                                  |
| example/forensics.py      | Record linear-memory sharing evidence                                |
| example/pi.py             | Calculate π using the agm algorithm                                  |
| example/wasi_httpbin.py   | Execute a wasi program and http get from <http://httpbin.org>        |
| example/wasi_ll.py        | Execute a wasi program and list information about a directory        |
| example/wasi_stdout.py    | Execute a wasi program and capture stdout                            |
| example/wasi_zen.py       | Execute a wasi program and print poem "The Zen of Python"            |

# Linear-memory sharing forensics

An import name is not a memory identity. `Runtime.imports['host']['buf']` is only a lookup path; the
actual binding is the `Extern` value stored there. Two instances share one linear memory only when the
memory slot they use is the same slot in the same store (and therefore the same `MemInst` object).

The same `host.buf` name can produce either result:

- one `Runtime` and one `allocate_memory` value bound to both instances: shared;
- two `Runtime` values, each with its own `allocate_memory` value: isolated;
- two distinct `Extern` objects that contain the same store address: duplicated binding, still shared.

`pywasm.forensics` runs controlled probes and records the concrete evidence instead of deciding from
the name. A record contains the current instance, the actual import (kind/store/address/object), every
read and write interval, and the page boundaries before and after `memory.grow`. A name-only question
returns `indeterminate` by design.

```py
from pywasm import forensics

wasm = forensics.build_probe_wasm()
shared = forensics.run_pair(wasm, 'shared')
isolated = forensics.run_pair(wasm, 'isolated')

print(shared.diagnosis.verdict)    # shared
print(isolated.diagnosis.verdict)  # isolated
print(forensics.diagnose_import_names('host', 'buf', 'host', 'buf').verdict)  # indeterminate
```

`run_matrix(wasm, count=256)` mixes isolated, shared and duplicated bindings and builds a JSON-ready
report. The report keeps metadata, bounded intervals and bounded-window digests; it never stores a copy
of a whole linear memory. The 256-pair report is intended to build in well under 250 ms. Instance labels
and load numbers are metadata only, so relabeling or changing load order does not change the relation.

`compare_execution_modes(wasm, count=256)` executes the same module digest twice, once with mixed
sharing and once with isolated bindings, and compares every pair. In the mixed execution, A's marker and
the extra page are visible in B only for the pairs whose actual store slot is shared.

`compare_relabeled_executions(wasm, count=256)` does the same item-by-item comparison with different
instance labels, load numbers and load order in the second execution. The sharing verdict and the
marker/growth observations stay identical because neither is derived from a load number.

```sh
$ python example/forensics.py
$ python -m pywasm.forensics --pairs 256 --compare-modes --compare-relabel --out forensics.json
```

# Test

```sh
$ python script/build_wabt.py # Download wabt tools at res/wabt.
$ python script/build_spec.py # Download spec tests at res/spec.
$ python script/build_wasi.py # Download wasi tests at res/wasi-testsuite.

$ python test/example.py      # Test example.
$ python test/forensics.py    # Test memory-sharing forensics.
$ python test/main.py         # Test main.
$ python test/spec.py         # Test spec.
$ python test/wasi.py         # Test wasi.
```

# Performance

Pywasm is an interpreter implemented using pure python and its standard library, capable of running on any python platform. Due to the inherent characteristics of python, you should not have overly high expectations for pywasm's performance.

However, pywasm's design makes it jit-friendly. Compared to cpython, pywasm's performance on [pypy](https://pypy.org/) can improve by approximately 10 times, significantly surpassing the average 3-fold improvement.

# Thanks

- [wagon](https://github.com/go-interpreter/wagon)
- [warpy](https://github.com/kanaka/warpy)
- [zstdpy](https://github.com/dholth/zstdpy)

# License

[MIT](./LICENSE)
