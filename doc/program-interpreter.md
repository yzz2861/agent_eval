# Reading a program interpreter without loading the binary

An ELF executable may contain a `PT_INTERP` segment. The segment stores the
path of the program interpreter (the dynamic loader) that the kernel is asked
to invoke. **pyelftools** can read this declaration without executing, mapping,
or writing the inspected file:

``` python
from elftools.elf.elffile import ELFFile

with open(path, 'rb') as stream:        # read-only, no exec/mmap
    elf = ELFFile(stream)
    for segment in elf.iter_segments(type='PT_INTERP'):
        print(segment.get_interp_name())
```

`ELFFile` parses bytes; it does not load the object into a process. Avoid
passing a stream opened for writing, and do not run the inspected file merely
to learn its interpreter. `ELFFile.load_from_path` is also read-only, but it
installs a loader for supplementary object files; use the explicit `open(...)`
form above when the audit must open only the ELF file itself.

## What `PT_INTERP` does and does not prove

The path in `PT_INTERP` is a **declaration**, not deployment evidence. It does
not prove that the path exists, that it points at a trusted loader, or that a
deployment containing it was approved. The path is also not required to be
absolute, and an absolute path does not identify a deployment root by itself.

Two facts must therefore be kept separate:

1. **Loader-layer entry declaration exists**: the ELF has a `PT_INTERP`
   segment. This is established by parsing the ELF.
2. **An approved deployment holds**: a deployment system approved a particular
   root and material. This comes from deployment evidence or an approval
   record, never from the ELF parser.

A synthetic ELF can exercise the first fact, but it cannot establish the
second. Code must not turn `PT_INTERP` presence into an approval decision.

## Exact attribution with a caller-supplied inventory

`elftools.elf.interp` matches the declared path against a deployment inventory
provided by the caller. It never scans the host filesystem, follows symlinks,
or guesses that an absolute path belongs to a root.

The manifest is JSON with this shape:

``` json
{
  "deployment_approved": true,
  "roots": [
    {
      "name": "blue",
      "files": ["/opt/app/bin/tool", "/lib64/ld-linux-x86-64.so.2"]
    },
    {
      "name": "green",
      "files": ["/opt/app/bin/tool"]
    }
  ]
}
```

- `roots[].files` is the caller's directory listing for that root. Paths are
  normalized with POSIX rules; a leading `/` is ignored so that
  `/lib64/ld.so` and `lib64/ld.so` denote the same root-relative file.
- A root with no `files` key is **not** an empty root. It is missing
  material, because the caller did not supply an inventory for it.
- `deployment_approved` is an optional boolean copied verbatim into the
  result. `null` or an absent key means no approval record was supplied. The
  parser never sets it from `PT_INTERP`.

Usage:

``` python
from elftools.elf.interp import (
    InterpreterStatus, assess_deployment, load_manifest)

manifest = load_manifest('deployment.json')
result = assess_deployment('/srv/blue/opt/app/bin/tool', manifest)

if result.status is InterpreterStatus.ATTRIBUTED:
    print('interpreter belongs to', result.attributed_root)
```

## Result statuses

| Status | Meaning |
| --- | --- |
| `NO_INTERPRETER` | The ELF has no `PT_INTERP` segment. No attribution is attempted. |
| `ATTRIBUTED` | Exactly one complete inventory lists the declared path. `attributed_root` names that root. |
| `MULTIPLE_CANDIDATES` | The ELF declares more than one `PT_INTERP` path, or more than one complete inventory lists the declared path. `candidate_roots` lists the roots that matched, if known. |
| `INSUFFICIENT_MATERIAL` | No manifest or roots were supplied, at least one root has no inventory, or the declared path is absent from every complete inventory. Exact attribution cannot be established. |

`detail` gives the concrete reason. `declared_interpreters` contains every
path parsed from the ELF. `loader_declaration_present` is true exactly when
that tuple is non-empty. `deployment_approved` mirrors the manifest and is
independent of both.
