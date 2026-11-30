macro_permissions
=================

`macro_permissions` combines two independent facts before allowing macros:

1. **Static project identification** from oletools: every VBA project found in
   the document, including projects in embedded OLE objects and additional
   OOXML parts.
2. **Caller-provided signature verification**: the approval or rejection
   conclusion for each project.

Approval is per project, never per document.  If one project is approved, any
other project in the same document still needs its own explicit approval.

## Statuses

| Status | Meaning |
|---|---|
| `allowed` | Every detected VBA project has an explicit approval, and no macro content is left uncovered. |
| `no_projects` | No VBA projects or XLM macros were found. |
| `known_unauthorized` | At least one project is explicitly known to be unauthorized (invalid, untrusted, revoked, unsigned, ...). |
| `coverage_incomplete` | At least one detected project has no usable verification result, or XLM/VBA macro content cannot be attributed to an approvable project. |
| `project_missing` | The caller supplied verification for a project that static identification did not find in the document. |

`coverage_incomplete` is not the same as `known_unauthorized`: it means there is no
evidence of trust, not that the project is known to be bad.  Both deny the
document by default.  `project_missing` also fails closed because stale or
misdirected evidence must not authorize projects that are actually present.

## Python API

```python
from oletools.macro_permissions import (
    evaluate_macro_permissions,
    identify_vba_projects,
)

projects = identify_vba_projects("sample.docm")
for project in projects:
    print(project.project_id, project.name)

statement = evaluate_macro_permissions("sample.docm", {
    "word/vbaProject.bin::PROJECT": {
        "status": "approved",
        "signer": "CN=Approved Publisher",
    },
    "word/vbaProject2.bin::PROJECT": {
        "status": "untrusted",
        "reason": "publisher is not in the allowlist",
    },
})

print(statement.allowed)       # False
print(statement.status)        # "known_unauthorized"
print(statement.explain())     # human-readable permission statement
```

Project IDs have the form `<part>::<project stream>`.  For a top-level OLE
file there is no part, so the ID is just the PROJECT stream path such as
`PROJECT`.  A project name can also be used as a selector when it is unique in
the document.  An ambiguous name does not approve all matching projects; it
leaves them uncovered.

Verification values may be a boolean, a status string, or a dictionary with
`status`/`verdict`/`result` plus optional `reason` and `signer` fields.  Positive
statuses include `approved`, `trusted`, `valid` and `verified`.  Negative
statuses include `denied`, `untrusted`, `invalid`, `revoked` and `unsigned`.
Unknown or error statuses produce `coverage_incomplete`.

## Command line

```text
olemacroperm sample.docm --signatures conclusions.json
olemacroperm sample.docm --signatures conclusions.json --json
```

`conclusions.json` may contain either a mapping from project selector to
verification, or a list of verification dictionaries.  The command exits with
0 when the statement allows macros, 1 when it denies them, and 2 on error.

The module and command only parse the document statically.  They never execute
macros.
