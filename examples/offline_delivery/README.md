# Offline delivery approval example

This example separates the security preview from target installation.  The
preview records exactly what was verified, the approval is saved as JSON, and a
later offline delivery can only reuse that approval when the target entry still
matches exactly.

```console
PYTHONPATH=. python examples/offline_delivery/offline_delivery.py
```

The demo uses `LocalFakeReceiver`, an in-memory `FetcherInterface`, so no
network service is started and no remote state can change during the demo.

## Approval contents

Each approved target records:

- the targets role that supplied the entry and that role's verified version,
- the target path, length, and all target hashes, and
- the exact, absolute install path.

`deliver_offline()` first performs a normal TUF refresh and target hash
verification against the offline receiver.  It then checks the approval.  Valid
new metadata is not enough: a changed role version, changed target digest, or
changed install path raises `ApprovalMismatch`.  Targets that were not present
in the preview have no approval entry, so adding a target to the directory does
not make it inherit an existing approval.

## Demo sequence

1. Preview `app.txt` and save the approval JSON.  Nothing is installed.
2. Deliver the approval against the same repository state.
3. Publish valid v2 metadata that adds `extra.txt`.
4. The old approval cannot deliver `extra.txt` (no entry) or `app.txt` (role
   version changed), even though v2 metadata verifies successfully.
5. A fresh preview can approve `app.txt` only; `extra.txt` remains unapproved.

For a real offline handoff, put the exported metadata under `metadata/` and
targets under `targets/`, then load them with
`LocalFakeReceiver.from_directory()`.  The approval JSON can be transported
with the bundle and passed to `PreviewApproval.from_json()`.

