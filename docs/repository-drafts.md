# Explicit repository draft transactions

`tuf.repository` provides an optimistic transaction API for metadata editing.
The API is intentionally explicit: a draft reads and signs metadata, then
validates its frozen read set immediately before the store publishes a new
generation.

## Model

A `MetadataDraft` has three phases:

1. **Read and edit.** `draft.read(role)` records the role version and SHA-256
   digest of the exact stored bytes. `draft.edit...()` methods make changes to
   private copies.
2. **Sign.** `draft.sign(role)` serializes the signed payload, signs it, and
   freezes both the payload and its digest. Later edits do not rewrite that
   signed payload; they must be signed again intentionally.
3. **Commit.** `draft.commit()` rechecks every frozen read record inside the
   store lock, validates that the resulting snapshot/timestamp/delegation graph
   is complete and client-verifiable, and atomically publishes one new
   generation.

The store commit is a compare-and-swap: both the read-set comparison and the
generation swap happen under the store lock. A conflict therefore cannot be
hidden by a later writer.

## Conflict handling

`commit()` raises `DraftConflict` without changing any signed payload or
version. The exception provides:

- `conflicts`: per-role expected and actual version/digest records
- `re_sign`: the minimal ordered closure of already-signed roles whose
  signatures are invalidated by the conflict
- `retry()`: a fresh draft that reuses every signed payload outside `re_sign`
  byte-for-byte

For example, if two maintainers edit different delegated targets roles, both
must update the shared snapshot. If the second commit conflicts, its delegated
targets signature is still valid: only `snapshot` and `timestamp` are in
`re_sign`.

```python
draft = repo.draft()
with draft.edit_targets("team-a") as targets:
    targets.targets["a.txt"] = TargetFile.from_data("a.txt", data)
draft.sign("team-a")
draft.update_snapshot()
draft.sign("snapshot")
draft.update_timestamp()
draft.sign("timestamp")

try:
    draft.commit()
except DraftConflict as conflict:
    retry = conflict.retry()  # team-a payload/signature is unchanged
    retry.update_snapshot()
    retry.sign("snapshot")
    retry.update_timestamp()
    retry.sign("timestamp")
    retry.commit()
```

## Stores and interruption

`MemoryStore` and `FileStore` are standard-library stand-ins for application
storage:

- Each successful commit publishes an immutable generation.
- Older generations remain readable for versioned client requests.
- `FileStore` publishes by atomically replacing its `CURRENT` pointer after
  every file in the generation has been written and fsynced.
- An interrupted commit raises `CommitInterrupted` before publication. The
  previous generation remains current and verifiable; orphan generation files
  are never served by versioned fetches.

`StoreFetcher` serves a store directly to `tuf.ngclient.Updater`, so tests can
verify every published state with the normal client workflow. `FileRepository`
and `InMemoryRepository` are convenience `StoreRepository` implementations.

## Invariants enforced at commit

- A changed targets role requires a new snapshot referencing its exact version,
  length and digest.
- A changed snapshot requires a new timestamp referencing its exact version,
  length and digest.
- Top-level and delegated signatures are verified against the resulting
  delegation graph.
- Root updates are verified by both the previous and new root, and root versions
  increase by exactly one.
- Expired metadata is rejected.
- A store never replaces a payload under an existing version; a same-version
  rewrite is only allowed when the signed payload is byte-identical (for
  example, an additional threshold signature).
