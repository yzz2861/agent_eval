# Read-only migration queue

`tools/migration_queue.py` builds an ordered queue for migrating a group of
Office documents to three endpoints with different read policies:

| endpoint | accepted source |
| --- | --- |
| `preview` | OOXML package; encrypted packages need a working preview key |
| `legal` | original encrypted container with a verified ECMA-376 Agile `dataIntegrity` HMAC |
| `offline` | genuinely encrypted container decryptable with a verified escrow key |

The planner uses msoffcrypto to classify the actual container. Encrypted OOXML
is still an OLE2 compound file with `EncryptionInfo` and `EncryptedPackage`
streams; the file suffix is not trusted. ECMA-376 Standard, RC4 and XOR do not
provide the Agile HMAC. XOR is obfuscation rather than encryption and is
rejected for offline recovery.

Backup capacity is counted by physical copy. Two catalog entries with the same
`(st_dev, st_ino)` are one copy, even if their names differ. A byte-identical
file on a different inode is a separate physical copy, but is flagged as a
content alias so the operator can reject the correlation if required.

## Run the bundled scenario

```bash
python -m examples.migration.demo build/migration-demo
```

This writes `build/migration-demo/report.md` and
`build/migration-demo/queue.json`. `build/` is ignored by Git. The scenario is
generated from the repository's encrypted fixtures and fresh Agile containers
in a temporary directory; no fixture is modified.

The report demonstrates three independently impossible limits and a relaxed
bundle that needs exactly two file substitutions:

- `contract.legal >= 2` with only one Agile contract
- `briefing.legal >= 2` with only one Agile briefing
- `workbook` needing three distinct usable copies when one alias is the same
  inode as `W1` and the legacy XOR workbook has no eligible endpoint

The relaxed bundle lowers `briefing.legal` to 1 and replaces two hardlink
aliases with independent physical copies: a fresh Agile workbook and a byte
copy of the original Agile contract container on a distinct inode. Zero- and
one-file repairs are shown to be infeasible; four two-file repairs exist, and
the chosen pair is the only one that leaves every original container in the
active batch.

## Plan from JSON

```bash
python -m tools.migration_queue plan \
  --roster roster.json \
  --policy policy.json \
  --out-dir build/my-migration
```

`roster.json`:

```json
{
  "copies": [
    {"copy_id": "W1", "category": "workbook", "path": "/vault/W1.xlsx", "key": "..."}
  ]
}
```

`policy.json`:

```json
{
  "name": "batch-2026-12",
  "deadline_minutes": 30,
  "requirements": [
    {"category": "workbook", "endpoint": "legal", "count": 1}
  ],
  "min_usable": {"workbook": 2}
}
```

The `key` field is for a local demonstration only. In production, pass key
references from an escrow service rather than literal passwords in JSON.

## Guarantees

- Sources are opened with `rb`; probes decrypt into `BytesIO`.
- Every queue entry says `source_open_mode: "rb"` and `source_write: false`.
- Writes target `migration-staging/<endpoint>/<copy_id>`, never the source path.
- The planner compares source size, mtime and SHA-256 before and after probing.
- One physical copy can fill at most one quota slot. Reusing a hardlink for a
  second backup is rejected with a certificate naming the duplicate inode.

Run the tests with:

```bash
python -m unittest tests.test_migration_queue -v
```
