# Rotation Revocation Ledger

When a historical scan is sent out, the same fake credential often appears in several files.
Security operators need to know, per concrete occurrence, whether it has already been handled,
who owns it, and when it was first seen. The `write-off` command maintains a local, independent
rotation-attestation ledger on top of an existing baseline to answer exactly those questions.

The ledger is deliberately self-contained:

- It stores only hashed secret values and hashed attestations, never plaintext credentials or
  attestation tokens.
- It performs no network verification; attestations are test/fake values supplied on the
  command line.
- Every sign-off is restricted to an explicitly approved copy domain.

## Tracking Occurrences

Each occurrence gets a stable `instance_id` derived from its hashed secret, filename, and line
number. Two occurrences of the same fake credential in different files therefore become two
tracked instances, while re-running the command preserves owners, sign-offs, and the original
`first_seen_at` timestamp.

```bash
$ detect-secrets write-off .secrets.baseline \
      --ledger .secrets.revocation.json \
      --approved-domain rotation.example.com \
      --approved-domain backup.example.com
```

Occurrences that disappear from the baseline on a later run are removed from the ledger together
with any unfinished responsibility attached to them.

## Claiming and Signing Off

An instance must be claimed before it can be signed off, so that every disposition keeps a
responsible owner:

```bash
$ detect-secrets write-off .secrets.baseline --claim <instance-id> alice
$ detect-secrets write-off .secrets.baseline \
      --sign-off <instance-id> rotation.example.com fake-rotation-attestation
```

Sign-off fails when:

- the instance has no owner yet,
- the domain is not a valid fully-qualified domain name, or
- the domain is not included in the ledger's approved copy-domain list.

## Revocation Report

The report groups instances by credential hash and always includes a
`pending_responsibilities` section, even when it is empty. Unclaimed instances stay visible with
`owner=UNCLAIMED`, so the responsibility for handling them is never silently dropped from the
historical scan conclusion.

```bash
$ detect-secrets write-off .secrets.baseline --report          # human-readable
$ detect-secrets write-off .secrets.baseline --report --json   # machine-readable
```
