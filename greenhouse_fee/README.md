# Greenhouse fee CASE coverage analysis

This package is an additive, read-only analyzer for the greenhouse fee
interface.  It never edits `pypika.terms.Case`; the original builder object is
left byte-for-byte equivalent (the analyzer checks this and reports
`builder_preserved`).

## Supported condition subset

The analyzer gives exact interval answers for:

- `column <op> numeric_literal` where `<op>` is `<`, `<=`, `>`, `>=`, `=`, `<>`
  (the literal may be on either side; comparisons are normalized).
- `table.column BETWEEN a AND b` (treated as `column >= a AND column <= b`).
- `column IS NULL` / `column IS NOT NULL` (`isnull()`, `isnotnull()`,
  and `notnull()` which is `NOT isnull()`).
- Combinations of the above using `AND`, `OR`, and `NOT`.

Anything else is reported as an **unknown** region rather than guessed:
`LIKE`, `IN`, `EXISTS`, XOR, arithmetic or function expressions on either
side, column-to-column comparisons, non-numeric literals, and `= NULL`
comparisons.  The report includes the reason.

## SQL truth semantics

Each condition is partitioned into TRUE / FALSE / UNKNOWN over all numeric
values plus the `NULL` element:

- A comparison with `NULL` input is UNKNOWN, so the WHEN is not taken.
- `IS NULL` / `IS NOT NULL` are total and never UNKNOWN.
- Unsupported conditions are UNKNOWN over the whole domain.

This mirrors SQL three-valued logic and SQLite's CASE evaluation order.

## Report fields

For every WHEN the report prints:

- `source`: the condition SQL and the THEN result SQL/value.
- `intended`: points where the condition itself is TRUE.
- `reachable`: points where this WHEN actually returns its result after
  earlier WHEN branches have been evaluated first.
- `uncovered` / `uncovered_sources`: points this WHEN intends to handle but an
  earlier WHEN already claims, plus the ordinal(s) of those earlier WHENs.
  When `reachable` is empty and `intended` is non-empty the branch is marked
  **fully masked** and can never be returned.
- `unknown`: eligible points where the condition is UNKNOWN, with reasons
  (normally `NULL`, or an unsupported construct).

Global fields report what every WHEN covers together, the gaps that fall through
to `ELSE`/SQL `NULL`, and which WHENs are fully shadowed.

## Run

```bash
python -m greenhouse_fee                 # text report + SQLite verification
python -m greenhouse_fee --json          # machine-readable report
python -m greenhouse_fee --auto-samples  # probe both sides of every threshold
python -m greenhouse_fee --samples 'null,-1,0,2,5,10' --markdown report.md
```

The supplied `GREENHOUSE_SAMPLES` are actually inserted into an in-memory
SQLite table, the exact PyPika-generated CASE is executed, and each row is
compared against the static prediction (branch and result).  Mismatches are
reported explicitly.

## Demo scenario

The demo builder is intentionally the one described offline:

```sql
CASE
  WHEN temp_diff >= 5 THEN 'high'
  WHEN temp_diff >= 2 THEN 'mid'
  WHEN temp_diff >= 0 THEN 'low'
  WHEN temp_diff >= 0 THEN 'zero'    -- fully shadowed by the previous branch
  WHEN temp_diff < 0  THEN 'negative'
  ELSE 'unbilled'
END
```

Every numeric temperature difference is covered, but the `zero` tier is fully
masked by earlier branches, and `NULL` falls through to `ELSE`.
