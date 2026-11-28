# Offline score ledger example

`offline-score-ledger.jsonl` is a small, synthetic ledger used by the
`cvss_source_chain` command. It demonstrates the provenance cases that matter
for the quarterly report:

* several agents submit the same vendor advisory, including one direct
  same-source repeat;
* relays point at the source they copied, including relay-to-relay chains;
* a human correction supersedes the original score inside its chain;
* a second vendor independently scores the same CVE with another CVSS version;
* two declared roots carry an identical vector (possible copy);
* two declared roots disagree on the risk band (conflict);
* a relay points at a source that was never entered (unresolved parent);
* one offline entry contains an invalid vector.

Generate the report:

```
cvss_source_chain examples/offline-score-ledger.jsonl \
    -f markdown -o examples/offline-score-report.md
cvss_source_chain examples/offline-score-ledger.jsonl \
    -f json -o examples/offline-score-report.json
```

Use `--strict` to make the command fail when a data-quality warning is present
(invalid vector, unresolved parent, missing claim id, conflicting owner, or
similar). Without `--strict`, warnings are included in the report and the
entry still contributes when it has a usable score.

## Record schema

The canonical fields are:

| Field | Required | Meaning |
| --- | --- | --- |
| `submission_id` | yes | Unique id of this offline entry. |
| `component` | yes | Product/package being scored. |
| `claim_id` | recommended | Stable claim key, normally a CVE or advisory id. Without it the analyzer falls back to the vector or summary. |
| `source_id` | yes | Identity of the source artifact, not the submitting agent. Multiple submissions of one source share it. |
| `source_type` | yes | `original`, `relay` or `correction`. |
| `derived_from` | for relays/corrections | `source_id` of the upstream source. |
| `owner` | no | Person/team that has claimed the source. Missing means unclaimed. |
| `agent_id` | no | Agent that submitted this entry. Used for audit, not for deduplication. |
| `vector` | recommended | CVSS v2, v3.0, v3.1 or v4.0 vector. Red Hat `score/vector` notation is also accepted. |
| `summary` | no | Human-readable risk summary. Only used when `claim_id` is missing. |
| `observed_at` | no | ISO-8601 timestamp. Used to choose the latest correction/original. |

Useful aliases are accepted for imports (for example `product`, `cve`,
`parent_source_id`, `claimed_by`, `cvss_vector`, `submitted_at`). CSV input may
use the same column names.

## Counting rules

* Every submission is assigned to a source chain root by following
  `derived_from` to the original source. A missing upstream source becomes an
  unresolved root so duplicate relays are still grouped together.
* One claim is one `(component, claim_id)` pair. Submissions from the same chain
  are collapsed to one chain representative, so repeated agent submissions and
  relays do not inflate the quarterly count.
* `chain_representatives` counts one representative per claim/root pair, while
  `independent_sources` counts distinct roots across all claims. A single root
  may support several claims, so these two totals can differ.
* Within a chain, a `correction` is authoritative, then an `original`, then a
  `relay`; ties use the latest `observed_at`.
* Across independent chains supporting the same claim, the highest unified risk
  band (then the highest base score) feeds the quarterly report.
* The report contains both component-level highest-risk counts and
  claim-level highest-risk counts. The former answers "how many components have
  this quarterly risk", the latter answers "how many deduplicated findings".
* `verified_independent` and `verified_cross_version` mean at least two chains
  have valid vectors and agree on the unified risk band. `suspected_copy` means
  two declared roots submitted the exact same normalized vector. `conflicting`
  means independent roots disagree on the risk band. `unverified` means at
  least one root has no valid vector.
* The JSON report includes a `submissions` array with every entry's chain root,
  chain path, selected/collapsed status, same-source repeat flag, and vector
  validation result. This is the audit trail for the aggregate counts.

Native severities are preserved in the report. Cross-version comparisons use a
unified band because CVSS v2 does not have a `Critical` severity even at 10.0.
