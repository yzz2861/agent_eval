# Offline score ledger report

Generated: 2026-11-28T20:39:39Z

## Summary

| Metric | Value |
| --- | --- |
| Submissions | 19 |
| Claims | 10 |
| Components | 6 |
| Duplicate submissions removed | 6 |
| Duplicate share | 31.6% |
| Chain representatives | 13 |
| Same-source repeat entries | 2 |
| Independent source chains | 12 |
| Verified independent claims | 1 |
| Suspected copies | 1 |
| Conflicting claims | 1 |
| Unverified claims | 0 |
| Unclaimed sources | 11 |
|   of which roots | 7 |
| Unresolved parents | 1 |
| Invalid vectors | 1 |

## Quarterly risk counts

Risk bands are unified across CVSS versions using the v3/v4 thresholds. Native severity is shown separately for audit.

### Components (highest risk per component)

| Highest risk band | Components |
| --- | --- |
| None | 0 |
| Low | 0 |
| Medium | 0 |
| High | 2 |
| Critical | 3 |
| Unscored | 1 |

### Deduplicated claims (highest risk per claim)

| Highest risk band | Deduplicated claims |
| --- | --- |
| None | 0 |
| Low | 0 |
| Medium | 1 |
| High | 5 |
| Critical | 3 |
| Unscored | 1 |

### Component detail

| Component | Highest band | Score | Native severity | Claims | Submissions | Dup removed | Independent roots |
| --- | --- | --- | --- | --- | --- | --- | --- |
| busybox | Critical | 9.8 | Critical | 2 | 2 | 0 | 2 |
| glibc | Critical | 9.8 | Critical | 2 | 3 | 1 | 2 |
| openssl | Critical | 9.3 | Critical | 2 | 8 | 5 | 2 |
| curl | High | 7.5 | High | 1 | 2 | 0 | 2 |
| nginx | High | 7.5 | High | 2 | 3 | 0 | 3 |
| zlib | Unscored |  |  | 1 | 1 | 0 | 1 |

## Claim deduplication

| Component | Claim | Independence | Chains | Subs | Dup | Versions | Highest | Band |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| busybox | CVE-2026-3001 | single_source | 1 | 1 | 0 | 3.1 | 9.8 | Critical |
| busybox | CVE-2026-3002 | single_source | 1 | 1 | 0 | 3.1 | 7.3 | High |
| curl | CVE-2026-5001 | conflicting | 2 | 2 | 0 | 2.0, 4.0 | 7.5 | High |
| glibc | CVE-2026-2001 | single_source | 1 | 2 | 1 | 3.0 | 9.8 | Critical |
| glibc | CVE-2026-2002 | single_source | 1 | 1 | 0 | 4.0 | 8.5 | High |
| nginx | CVE-2026-4001 | suspected_copy | 2 | 2 | 0 | 3.1 | 7.5 | High |
| nginx | CVE-2026-4002 | single_source | 1 | 1 | 0 | 4.0 | 6.9 | Medium |
| openssl | CVE-2026-1001 | verified_cross_version | 2 | 6 | 4 | 3.1, 4.0 | 9.3 | Critical |
| openssl | CVE-2026-1002 | single_source | 1 | 2 | 1 | 2.0 | 7.8 | High |
| zlib | CVE-2026-6001 | single_source | 1 | 1 | 0 |  |  | Unscored |

## Source chain evidence

| Component | Claim | Root | Selected type | Selected entry | Depth | Vector | Score | Band | Subs | Selected chain path |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| busybox | CVE-2026-3001 | vendor:ghost:advisory-99 (missing) | relay | sub-011 | 1 | 3.1 | 9.8 | Critical | 1 | agent:relay-46 <- vendor:ghost:advisory-99 |
| busybox | CVE-2026-3002 | vendor:acme:advisory-21 | original | sub-012 | 0 | 3.1 | 7.3 | High | 1 | vendor:acme:advisory-21 |
| curl | CVE-2026-5001 | vendor:acme:advisory-33 | original | sub-016 | 0 | 2.0 | 7.5 | High | 1 | vendor:acme:advisory-33 |
| curl | CVE-2026-5001 | vendor:globex:advisory-20 | original | sub-017 | 0 | 4.0 | 6.9 | Medium | 1 | vendor:globex:advisory-20 |
| glibc | CVE-2026-2001 | vendor:initech:advisory-9 | original | sub-008 | 0 | 3.0 | 9.8 | Critical | 2 | vendor:initech:advisory-9 |
| glibc | CVE-2026-2002 | vendor:globex:advisory-8 | original | sub-010 | 0 | 4.0 | 8.5 | High | 1 | vendor:globex:advisory-8 |
| nginx | CVE-2026-4001 | vendor:acme:advisory-30 | original | sub-013 | 0 | 3.1 | 7.5 | High | 1 | vendor:acme:advisory-30 |
| nginx | CVE-2026-4001 | vendor:globex:advisory-12 | original | sub-014 | 0 | 3.1 | 7.5 | High | 1 | vendor:globex:advisory-12 |
| nginx | CVE-2026-4002 | vendor:initech:advisory-15 | original | sub-015 | 0 | 4.0 | 6.9 | Medium | 1 | vendor:initech:advisory-15 |
| openssl | CVE-2026-1001 | vendor:acme:advisory-17 | correction | sub-004 | 1 | 3.1 | 9.1 | Critical | 5 | human:qas-7 <- vendor:acme:advisory-17 |
| openssl | CVE-2026-1001 | vendor:globex:advisory-3 | original | sub-005 | 0 | 4.0 | 9.3 | Critical | 1 | vendor:globex:advisory-3 |
| openssl | CVE-2026-1002 | vendor:acme:advisory-17 | original | sub-006 | 0 | 2.0 | 7.8 | High | 2 | vendor:acme:advisory-17 |
| zlib | CVE-2026-6001 | vendor:acme:advisory-40 | original | sub-018 | 0 |  |  | Unscored | 1 | vendor:acme:advisory-40 |

## Unclaimed sources

| Source | Reason | Root | Type | Subs | Claims |
| --- | --- | --- | --- | --- | --- |
| vendor:ghost:advisory-99 | missing_parent | yes | unknown | 1 | CVE-2026-3001 |
| vendor:acme:advisory-21 | no_owner | yes | original | 1 | CVE-2026-3002 |
| vendor:acme:advisory-40 | no_owner | yes | original | 1 | CVE-2026-6001 |
| vendor:globex:advisory-12 | no_owner | yes | original | 1 | CVE-2026-4001 |
| vendor:globex:advisory-20 | no_owner | yes | original | 1 | CVE-2026-5001 |
| vendor:globex:advisory-3 | no_owner | yes | original | 1 | CVE-2026-1001 |
| vendor:globex:advisory-8 | no_owner | yes | original | 1 | CVE-2026-2002 |
| agent:relay-42 | no_owner | no | relay | 1 | CVE-2026-1001 |
| agent:relay-44 | no_owner | no | relay | 1 | CVE-2026-1002 |
| agent:relay-45 | no_owner | no | relay | 1 | CVE-2026-2001 |
| agent:relay-46 | no_owner | no | relay | 1 | CVE-2026-3001 |

## Data quality

| Severity | Code | Submission | Source | Message |
| --- | --- | --- | --- | --- |
| warning | invalid_vector | sub-018 | vendor:acme:advisory-40 | submission sub-018 has an invalid vector: CVSS3MandatoryError: Missing mandatory metrics "A" |
| warning | unresolved_parent | sub-011 | agent:relay-46 | source agent:relay-46 references missing parent vendor:ghost:advisory-99 |
