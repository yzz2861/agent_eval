# Ledger Surrogate-Key Migration Verification

- Status: **passed**
- Started: 2026-12-06T16:36:06+00:00
- Finished: 2026-12-06T16:36:11+00:00
- Database: /Users/bill/.local/share/domain-feedback/codex/workers/W13/tmp/ledger-surrogate-verification-9ij1vp1b/ledger-verification.sqlite

## Migration Records

| State | Revision | Compatible writes | Rollback allowed |
| --- | --- | --- | --- |
| state_0_natural_baseline | 0001_natural_ledger | False | True |
| state_1_compatible_dual_write | 0001_natural_ledger | False | True |
| state_1_compatible_dual_write | 0002_compatible_surrogate | True | True |
| state_2_surrogate_final | 0001_natural_ledger | False | True |
| state_2_surrogate_final | 0002_compatible_surrogate | True | True |
| state_2_surrogate_final | 0003_finalize_surrogate | False | True |

## Side-by-Side Value Comparisons

| Step | Natural key | Amount cents | Title | Status | Updated at | Surrogate id | Match |
| --- | --- | ---: | --- | --- | --- | ---: | --- |
| 01-backfill-same-record | LEDGER-2026-001 | 12500 | 年度台账首笔 | OPEN | 2026-12-07T00:00:00Z | 1 | True |
| 02-old-write | LEDGER-2026-001 | 12800 | 旧入口更新金额 | POSTED | 2026-12-07T00:01:00Z | 1 | True |
| 03-new-write | LEDGER-2026-001 | 13250 | 新入口更新金额 | POSTED | 2026-12-07T00:02:00Z | 1 | True |
| 04-old-write-again | LEDGER-2026-001 | 13999 | 旧入口再次改状态 | CLOSED | 2026-12-07T00:03:00Z | 1 | True |
| 05-new-write-again | LEDGER-2026-001 | 14000 | 新入口最终兼容值 | CLOSED | 2026-12-07T00:04:00Z | 1 | True |
| 06-old-insert-propagates | LEDGER-2026-002 | 500 | 旧进程新增台账 | OPEN | 2026-12-07T00:05:00Z | 2 | True |
| 07-new-insert-propagates | LEDGER-2026-003 | 750 | 新进程新增台账 | OPEN | 2026-12-07T00:06:00Z | 3 | True |
| 08-final-preserves-converged-record | LEDGER-2026-001 | 14000 | 新入口最终兼容值 | CLOSED | 2026-12-07T00:04:00Z | 1 | True |
| 09-final-new-write-visible-to-natural-query | LEDGER-2026-001 | 15000 | 代理键收尾后的 canonical 记录 | CLOSED | 2026-12-07T00:07:00Z | 1 | True |
| 10-rollback-old-write-restored | LEDGER-2026-001 | 16000 | 回滚后旧入口恢复 | CLOSED | 2026-12-07T00:09:00Z | 1 | True |
| 11-rollback-new-write-restored | LEDGER-2026-001 | 16100 | 回滚后新入口恢复 | CLOSED | 2026-12-07T00:10:00Z | 1 | True |

## Assertions

- PASS: state 0 Alembic revision is natural baseline
- PASS: state 0 records baseline policy with rollback allowed
- PASS: state 0 old natural write is visible to old query script
- PASS: state 0 surrogate entry is explicitly unavailable
- PASS: state 1 compatible revision records compatible writes
- PASS: state 1 compatible revision records rollback allowed
- PASS: state 1 six bidirectional synchronization triggers exist
- PASS: 01-backfill-same-record: natural and surrogate entries agree
- PASS: backfilled surrogate id is stable at 1
- PASS: 02-old-write: natural and surrogate entries agree
- PASS: 03-new-write: natural and surrogate entries agree
- PASS: 04-old-write-again: natural and surrogate entries agree
- PASS: 05-new-write-again: natural and surrogate entries agree
- PASS: 06-old-insert-propagates: natural and surrogate entries agree
- PASS: old-insert receives surrogate id 2
- PASS: 07-new-insert-propagates: natural and surrogate entries agree
- PASS: new-insert receives surrogate id 3 and appears in old table
- PASS: finalization script refuses without --confirm
- PASS: state 2 Alembic revision is surrogate final
- PASS: state 2 record marks finalization as non-compatible-write
- PASS: state 2 removes shadow surrogate table and sync triggers
- PASS: 08-final-preserves-converged-record: natural and surrogate entries agree
- PASS: finalization preserves surrogate id 1
- PASS: 09-final-new-write-visible-to-natural-query: natural and surrogate entries agree
- PASS: old primary-key contract is rejected after explicit finalization
- PASS: rejected legacy write does not change canonical record
- PASS: rollback gate requires confirmation
- PASS: downgrade restores compatible revision and triggers
- PASS: 10-rollback-old-write-restored: natural and surrogate entries agree
- PASS: 11-rollback-new-write-restored: natural and surrogate entries agree
- PASS: finalization can be reapplied after rollback without data loss
- PASS: all revisions can downgrade to empty migration baseline
- PASS: every side-by-side comparison matched

## Explicit Cutover and Rollback

- Legacy strict write code: legacy_primary_key_contract_retired
- Refinalized revision after rollback: 0003_finalize_surrogate
- Full downgrade check database: /Users/bill/.local/share/domain-feedback/codex/workers/W13/tmp/ledger-surrogate-verification-9ij1vp1b/full-rollback-check/full-rollback.sqlite
