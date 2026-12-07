"""Quota-named aliases for the run-voucher admission control.

The freeze-period voucher pool is the durable per-group quota gate used by
the night-shift handover workflow; this module exposes the same
implementation under quota-oriented names.
"""
from huey.vouchers import *  # noqa: F401,F403
from huey.vouchers import (  # noqa: F401
    ClaimResult as QuotaClaimResult,
    ReconciliationReport as QuotaReconciliationReport,
    RULE_CONSUME as QUOTA_RULE_CONSUME,
    RULE_REUSE as QUOTA_RULE_REUSE,
    Voucher as QuotaTicket,
    VoucherConfigurationError as QuotaConfigurationError,
    VoucherError as QuotaError,
    VoucherExhausted as QuotaExhausted,
    VoucherHuey as QuotaHuey,
    VoucherManager as QuotaManager,
    VoucherPolicy as QuotaPolicy,
    VoucherPool as QuotaPool,
    VoucherSqliteStorage as QuotaSqliteStorage,
    VoucherWait as QuotaWait,
    create_voucher_huey as create_quota_huey,
    reconcile_vouchers as reconcile_quotas,
)

Quota = QuotaPool
