"""Paired forward/reverse change planning (convenience alias module).

The canonical implementation lives in :mod:`dns.paired`; this module
re-exports its public API under the shorter ``pairing`` name and a few
natural aliases.
"""

from dns.paired import (
    CompensationAction,
    ConflictKind,
    ConflictSeverity,
    DeviceTarget,
    ExecutionReport,
    PairedChangePlanner,
    PairedConflict,
    PairedPlan,
    PairedPlanError,
    PlanStep,
    PlannedOperation,
    Precondition,
    PreconditionFailed,
    RecordSnapshot,
    StepState,
    UpdateApplyResult,
    ZoneRole,
    apply_update_to_zone,
    as_absolute_name,
    evaluate_preconditions,
    execute_plan,
    plan_paired_changes,
    resolve_owner_name,
    reverse_name_for_address,
)

# Natural alternative entry-point names.
plan_pair = plan_paired_changes
plan_paired = plan_paired_changes
build_paired_plan = plan_paired_changes
create_paired_plan = plan_paired_changes
PairedPlanner = PairedChangePlanner
PairPlanner = PairedChangePlanner
PairPlan = PairedPlan

__all__ = [
    "CompensationAction",
    "ConflictKind",
    "ConflictSeverity",
    "DeviceTarget",
    "ExecutionReport",
    "PairedChangePlanner",
    "PairedConflict",
    "PairedPlan",
    "PairedPlanError",
    "PairedPlanner",
    "PairPlanner",
    "PairPlan",
    "PlanStep",
    "PlannedOperation",
    "Precondition",
    "PreconditionFailed",
    "RecordSnapshot",
    "StepState",
    "UpdateApplyResult",
    "ZoneRole",
    "apply_update_to_zone",
    "as_absolute_name",
    "build_paired_plan",
    "create_paired_plan",
    "evaluate_preconditions",
    "execute_plan",
    "plan_pair",
    "plan_paired",
    "plan_paired_changes",
    "resolve_owner_name",
    "reverse_name_for_address",
]
