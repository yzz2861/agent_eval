"""Convenience alias for the deactivation-plan entry point.

Canonical implementation: :mod:`deactivation_plan`.
"""

from deactivation_plan import *  # noqa: F401,F403
from deactivation_plan import (
    CycleDetectedError,
    DeactivationPlan,
    EdgeKey,
    PlannedAction,
    RelationshipGraph,
    SampleProject,
    SubmissionResult,
    build_plan,
    main,
    preview_project_retirement,
    retire_project,
    submit_plan,
    submit_project_retirement,
)

__all__ = [
    'CycleDetectedError', 'DeactivationPlan', 'EdgeKey', 'PlannedAction',
    'RelationshipGraph', 'SampleProject', 'SubmissionResult', 'build_plan',
    'main', 'preview_project_retirement', 'retire_project', 'submit_plan',
    'submit_project_retirement',
]

if __name__ == '__main__':
    raise SystemExit(main())
