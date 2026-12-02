"""Domain-oriented compatibility entry point.

The canonical implementation is deactivation_plan.py; this module re-exports
its full public API (models, graph, planner and CLI) under the name
project_retirement for callers that prefer the feature-oriented import.
"""

from deactivation_plan import __all__ as _canonical_all
from deactivation_plan import *  # noqa: F401,F403

__all__ = list(_canonical_all)

if __name__ == '__main__':
    from deactivation_plan import main

    raise SystemExit(main())
