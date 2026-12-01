"""
Compatibility entry point for the composite-index implementation.

The canonical implementation lives in :mod:`tinydb.indexes`; this module
re-exports its public classes and functions so code importing
``tinydb.index`` keeps working.
"""

from .indexes import (
    CompositeIndex,
    FieldPath,
    IndexOptimizer,
    IndexPlan,
    create_index,
    extract_conjuncts,
    normalize_field_paths,
    optimize_query,
    parse_index_spec,
    plan_query,
)

#: Short alias for the composite index class.
Index = CompositeIndex

__all__ = (
    'CompositeIndex',
    'Index',
    'IndexOptimizer',
    'IndexPlan',
    'FieldPath',
    'create_index',
    'extract_conjuncts',
    'normalize_field_paths',
    'optimize_query',
    'parse_index_spec',
    'plan_query',
)
