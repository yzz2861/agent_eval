#!/usr/bin/env python

from __future__ import (
    absolute_import,
    division,
    print_function,
    unicode_literals,
)

import ast

from . import base
from .. import tree


def guard_events(function_node):
    """Collect guard and exit events within a function's own scope.

    Returns a tuple of (kind, node) pairs in source order, where
    kind is one of:

    * "assert": a removable check, stripped under "python -O"
    * "raise": an independent restriction, kept under "python -O"
    * "exit": a sensitive exit, i.e. a non-empty "return" statement

    Nested function and class scopes are not entered: the analysis is
    intentionally limited to the function's own control flow. This
    function is pure and has no side effects.
    """
    events = []

    def callback(node):
        if isinstance(node, ast.Assert):
            events.append(("assert", node))
        elif isinstance(node, ast.Raise):
            events.append(("raise", node))
        elif isinstance(node, ast.Return) and tree.non_empty_return(node):
            events.append(("exit", node))

    tree.walk_callback_same_scope(function_node, callback)

    return tuple(sorted(
        events,
        key=lambda event: (event[1].lineno, event[1].col_offset)
    ))


def check_evidence(events, optimized):
    """Map each sensitive exit to the checks guarding it.

    The optimized flag models the optimization switch: when true,
    "assert" statements are stripped (as under "python -O") and
    contribute no evidence. Returns a dict mapping each exit node to
    the tuple of guard nodes preceding it in source order. This
    function is pure and has no side effects.
    """
    evidence = {}
    guards = []

    for kind, node in events:
        if kind == "raise":
            guards.append(node)
        elif kind == "assert" and not optimized:
            guards.append(node)
        elif kind == "exit":
            evidence[node] = tuple(guards)

    return evidence


class BadAssertGuardUseLinter(base.BaseLinter):
    """This linter looks for sensitive exits whose only guard is an
    "assert" statement. Assertions are removed when Python runs with
    optimization ("python -O"), so a required check placed in an
    "assert" silently disappears in optimized runs. Exits backed by an
    independent restriction, e.g. an explicit "raise", are not
    reported again.
    """
    off_by_default = False

    _code = 'DUO139'
    _error_tmpl = 'DUO139 sensitive exit guarded only by "assert" removed under optimization'

    def visit_FunctionDef(self, node):
        self.generic_visit(node)

        events = guard_events(node)
        development = check_evidence(events, optimized=False)
        optimized = check_evidence(events, optimized=True)

        self.results.extend(
            base.Flake8Result(
                lineno=exit_node.lineno,
                col_offset=exit_node.col_offset,
                message=self._error_tmpl
            )
            for exit_node, guards in development.items()
            if guards and not optimized[exit_node]
        )

    visit_AsyncFunctionDef = visit_FunctionDef
