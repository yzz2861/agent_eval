#!/usr/bin/env python

from __future__ import (
    absolute_import,
    division,
    print_function,
    unicode_literals,
)

import textwrap
import unittest

import dlint
from dlint.linters import bad_assert_guard_use


class TestBadAssertGuardUse(dlint.test.base.BaseTest):

    def test_empty(self):
        python_node = self.get_ast_node("")

        linter = dlint.linters.BadAssertGuardUseLinter()
        linter.visit(python_node)

        result = linter.get_results()
        expected = []

        assert result == expected

    def test_assert_only_guard_flags_sensitive_exit(self):
        python_node = self.get_ast_node(
            """
            def read_secret(licensed):
                assert licensed
                return 42
            """
        )

        linter = dlint.linters.BadAssertGuardUseLinter()
        linter.visit(python_node)

        result = linter.get_results()
        expected = [
            dlint.linters.base.Flake8Result(
                lineno=4,
                col_offset=4,
                message=dlint.linters.BadAssertGuardUseLinter._error_tmpl
            )
        ]

        assert result == expected

    def test_independent_restriction_no_warning(self):
        python_node = self.get_ast_node(
            """
            def read_secret(licensed):
                assert licensed
                if not licensed:
                    raise PermissionError
                return 42
            """
        )

        linter = dlint.linters.BadAssertGuardUseLinter()
        linter.visit(python_node)

        result = linter.get_results()
        expected = []

        assert result == expected

    def test_raise_only_no_warning(self):
        python_node = self.get_ast_node(
            """
            def read_secret(licensed):
                if not licensed:
                    raise PermissionError
                return 42
            """
        )

        linter = dlint.linters.BadAssertGuardUseLinter()
        linter.visit(python_node)

        result = linter.get_results()
        expected = []

        assert result == expected

    def test_no_sensitive_exit_no_warning(self):
        python_node = self.get_ast_node(
            """
            def check(licensed):
                assert licensed
                return
            """
        )

        linter = dlint.linters.BadAssertGuardUseLinter()
        linter.visit(python_node)

        result = linter.get_results()
        expected = []

        assert result == expected

    def test_exit_before_assert_no_warning(self):
        python_node = self.get_ast_node(
            """
            def read_secret(licensed):
                return 42
                assert licensed
            """
        )

        linter = dlint.linters.BadAssertGuardUseLinter()
        linter.visit(python_node)

        result = linter.get_results()
        expected = []

        assert result == expected

    def test_multiple_exits_partial_coverage(self):
        python_node = self.get_ast_node(
            """
            def read_secret(licensed, allow):
                assert licensed
                if allow:
                    return 42
                if not licensed:
                    raise PermissionError
                return 43
            """
        )

        linter = dlint.linters.BadAssertGuardUseLinter()
        linter.visit(python_node)

        result = linter.get_results()
        expected = [
            dlint.linters.base.Flake8Result(
                lineno=5,
                col_offset=8,
                message=dlint.linters.BadAssertGuardUseLinter._error_tmpl
            )
        ]

        assert result == expected

    def test_multiple_asserts_single_warning(self):
        python_node = self.get_ast_node(
            """
            def read_secret(licensed, authenticated):
                assert licensed
                assert authenticated
                return 42
            """
        )

        linter = dlint.linters.BadAssertGuardUseLinter()
        linter.visit(python_node)

        result = linter.get_results()
        expected = [
            dlint.linters.base.Flake8Result(
                lineno=5,
                col_offset=4,
                message=dlint.linters.BadAssertGuardUseLinter._error_tmpl
            )
        ]

        assert result == expected

    def test_nested_function_not_guarded_by_outer_assert(self):
        python_node = self.get_ast_node(
            """
            def outer(licensed):
                assert licensed

                def inner():
                    return 42
            """
        )

        linter = dlint.linters.BadAssertGuardUseLinter()
        linter.visit(python_node)

        result = linter.get_results()
        expected = []

        assert result == expected

    def test_outer_exit_not_guarded_by_inner_assert(self):
        python_node = self.get_ast_node(
            """
            def outer():
                def inner(licensed):
                    assert licensed
                return 42
            """
        )

        linter = dlint.linters.BadAssertGuardUseLinter()
        linter.visit(python_node)

        result = linter.get_results()
        expected = []

        assert result == expected

    def test_async_function(self):
        python_node = self.get_ast_node(
            """
            async def read_secret(licensed):
                assert licensed
                return 42
            """
        )

        linter = dlint.linters.BadAssertGuardUseLinter()
        linter.visit(python_node)

        result = linter.get_results()
        expected = [
            dlint.linters.base.Flake8Result(
                lineno=4,
                col_offset=4,
                message=dlint.linters.BadAssertGuardUseLinter._error_tmpl
            )
        ]

        assert result == expected


class TestOptimizationSwitchEvidence(dlint.test.base.BaseTest):
    """Prove the optimization switch changes check evidence, using
    side-effect-free local function samples.
    """

    def test_static_evidence_removed_by_switch(self):
        python_node = self.get_ast_node(
            """
            def read_secret(licensed):
                assert licensed
                return 42
            """
        )
        function_node = python_node.body[0]
        exit_node = function_node.body[-1]

        events = bad_assert_guard_use.guard_events(function_node)
        development = bad_assert_guard_use.check_evidence(events, optimized=False)
        optimized = bad_assert_guard_use.check_evidence(events, optimized=True)

        assert len(development[exit_node]) == 1
        assert optimized[exit_node] == ()

    def test_static_evidence_stable_with_independent_restriction(self):
        python_node = self.get_ast_node(
            """
            def read_secret(licensed):
                assert licensed
                if not licensed:
                    raise PermissionError
                return 42
            """
        )
        function_node = python_node.body[0]
        exit_node = function_node.body[-1]

        events = bad_assert_guard_use.guard_events(function_node)
        development = bad_assert_guard_use.check_evidence(events, optimized=False)
        optimized = bad_assert_guard_use.check_evidence(events, optimized=True)

        assert len(development[exit_node]) == 2
        assert len(optimized[exit_node]) == 1

    def test_runtime_evidence_removed_by_switch(self):
        source = textwrap.dedent(
            """
            def read_secret(licensed):
                assert licensed
                return 42
            """
        )

        development_namespace = {}
        exec(compile(source, "<sample>", "exec", optimize=0), development_namespace)
        optimized_namespace = {}
        exec(compile(source, "<sample>", "exec", optimize=1), optimized_namespace)

        with self.assertRaises(AssertionError):
            development_namespace["read_secret"](False)

        assert optimized_namespace["read_secret"](False) == 42

    def test_runtime_evidence_stable_with_independent_restriction(self):
        source = textwrap.dedent(
            """
            def read_secret(licensed):
                if not licensed:
                    raise PermissionError
                return 42
            """
        )

        development_namespace = {}
        exec(compile(source, "<sample>", "exec", optimize=0), development_namespace)
        optimized_namespace = {}
        exec(compile(source, "<sample>", "exec", optimize=1), optimized_namespace)

        with self.assertRaises(PermissionError):
            development_namespace["read_secret"](False)

        with self.assertRaises(PermissionError):
            optimized_namespace["read_secret"](False)

    def test_runtime_independent_restriction_catches_optimized(self):
        source = textwrap.dedent(
            """
            def read_secret(licensed):
                assert licensed
                if not licensed:
                    raise PermissionError
                return 42
            """
        )

        development_namespace = {}
        exec(compile(source, "<sample>", "exec", optimize=0), development_namespace)
        optimized_namespace = {}
        exec(compile(source, "<sample>", "exec", optimize=1), optimized_namespace)

        with self.assertRaises(AssertionError):
            development_namespace["read_secret"](False)

        with self.assertRaises(PermissionError):
            optimized_namespace["read_secret"](False)


if __name__ == "__main__":
    unittest.main()
