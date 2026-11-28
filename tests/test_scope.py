#!/usr/bin/env python

from __future__ import (
    absolute_import,
    division,
    print_function,
    unicode_literals,
)

import unittest

import dlint


class TestModuleScope(dlint.test.base.BaseTest):

    def scope_for(self, source):
        return dlint.scope.ModuleScope.from_module_node(
            self.get_ast_node(source)
        )

    def test_literal_tuple_resolves(self):
        module_scope = self.scope_for(
            """
            ALLOWED = ("acme.billing", "acme.auth")
            """
        )

        resolution = module_scope.resolve_name('ALLOWED')

        assert resolution.is_proven
        assert resolution.values == (
            ("acme.billing", "acme.auth"),
        )

    def test_resolution_expands_container_elements(self):
        module_scope = self.scope_for(
            """
            ALLOWED = ("acme.billing", "acme.auth")
            """
        )

        resolution = dlint.scope.expand_resolution(
            module_scope.resolve_name('ALLOWED')
        )

        assert resolution.is_proven
        assert set(resolution.values) == {'acme.billing', 'acme.auth'}

    def test_string_concatenation_resolves(self):
        module_scope = self.scope_for(
            """
            BASE = "acme.billing"
            PACKAGES = (BASE, BASE + ".exports")
            """
        )

        resolution = dlint.scope.expand_resolution(
            module_scope.resolve_name('PACKAGES')
        )

        assert resolution.is_proven
        assert set(resolution.values) == {
            'acme.billing',
            'acme.billing.exports',
        }

    def test_tuple_concatenation_resolves(self):
        module_scope = self.scope_for(
            """
            BASE = ("acme.billing",)
            PACKAGES = BASE + ("acme.auth",)
            """
        )

        resolution = dlint.scope.expand_resolution(
            module_scope.resolve_name('PACKAGES')
        )

        assert resolution.is_proven
        assert set(resolution.values) == {'acme.billing', 'acme.auth'}

    def test_starred_literal_resolves(self):
        module_scope = self.scope_for(
            """
            BASE = ("acme.billing",)
            PACKAGES = BASE + ("acme.auth", "acme.mail")
            ALLOWED = ("acme.core",) + PACKAGES
            """
        )

        resolution = dlint.scope.expand_resolution(
            module_scope.resolve_name('ALLOWED')
        )

        assert resolution.is_proven
        assert set(resolution.values) == {
            'acme.core',
            'acme.billing',
            'acme.auth',
            'acme.mail',
        }

    def test_function_return_resolves_with_argument_flow(self):
        module_node = self.get_ast_node(
            """
            def package_name(base):
                return base + ".billing"

            package_name("acme")
            """
        )
        module_scope = dlint.scope.ModuleScope.from_module_node(module_node)
        call = module_node.body[1].value

        resolution = module_scope.evaluate(call)

        assert resolution.is_proven
        assert resolution.values == ('acme.billing',)

    def test_function_assignment_and_return_resolves(self):
        module_scope = self.scope_for(
            """
            SUFFIX = ".billing"

            def package_name(base):
                name = base + SUFFIX
                return name

            VALUE = package_name("acme")
            """
        )

        resolution = module_scope.resolve_name('VALUE')

        assert resolution.is_proven
        assert resolution.values == ('acme.billing',)

    def test_subscript_of_constant_resolves(self):
        module_scope = self.scope_for(
            """
            PACKAGES = ("acme.billing", "acme.auth")
            SECOND = PACKAGES[1]
            LAST = PACKAGES[-1]
            """
        )

        assert module_scope.resolve_name('SECOND').values == ('acme.auth',)
        assert module_scope.resolve_name('LAST').values == ('acme.auth',)

    def test_imported_name_is_unresolved(self):
        module_scope = self.scope_for(
            """
            from acme.config import PACKAGES
            """
        )

        resolution = module_scope.resolve_name('PACKAGES')

        assert not resolution.is_proven
        assert resolution.values == ()
        assert 'imported values are opaque' in resolution.unknowns[0].reason

    def test_unknown_call_is_unresolved(self):
        module_scope = self.scope_for(
            """
            PACKAGES = load_packages()
            """
        )

        resolution = module_scope.resolve_name('PACKAGES')

        assert not resolution.is_proven
        assert 'outside the analyzable module scope' in (
            resolution.unknowns[0].reason
        )

    def test_cycle_is_unresolved(self):
        module_scope = self.scope_for(
            """
            FIRST = SECOND
            SECOND = FIRST
            """
        )

        resolution = module_scope.resolve_name('FIRST')

        assert not resolution.is_proven
        assert 'cyclic name reference' in resolution.unknowns[0].reason

    def test_conditional_expression_is_marked_conditional(self):
        module_scope = self.scope_for(
            """
            PACKAGES = ("acme.billing",) if ENABLED else ("acme.auth",)
            """
        )

        resolution = module_scope.resolve_name('PACKAGES')

        assert resolution.conditional
        assert not resolution.is_proven

    def test_comprehension_is_unresolved(self):
        module_scope = self.scope_for(
            """
            PACKAGES = tuple(name.upper() for name in BASE)
            """
        )

        resolution = module_scope.resolve_name('PACKAGES')

        assert not resolution.is_proven

    def test_source_chain_keeps_originating_lines(self):
        module_scope = self.scope_for(
            """
            BASE = "acme.billing"
            PACKAGES = (BASE,)
            """
        )

        resolution = dlint.scope.expand_resolution(
            module_scope.resolve_name('PACKAGES')
        )
        sources = resolution.sources_for('acme.billing')

        assert any(source.kind == 'assignment' and source.label == 'BASE'
                   for source in sources)
        assert any(source.kind == 'assignment' and source.label == 'PACKAGES'
                   for source in sources)


if __name__ == '__main__':
    unittest.main()
