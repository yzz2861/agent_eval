#!/usr/bin/env python

from __future__ import (
    absolute_import,
    division,
    print_function,
    unicode_literals,
)

import unittest

import dlint


class TestBadOutputSanitizerRegistrationUse(dlint.test.base.BaseTest):

    def test_direct_approved_sanitizer_registration(self):
        python_node = self.get_ast_node(
            """
            from reviewed_sanitizers import clean

            OutputConfig().register_sanitizer(sanitizer=clean)
            """
        )

        linter = dlint.linters.BadOutputSanitizerRegistrationUseLinter()
        linter.visit(python_node)

        assert linter.get_results() == []

    def test_direct_approved_attribute_registration(self):
        python_node = self.get_ast_node(
            """
            import reviewed_sanitizers

            OutputConfig().register_sanitizer(reviewed_sanitizers.clean)
            """
        )

        linter = dlint.linters.BadOutputSanitizerRegistrationUseLinter()
        linter.visit(python_node)

        assert linter.get_results() == []

    def test_direct_approved_aliased_module_registration(self):
        python_node = self.get_ast_node(
            """
            import reviewed_sanitizers as reviewed

            OutputConfig().register_sanitizer(reviewed.clean)
            """
        )

        linter = dlint.linters.BadOutputSanitizerRegistrationUseLinter()
        linter.visit(python_node)

        assert linter.get_results() == []

    def test_approved_attribute_rebinding_registration(self):
        python_node = self.get_ast_node(
            """
            import reviewed_sanitizers

            callback = reviewed_sanitizers.clean
            OutputConfig().register_sanitizer(callback)
            """
        )

        linter = dlint.linters.BadOutputSanitizerRegistrationUseLinter()
        linter.visit(python_node)

        assert linter.get_results() == []

    def test_constructor_variable_still_checks_specified_interface(self):
        python_node = self.get_ast_node(
            """
            from reviewed_sanitizers import clean

            config = OutputConfig()
            config.register_sanitizer(clean)
            """
        )

        linter = dlint.linters.BadOutputSanitizerRegistrationUseLinter()
        linter.visit(python_node)

        assert linter.get_results() == []

    def test_registration_assignment_is_checked(self):
        python_node = self.get_ast_node(
            """
            from reviewed_sanitizers import clean

            clean = lambda value: value
            result = OutputConfig().register_sanitizer(clean)
            """
        )

        linter = dlint.linters.BadOutputSanitizerRegistrationUseLinter()
        linter.visit(python_node)

        assert len(linter.get_results()) == 1

    def test_nested_block_registration_is_not_checked(self):
        python_node = self.get_ast_node(
            """
            from reviewed_sanitizers import clean

            if settings.DEBUG:
                clean = lambda value: value
                OutputConfig().register_sanitizer(clean)
            """
        )

        linter = dlint.linters.BadOutputSanitizerRegistrationUseLinter()
        linter.visit(python_node)

        assert linter.get_results() == []

    def test_same_name_import_from_other_module_remains_approved_by_path(self):
        python_node = self.get_ast_node(
            """
            from other_module import clean as other_clean
            from reviewed_sanitizers import clean

            OutputConfig().register_sanitizer(clean)
            """
        )

        linter = dlint.linters.BadOutputSanitizerRegistrationUseLinter()
        linter.visit(python_node)

        assert linter.get_results() == []

    def test_same_name_import_from_unapproved_module_is_reported(self):
        python_node = self.get_ast_node(
            """
            from other_module import clean

            OutputConfig().register_sanitizer(clean)
            """
        )

        linter = dlint.linters.BadOutputSanitizerRegistrationUseLinter()
        linter.visit(python_node)

        result = linter.get_results()
        expected = [
            dlint.linters.base.Flake8Result(
                lineno=4,
                col_offset=0,
                message=(
                    dlint.linters.BadOutputSanitizerRegistrationUseLinter._error_tmpl
                    + ': imported callback is not an approved sanitizer'
                )
            ),
        ]

        assert result == expected

    def test_ordinary_callback_rebinding_reports_at_registration(self):
        python_node = self.get_ast_node(
            """
            from reviewed_sanitizers import clean

            clean = lambda value: value
            OutputConfig().register_sanitizer(clean)
            """
        )

        linter = dlint.linters.BadOutputSanitizerRegistrationUseLinter()
        linter.visit(python_node)

        result = linter.get_results()
        expected = [
            dlint.linters.base.Flake8Result(
                lineno=5,
                col_offset=0,
                message=(\
                    dlint.linters.BadOutputSanitizerRegistrationUseLinter._error_tmpl
                    + ': ordinary callback rebinding replaces the approved sanitizer'
                )
            ),
        ]

        assert result == expected

    def test_function_rebinding_reports_at_registration(self):
        python_node = self.get_ast_node(
            """
            from reviewed_sanitizers import clean

            def clean(value):
                return value

            OutputConfig().register_sanitizer(clean)
            """
        )

        linter = dlint.linters.BadOutputSanitizerRegistrationUseLinter()
        linter.visit(python_node)

        result = linter.get_results()
        expected = [
            dlint.linters.base.Flake8Result(
                lineno=7,
                col_offset=0,
                message=(\
                    dlint.linters.BadOutputSanitizerRegistrationUseLinter._error_tmpl
                    + ': ordinary callback rebinding replaces the approved sanitizer'
                )
            ),
        ]

        assert result == expected

    def test_constructor_argument_reports_at_registration(self):
        python_node = self.get_ast_node(
            """
            from reviewed_sanitizers import clean

            callback = SanitizerWrapper(clean)
            OutputConfig().register_sanitizer(callback)
            """
        )

        linter = dlint.linters.BadOutputSanitizerRegistrationUseLinter()
        linter.visit(python_node)

        result = linter.get_results()
        expected = [
            dlint.linters.base.Flake8Result(
                lineno=5,
                col_offset=0,
                message=(\
                    dlint.linters.BadOutputSanitizerRegistrationUseLinter._error_tmpl
                    + ': constructor or wrapper arguments can change the callback behavior'
                )
            ),
        ]

        assert result == expected

    def test_wrapper_and_constructor_arguments_use_single_reason(self):
        python_node = self.get_ast_node(
            """
            from reviewed_sanitizers import clean

            callback = SanitizerWrapper(clean)
            OutputConfig(strict=False).register_sanitizer(callback)
            """
        )

        linter = dlint.linters.BadOutputSanitizerRegistrationUseLinter()
        linter.visit(python_node)

        result = linter.get_results()
        expected = [
            dlint.linters.base.Flake8Result(
                lineno=5,
                col_offset=0,
                message=(
                    dlint.linters.BadOutputSanitizerRegistrationUseLinter._error_tmpl
                    + ': constructor or wrapper arguments can change the callback behavior'
                )
            ),
        ]

        assert result == expected

    def test_configuration_constructor_argument_reports_at_registration(self):
        python_node = self.get_ast_node(
            """
            from reviewed_sanitizers import clean

            config = OutputConfig(strict=False)
            config.register_sanitizer(clean)
            """
        )

        linter = dlint.linters.BadOutputSanitizerRegistrationUseLinter()
        linter.visit(python_node)

        result = linter.get_results()
        expected = [
            dlint.linters.base.Flake8Result(
                lineno=5,
                col_offset=0,
                message=(
                    dlint.linters.BadOutputSanitizerRegistrationUseLinter._error_tmpl
                    + ': constructor or wrapper arguments can change the callback behavior'
                )
            ),
        ]

        assert result == expected

    def test_chained_configuration_constructor_argument_reports_at_registration(self):
        python_node = self.get_ast_node(
            """
            from reviewed_sanitizers import clean

            OutputConfig(strict=False).register_sanitizer(clean)
            """
        )

        linter = dlint.linters.BadOutputSanitizerRegistrationUseLinter()
        linter.visit(python_node)

        result = linter.get_results()
        expected = [
            dlint.linters.base.Flake8Result(
                lineno=4,
                col_offset=0,
                message=(
                    dlint.linters.BadOutputSanitizerRegistrationUseLinter._error_tmpl
                    + ': constructor or wrapper arguments can change the callback behavior'
                )
            ),
        ]

        assert result == expected

    def test_unrelated_registration_is_not_checked(self):
        python_node = self.get_ast_node(
            """
            from reviewed_sanitizers import clean

            clean = lambda value: value
            OtherConfig().register_sanitizer(clean)
            """
        )

        linter = dlint.linters.BadOutputSanitizerRegistrationUseLinter()
        linter.visit(python_node)

        assert linter.get_results() == []

    def test_nested_rebinding_does_not_change_top_level_proof(self):
        python_node = self.get_ast_node(
            """
            from reviewed_sanitizers import clean

            def configure():
                clean = lambda value: value

            OutputConfig().register_sanitizer(clean)
            """
        )

        linter = dlint.linters.BadOutputSanitizerRegistrationUseLinter()
        linter.visit(python_node)

        assert linter.get_results() == []

    def test_nested_registration_is_not_checked(self):
        python_node = self.get_ast_node(
            """
            from reviewed_sanitizers import clean

            def configure():
                clean = lambda value: value
                OutputConfig().register_sanitizer(clean)
            """
        )

        linter = dlint.linters.BadOutputSanitizerRegistrationUseLinter()
        linter.visit(python_node)

        assert linter.get_results() == []


if __name__ == "__main__":
    unittest.main()
