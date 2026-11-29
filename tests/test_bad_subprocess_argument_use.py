#!/usr/bin/env python

from __future__ import (
    absolute_import,
    division,
    print_function,
    unicode_literals,
)

import unittest

import dlint


class TestBadSubprocessArgumentUse(dlint.test.base.BaseTest):

    def get_results(self, source):
        python_node = self.get_ast_node(source)

        linter = dlint.linters.BadSubprocessArgumentUseLinter()
        linter.visit(python_node)

        return linter.get_results()

    def test_external_positional(self):
        result = self.get_results(
            """
            import subprocess

            revision = get_revision()
            subprocess.run(["git", "log", revision])
            """
        )

        assert len(result) == 1
        assert result[0].lineno == 5
        assert result[0].col_offset == 0
        assert result[0].message.startswith(
            dlint.linters.BadSubprocessArgumentUseLinter._error_tmpl
        )

    def test_option_value_can_start_with_dash(self):
        result = self.get_results(
            """
            import subprocess

            message = get_message()
            subprocess.run(["git", "commit", "-m", message])
            subprocess.run(["git", "commit", "--message", message])
            subprocess.run(["git", "commit", "--message=" + message])
            """
        )

        assert result == []

    def test_terminator_too_late(self):
        result = self.get_results(
            """
            import subprocess

            revision = get_revision()
            subprocess.run(["git", "log", revision, "--"])
            """
        )

        assert len(result) == 1
        assert "starts with '-'" in result[0].message
        assert "'--' at argv[3]" in result[0].message
        assert "cannot protect it" in result[0].message

    def test_terminator_before_untrusted_value(self):
        result = self.get_results(
            """
            import subprocess

            revision = get_revision()
            subprocess.run(["git", "log", "--", revision])
            """
        )

        assert result == []

    def test_constant_positional_is_safe(self):
        result = self.get_results(
            """
            import subprocess

            filename = "README.md"
            command = ["grep", "needle", filename]
            subprocess.run(command)
            subprocess.run(["python", "script.py", filename])
            """
        )

        assert result == []

    def test_list_concatenation(self):
        result = self.get_results(
            """
            import subprocess

            arguments = get_arguments()
            subprocess.run(["git", "log"] + arguments + ["--"])
            """
        )

        assert len(result) == 1
        assert result[0].lineno == 5
        assert "expanded argument list at argv[2]" in result[0].message
        assert "any expanded element starts with '-'" in result[0].message
        assert "'--' at argv[3]" in result[0].message

    def test_list_concatenation_after_terminator(self):
        result = self.get_results(
            """
            import subprocess

            arguments = get_arguments()
            subprocess.run(["git", "log", "--"] + list(arguments))
            """
        )

        assert result == []

    def test_restricted_wrapper(self):
        result = self.get_results(
            """
            import subprocess

            def git_log(*arguments):
                subprocess.run(["git", "log", "--"] + list(arguments))

            subprocess.run(["env", "LC_ALL=C", "git", "log", "--", user])
            """
        )

        assert result == []

    def test_wrapper_target_contract(self):
        result = self.get_results(
            """
            import subprocess

            subprocess.run(["env", "LC_ALL=C", "git", "log", revision])
            """
        )

        assert len(result) == 1
        assert '"git"' in result[0].message

    def test_shell_mode_is_handled_by_other_rule(self):
        result = self.get_results(
            """
            import subprocess

            revision = get_revision()
            subprocess.run(["git", "log", revision], shell=True)
            """
        )

        assert result == []

    def test_program_specific_option_values(self):
        result = self.get_results(
            """
            import subprocess

            pattern = get_pattern()
            subprocess.run(["grep", "-e", pattern, "README.md"])
            """
        )

        assert result == []

        result = self.get_results(
            """
            import subprocess

            pattern = get_pattern()
            subprocess.run(["grep", pattern, "--", "README.md"])
            """
        )

        assert len(result) == 1
        assert "'--' at argv[2]" in result[0].message

    def test_alias_imports(self):
        assert (
            dlint.linters.BadSubprocessArgumentInjectionLinter
            is dlint.linters.BadSubprocessArgumentUseLinter
        )
        assert (
            dlint.linters.BadSubprocessOptionUseLinter._code
            == dlint.linters.BadSubprocessArgumentUseLinter._code
        )


if __name__ == "__main__":
    unittest.main()
