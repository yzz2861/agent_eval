#!/usr/bin/env python

from __future__ import (
    absolute_import,
    division,
    print_function,
    unicode_literals,
)

import unittest

from dlint import subprocess_contracts


class TestSubprocessContracts(unittest.TestCase):

    def test_registered_programs_have_distinct_contracts(self):
        git = subprocess_contracts.get_contract('git')
        grep = subprocess_contracts.get_contract('grep')
        ssh = subprocess_contracts.get_contract('ssh')

        assert git is not None
        assert grep is not None
        assert ssh is not None
        assert git is not grep
        assert ssh.stop_options_at_first_positional is True

    def test_option_value_roles(self):
        git_commit = subprocess_contracts.get_contract('git').subcommands['commit']
        grep = subprocess_contracts.get_contract('grep')

        assert git_commit.lookup_option('-m').takes_value is True
        assert git_commit.lookup_option('--message').value_allows_dash is True
        assert grep.lookup_option('-e').takes_value is True

    def test_terminator_is_program_specific(self):
        assert subprocess_contracts.get_contract('git').terminator == '--'
        assert subprocess_contracts.get_contract('find').terminator is None

    def test_program_name_uses_basename(self):
        assert subprocess_contracts.program_name('/usr/bin/git') == 'git'
        assert subprocess_contracts.program_name('C:\\bin\\git.exe') == 'git'


if __name__ == "__main__":
    unittest.main()
