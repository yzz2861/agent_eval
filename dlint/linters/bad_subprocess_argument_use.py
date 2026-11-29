#!/usr/bin/env python

from __future__ import (
    absolute_import,
    division,
    print_function,
    unicode_literals,
)

import ast

from . import base

from .. import subprocess_analysis
from .. import subprocess_contracts
from .. import tree


class BadSubprocessArgumentUseLinter(base.BaseLinter):
    """Detect option injection through ``subprocess`` argument lists.

    ``shell=False`` only prevents shell metacharacter interpretation. It does
    not prevent a value such as ``--help`` from being interpreted as an option
    by the target program. Option grammar is resolved from explicit per-program
    contracts, including which options consume a value and where ``--`` stops
    option parsing.
    """

    off_by_default = False

    _code = 'DUO139'
    _error_tmpl = (
        'DUO139 untrusted value in "subprocess" argument list with '
        '"shell=False" can be interpreted as an option'
    )

    _subprocess_functions = (
        'subprocess.call',
        'subprocess.check_call',
        'subprocess.check_output',
        'subprocess.Popen',
        'subprocess.run',
    )

    def __init__(self, *args, **kwargs):
        self.resolver = subprocess_analysis.Resolver()
        super(BadSubprocessArgumentUseLinter, self).__init__(*args, **kwargs)

    def visit_Module(self, node):
        self.resolver.push_scope(node)
        self.generic_visit(node)
        self.resolver.pop_scope()

    def visit_FunctionDef(self, node):
        self.resolver.push_scope(node)
        self.generic_visit(node)
        self.resolver.pop_scope()

    def visit_AsyncFunctionDef(self, node):
        self.visit_FunctionDef(node)

    def _is_subprocess_call(self, node):
        path = tree.module_path_str(node.func)
        return any(
            self.namespace.illegal_module_imported(path, function)
            for function in self._subprocess_functions
        )

    def _argv_node(self, call):
        for keyword in call.keywords:
            if keyword.arg == 'args':
                return keyword.value
        if call.args:
            return call.args[0]
        return None

    def visit_Call(self, node):
        self.generic_visit(node)

        if not isinstance(node.func, (ast.Attribute, ast.Name)):
            return
        if not self._is_subprocess_call(node):
            return
        if tree.kwarg_true(node, 'shell'):
            return
        if tree.kwarg_present(node, 'executable'):
            return

        argv_node = self._argv_node(node)
        if argv_node is None:
            return
        arguments = self.resolver.resolve_sequence(argv_node)
        if arguments is None:
            return

        finding = subprocess_analysis.analyze_argv(arguments)
        if finding is None:
            return

        self.results.append(
            base.Flake8Result(
                lineno=node.lineno,
                col_offset=node.col_offset,
                message='{}: {}'.format(self._error_tmpl, finding.condition)
            )
        )


# Compatibility aliases for the descriptive names used by different callers.
BadSubprocessArgumentInjectionLinter = BadSubprocessArgumentUseLinter
BadSubprocessArgumentInjectionUseLinter = BadSubprocessArgumentUseLinter
BadSubprocessArgInjectionLinter = BadSubprocessArgumentUseLinter
BadSubprocessArgsUseLinter = BadSubprocessArgumentUseLinter
BadSubprocessArgumentsUseLinter = BadSubprocessArgumentUseLinter
BadSubprocessOptionUseLinter = BadSubprocessArgumentUseLinter
BadSubprocessOptionInjectionLinter = BadSubprocessArgumentUseLinter
BadSubprocessOptionInjectionUseLinter = BadSubprocessArgumentUseLinter
BadSubprocessArgvUseLinter = BadSubprocessArgumentUseLinter
BadSubprocessCommandLineUseLinter = BadSubprocessArgumentUseLinter
BadSubprocessInjectionLinter = BadSubprocessArgumentUseLinter

OptionSpec = subprocess_contracts.OptionSpec
OptionSet = subprocess_contracts.OptionSet
ProgramContract = subprocess_contracts.ProgramContract
PROGRAM_CONTRACTS = subprocess_contracts.PROGRAM_CONTRACTS
get_contract = subprocess_contracts.get_contract


__all__ = (
    'BadSubprocessArgumentUseLinter',
    'BadSubprocessArgumentInjectionLinter',
    'BadSubprocessArgumentInjectionUseLinter',
    'BadSubprocessArgInjectionLinter',
    'BadSubprocessArgsUseLinter',
    'BadSubprocessArgumentsUseLinter',
    'BadSubprocessOptionUseLinter',
    'BadSubprocessOptionInjectionLinter',
    'BadSubprocessOptionInjectionUseLinter',
    'BadSubprocessArgvUseLinter',
    'BadSubprocessCommandLineUseLinter',
    'BadSubprocessInjectionLinter',
    'subprocess_contracts',
    'OptionSpec',
    'OptionSet',
    'ProgramContract',
    'PROGRAM_CONTRACTS',
    'get_contract',
)
