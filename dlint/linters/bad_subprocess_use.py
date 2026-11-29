#!/usr/bin/env python

from __future__ import (
    absolute_import,
    division,
    print_function,
    unicode_literals,
)

from .helpers import bad_kwarg_use

from .. import tree


class BadSubprocessUseLinter(bad_kwarg_use.BadKwargUseLinter):
    """This linter looks for use of the "shell=True" kwarg when using the
    "subprocess" module.

        "If the shell is invoked explicitly, via shell=True, it is the
        application's responsibility to ensure that all whitespace and
        metacharacters are quoted appropriately to avoid shell injection
        vulnerabilities."

    https://docs.python.org/3.6/library/subprocess.html#security-considerations
    """
    off_by_default = False

    _code = 'DUO116'
    _error_tmpl = 'DUO116 use of "shell=True" is insecure in "subprocess" module'

    @property
    def kwargs(self):
        return [
            {
                "module_path": "subprocess.call",
                "kwarg_name": "shell",
                "predicate": tree.kwarg_present,
            },
            {
                "module_path": "subprocess.check_call",
                "kwarg_name": "shell",
                "predicate": tree.kwarg_present,
            },
            {
                "module_path": "subprocess.check_output",
                "kwarg_name": "shell",
                "predicate": tree.kwarg_present,
            },
            {
                "module_path": "subprocess.Popen",
                "kwarg_name": "shell",
                "predicate": tree.kwarg_present,
            },
            {
                "module_path": "subprocess.run",
                "kwarg_name": "shell",
                "predicate": tree.kwarg_present,
            }
        ]


# The argument-list rule lives in its own module, but keep these names here as
# well for callers that group all subprocess checks under this module.
from .bad_subprocess_argument_use import (  # noqa: E402,F401
    BadSubprocessArgvUseLinter,
    BadSubprocessArgsUseLinter,
    BadSubprocessArgumentInjectionLinter,
    BadSubprocessArgumentUseLinter,
    BadSubprocessOptionInjectionLinter,
    BadSubprocessOptionUseLinter,
)
