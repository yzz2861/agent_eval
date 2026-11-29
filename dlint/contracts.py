#!/usr/bin/env python

from __future__ import (
    absolute_import,
    division,
    print_function,
    unicode_literals,
)

from .subprocess_contracts import (  # noqa F401
    OptionSet,
    OptionSpec,
    PROGRAM_CONTRACTS,
    PROGRAMS,
    ProgramContract,
    flag,
    get_contract,
    optional_value,
    program_name,
    register_contract,
    register_program,
    valued,
)

CONTRACTS = PROGRAM_CONTRACTS
REGISTRY = PROGRAM_CONTRACTS
