# SPDX-License-Identifier: MIT

"""
Classes Without Boilerplate
"""

import sys

from functools import partial
from typing import Callable, Literal, Protocol

from . import exceptions, setters
from ._cmp import cmp_using
from ._config import get_run_validators, set_run_validators
from ._funcs import asdict, assoc, astuple, has, resolve_types
from ._make import (
    NOTHING,
    Attribute,
    Converter,
    Factory,
    _Nothing,
    attrib,
    attrs,
    evolve,
    fields,
    fields_dict,
    make_class,
    validate,
)
from ._next_gen import define, field, frozen, mutable
from ._version_info import VersionInfo
from .contract import (
    DEDUP_DIMENSIONS,
    DIMENSIONS,
    EQ,
    HASH,
    ORDER,
    CompatibilityReport,
    Contract,
    ContractConflict,
    ContractConflictError,
    ContractDefinitionError,
    ContractEntry,
    ContractError,
    DedupKeyQueue,
    KeyStrategy,
    UndeclaredKeyError,
    ValueContract,
    assert_compatible,
    can_share_dedup_key,
    casefold_key,
    check_compatibility,
    compare_contracts,
    declared_key,
    identity_key,
    lower_key,
    upper_key,
    value_contract,
)


s = attributes = attrs
ib = attr = attrib
dataclass = partial(attrs, auto_attribs=True)  # happy Easter ;)


class AttrsInstance(Protocol):
    pass


NothingType = Literal[_Nothing.NOTHING]

__all__ = [
    "DEDUP_DIMENSIONS",
    "DIMENSIONS",
    "EQ",
    "HASH",
    "NOTHING",
    "ORDER",
    "Attribute",
    "AttrsInstance",
    "CompatibilityReport",
    "Contract",
    "ContractConflict",
    "ContractConflictError",
    "ContractDefinitionError",
    "ContractEntry",
    "ContractError",
    "Converter",
    "DedupKeyQueue",
    "Factory",
    "KeyStrategy",
    "NothingType",
    "UndeclaredKeyError",
    "ValueContract",
    "asdict",
    "assert_compatible",
    "assoc",
    "astuple",
    "attr",
    "attrib",
    "attributes",
    "attrs",
    "can_share_dedup_key",
    "casefold_key",
    "check_compatibility",
    "cmp_using",
    "compare_contracts",
    "converters",
    "declared_key",
    "define",
    "evolve",
    "exceptions",
    "field",
    "fields",
    "fields_dict",
    "filters",
    "frozen",
    "get_run_validators",
    "has",
    "ib",
    "identity_key",
    "lower_key",
    "make_class",
    "mutable",
    "resolve_types",
    "s",
    "set_run_validators",
    "setters",
    "upper_key",
    "validate",
    "validators",
    "value_contract",
]


_LAZY_SUBMODULES = {"converters", "validators", "filters"}


def _make_getattr(mod_name: str) -> Callable:
    """
    Create a metadata proxy for packaging information that uses *mod_name* in
    its warnings and errors.
    """

    def __getattr__(name: str) -> str:
        if name in _LAZY_SUBMODULES:
            import importlib

            mod = importlib.import_module(f".{name}", mod_name)
            sys.modules[mod_name].__dict__[name] = mod
            return mod

        if name not in ("__version__", "__version_info__"):
            msg = f"module {mod_name} has no attribute {name}"
            raise AttributeError(msg)

        from importlib.metadata import metadata

        meta = metadata("attrs")

        if name == "__version_info__":
            return VersionInfo._from_version_string(meta["version"])

        return meta["version"]

    return __getattr__


__getattr__ = _make_getattr(__name__)


def __dir__() -> list[str]:
    return sorted(set(globals()) | set(__all__))
