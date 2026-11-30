"""Compatibility alias for read-only structural inventory."""

from msoffcrypto.inventory import (  # noqa: F401
    SCHEMA,
    _CallableInventoryModule,
    attest,
    build_inventory,
    inspect_file,
    inventory,
    inventory_many,
    inventory_path,
)

import sys as _sys

_sys.modules[__name__].__class__ = _CallableInventoryModule

structure = build_inventory

__all__ = [
    "SCHEMA",
    "attest",
    "build_inventory",
    "inspect_file",
    "inventory",
    "inventory_many",
    "inventory_path",
    "structure",
]
