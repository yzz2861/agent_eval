"""Compatibility module for read-only inventory attestations.

The implementation lives in :mod:`msoffcrypto.inventory`; this module keeps
the descriptive ``attestation`` name available to callers.
"""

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

attestation = build_inventory

__all__ = [
    "SCHEMA",
    "attest",
    "attestation",
    "build_inventory",
    "inspect_file",
    "inventory",
    "inventory_many",
    "inventory_path",
]
