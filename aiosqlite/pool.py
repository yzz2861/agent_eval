# Copyright Amethyst Reese
# Licensed under the MIT license

"""Compatibility import for the capability-aware connection selector."""

from .selector import (
    Capability,
    CapabilityError,
    CapabilityNotAvailable,
    CapabilityPool,
    CapabilitySelector,
    ConnectionLease,
    ConnectionPool,
    ConnectionSelector,
    FunctionSpec,
    Lease,
    LeaseCleanupError,
    LeaseTimeout,
    SelectorClosed,
)

__all__ = [
    "Capability",
    "CapabilityError",
    "CapabilityNotAvailable",
    "CapabilityPool",
    "CapabilitySelector",
    "ConnectionLease",
    "ConnectionPool",
    "ConnectionSelector",
    "FunctionSpec",
    "Lease",
    "LeaseCleanupError",
    "LeaseTimeout",
    "SelectorClosed",
]
