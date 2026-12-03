"""Public entry point for conditional takeover and fallback routing.

This module re-exports the two-layer conditional dispatch primitives from
starlette.takeover and the ConditionalMount route from starlette.routing, so
the capability can be imported under the fallback-oriented name.
"""

from __future__ import annotations

from starlette.routing import (
    ConditionalMount,
    ConditionalTakeoverMount,
    FallbackMount,
    PreTakeoverMount,
    TakeoverMount,
)
from starlette.takeover import (
    ConditionalFallback,
    ConditionalFallbackApp,
    FallbackApp,
    TakeoverAction,
    TakeoverApp,
    TakeoverDecision,
    TakeoverProbe,
    TakeoverVerdict,
    coerce_takeover_action,
    coerce_takeover_decision,
)

__all__ = [
    "ConditionalFallback",
    "ConditionalFallbackApp",
    "ConditionalMount",
    "ConditionalTakeoverMount",
    "FallbackApp",
    "FallbackMount",
    "PreTakeoverMount",
    "TakeoverAction",
    "TakeoverApp",
    "TakeoverDecision",
    "TakeoverMount",
    "TakeoverProbe",
    "TakeoverVerdict",
    "coerce_takeover_action",
    "coerce_takeover_decision",
]
