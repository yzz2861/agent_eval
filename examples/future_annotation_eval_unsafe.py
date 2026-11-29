from __future__ import annotations

from typing import get_type_hints


class DynamicConfig:
    name: str
    default: Field(default_factory=dict)


# B616: PEP 563 defers the annotation, so the call expression is only
# evaluated here, at the resolution entry point
get_type_hints(DynamicConfig)

