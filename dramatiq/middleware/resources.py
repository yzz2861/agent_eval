from __future__ import annotations

from typing import TYPE_CHECKING

from .middleware import Middleware

if TYPE_CHECKING:
    from ..actor import Actor
    from ..broker import Broker


class ResourceLimits(Middleware):
    @property
    def actor_options(self) -> set[str]:
        return {"resources"}

    def after_declare_actor(self, broker: Broker, actor: Actor) -> None:
        resources = actor.options.get("resources")
        if resources is None:
            return

        if not isinstance(resources, dict):
            raise ValueError("Actor 'resources' must be a mapping of resource names to positive integer amounts.")

        for name, amount in resources.items():
            if not isinstance(amount, int) or amount <= 0:
                raise ValueError(f"Resource {name!r} must require a positive integer amount.")
