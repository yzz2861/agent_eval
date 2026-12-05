# This file is a part of Dramatiq.
#
# Copyright (C) 2017,2018 CLEARTYPE SRL <bogdan@cleartype.io>
#
# Dramatiq is free software; you can redistribute it and/or modify it
# under the terms of the GNU Lesser General Public License as published by
# the Free Software Foundation, either version 3 of the License, or (at
# your option) any later version.
#
# Dramatiq is distributed in the hope that it will be useful, but WITHOUT
# ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or
# FITNESS FOR A PARTICULAR PURPOSE. See the GNU Lesser General Public
# License for more details.
#
# You should have received a copy of the GNU Lesser General Public License
# along with this program.  If not, see <http://www.gnu.org/licenses/>.

from __future__ import annotations

import dataclasses
from typing import TYPE_CHECKING, Any, Callable, Optional

if TYPE_CHECKING:
    from ..actor import Actor
    from ..broker import MessageProxy
    from ..message import Message

from ..errors import ActorNotFound
from ..logging import get_logger
from .middleware import Middleware, SkipMessage

MessageVersion = Any
MessageAdapterFn = Callable[
    [tuple[Any, ...], dict[str, Any]],
    "MessagePayload | tuple[tuple[Any, ...], dict[str, Any]]",
]


class UnsupportedMessageVersion(SkipMessage):
    """Raised when a worker cannot adapt a message to its actor's version."""


@dataclasses.dataclass(frozen=True)
class MessagePayload:
    """The actor arguments produced by a message version adapter."""

    args: tuple[Any, ...] = ()
    kwargs: dict[str, Any] = dataclasses.field(default_factory=dict)


@dataclasses.dataclass(frozen=True)
class MessageAdapter:
    """Declares how to convert messages from one version to another."""

    from_version: MessageVersion
    to_version: MessageVersion
    transform: MessageAdapterFn

    def __post_init__(self) -> None:
        if self.from_version == self.to_version:
            raise ValueError("A message adapter must connect two different versions.")
        if not callable(self.transform):
            raise TypeError("A message adapter transform must be callable.")

    def apply(self, args: tuple[Any, ...], kwargs: dict[str, Any]) -> MessagePayload:
        payload = self.transform(args, kwargs)
        if isinstance(payload, MessagePayload):
            return payload
        if isinstance(payload, tuple) and len(payload) == 2:
            return MessagePayload(args=tuple(payload[0]), kwargs=dict(payload[1]))
        raise TypeError("Message adapters must return MessagePayload or an (args, kwargs) tuple.")


class MessageVersioning(Middleware):
    """Adapt versioned messages before actors receive them.

    Actors declare their current version with ``message_version`` and the
    versions they can upgrade from with ``message_adapters``. Messages that
    cannot reach the current version are rejected before the actor runs.
    """

    def __init__(self, *, default_version: MessageVersion = 1) -> None:
        self.logger = get_logger(__name__, type(self))
        self.default_version = default_version

    @property
    def actor_options(self) -> set[str]:
        return {"message_version", "message_adapters"}

    def before_enqueue(self, broker: Any, message: Message, delay: Optional[int]) -> None:
        if "message_version" in message.options:
            return

        try:
            actor = broker.get_actor(message.actor_name)
        except ActorNotFound:
            version = self.default_version
        else:
            version = actor.options.get("message_version", self.default_version)

        message.options["message_version"] = version

    def before_process_message(self, broker: Any, message: MessageProxy) -> None:
        actor = broker.get_actor(message.actor_name)
        target_version = actor.options.get("message_version", self.default_version)
        source_version = message.options.get("message_version", self.default_version)
        adapters = self._get_adapters(actor)

        if source_version == target_version:
            if "message_version" not in message.options:
                message.options["message_version"] = source_version
            return

        chain = self._find_chain(source_version, target_version, adapters)
        if chain is None:
            self._reject(message, source_version, target_version)

        original_message = message
        original_options = {
            "args": tuple(original_message.args),
            "kwargs": original_message.kwargs,
            "version": source_version,
        }
        args = tuple(message.args)
        kwargs = dict(message.kwargs)
        versions = [source_version]

        for adapter in chain:
            payload = adapter.apply(args, kwargs)
            args = payload.args
            kwargs = payload.kwargs
            versions.append(adapter.to_version)

        adapted_message = message.copy(
            args=args,
            kwargs=kwargs,
            options={
                **message.options,
                "message_version": target_version,
                "original_message": original_options,
                "message_version_chain": versions,
            },
        )
        message.replace_message(adapted_message)

    def _get_adapters(self, actor: Actor) -> tuple[MessageAdapter, ...]:
        adapters = actor.options.get("message_adapters", ())
        return tuple(adapters)

    def _find_chain(
        self,
        source_version: MessageVersion,
        target_version: MessageVersion,
        adapters: tuple[MessageAdapter, ...],
    ) -> Optional[tuple[MessageAdapter, ...]]:
        visited = {source_version}
        chains = {source_version: ()}

        while target_version not in chains:
            next_chains = {}
            for version, chain in chains.items():
                for adapter in adapters:
                    if adapter.from_version != version or adapter.to_version in visited:
                        continue

                    visited.add(adapter.to_version)
                    next_chains[adapter.to_version] = chain + (adapter,)

            if not next_chains:
                return None
            chains.update(next_chains)

        return chains[target_version]

    def _reject(
        self,
        message: MessageProxy,
        source_version: MessageVersion,
        target_version: MessageVersion,
    ) -> None:
        error = UnsupportedMessageVersion(
            f"No adapter chain can convert message version {source_version!r} to {target_version!r}."
        )
        self.logger.warning(
            "Rejecting message %r because version %r cannot be adapted to %r.",
            message.message_id,
            source_version,
            target_version,
        )
        message.fail()
        message.stuff_exception(error)
        raise error
