"""
wsproto/subprotocols
~~~~~~~~~~~~~~~~~~~

Subprotocol negotiation for WebSocket handshakes.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, overload

from .events import AcceptConnection, RejectConnection, Request

if TYPE_CHECKING:
    from collections.abc import Iterable, Sequence

    from .extensions import Extension
    from .typing import Headers


class SubprotocolError(Exception):
    """Base class for subprotocol negotiation errors."""


class SubprotocolConfigurationError(SubprotocolError):
    """Raised when a subprotocol configuration is ambiguous."""


@dataclass(frozen=True)
class Subprotocol:
    """A subprotocol version and the capabilities it provides."""

    name: str
    aliases: tuple[str, ...] = ()
    features: frozenset[str] = frozenset()

    def __post_init__(self) -> None:
        if not self.name or any(not alias for alias in self.aliases):
            msg = "Subprotocol name must not be empty"
            raise SubprotocolConfigurationError(msg)
        if len(set(self.aliases)) != len(self.aliases):
            msg = f"Subprotocol {self.name!r} declares a duplicate alias"
            raise SubprotocolConfigurationError(msg)


@dataclass(frozen=True, init=False)
class SubprotocolOffer:
    """The subprotocols offered by a client, in their original order."""

    subprotocols: tuple[str, ...]

    @overload
    def __init__(self, subprotocols: str, *extra_subprotocols: str) -> None: ...

    @overload
    def __init__(self, subprotocols: Iterable[str] | None = None) -> None: ...

    def __init__(
        self,
        subprotocols: str | Iterable[str] | None = None,
        *extra_subprotocols: str,
    ) -> None:
        first = subprotocols
        extra = extra_subprotocols
        if isinstance(first, str):
            values = (first, *extra)
        elif first is None:
            values = extra
        else:
            values = (*first, *extra)
        object.__setattr__(self, "subprotocols", tuple(values))

    @classmethod
    def from_request(cls, request: Request) -> SubprotocolOffer:
        return cls(*request.subprotocols)

    def to_request(
        self,
        host: str,
        target: str,
        *,
        extensions: Sequence[Extension] | None = None,
        extra_headers: Headers | None = None,
    ) -> Request:
        return Request(
            host=host,
            target=target,
            extensions=list(extensions or []),
            extra_headers=list(extra_headers or []),
            subprotocols=list(self.subprotocols),
        )


@dataclass(frozen=True)
class SubprotocolExclusion:
    """A reason why an offered subprotocol could not be selected."""

    subprotocol: str
    reason: str
    missing_features: frozenset[str] = frozenset()


@dataclass(frozen=True)
class SubprotocolCandidate:
    client_order: int
    server_order: int
    subprotocol: str
    version: Subprotocol


@dataclass(frozen=True)
class SubprotocolSelection:
    """The result of successful subprotocol negotiation."""

    subprotocol: str
    version: Subprotocol
    offer: SubprotocolOffer
    exclusions: tuple[SubprotocolExclusion, ...]

    def accept_connection(
        self,
        *,
        extensions: Sequence[Extension] | None = None,
        extra_headers: Headers | None = None,
    ) -> AcceptConnection:
        return AcceptConnection(
            subprotocol=self.subprotocol,
            extensions=list(extensions or []),
            extra_headers=list(extra_headers or []),
        )

    @classmethod
    def from_accept_connection(
        cls,
        event: AcceptConnection,
        offer: SubprotocolOffer,
        supported: Sequence[Subprotocol],
    ) -> SubprotocolSelection:
        if event.subprotocol is None:
            msg = "AcceptConnection does not contain a subprotocol"
            raise SubprotocolError(msg)
        if event.subprotocol not in offer.subprotocols:
            msg = f"unrecognized subprotocol {event.subprotocol}"
            raise SubprotocolError(msg)
        version = _resolve_subprotocol(event.subprotocol, supported)
        return cls(
            subprotocol=event.subprotocol,
            version=version,
            offer=offer,
            exclusions=(),
        )


@dataclass(frozen=True)
class SubprotocolRejection:
    """The result when no offered subprotocol can be selected."""

    offer: SubprotocolOffer
    exclusions: tuple[SubprotocolExclusion, ...]

    @property
    def reason(self) -> str:
        return "; ".join(f"{exclusion.subprotocol}: {exclusion.reason}" for exclusion in self.exclusions)

    def reject_connection(
        self,
        *,
        status_code: int = 400,
        headers: Headers | None = None,
        has_body: bool = False,
    ) -> RejectConnection:
        return RejectConnection(
            status_code=status_code,
            headers=list(headers or []),
            has_body=has_body,
        )


class SubprotocolSelector:
    """Selects an offered subprotocol using server-side policy."""

    def __init__(
        self,
        supported: Iterable[Subprotocol],
        *,
        required_features: Iterable[str] = (),
        priority: Iterable[str] = (),
    ) -> None:
        self.supported = tuple(supported)
        self.required_features = frozenset(required_features)
        self.priority = tuple(priority)
        self._versions_by_token = self._build_version_index(self.supported)
        self._versions_by_name = {version.name: version for version in self.supported}
        unknown_priority = set(self.priority) - set(self._versions_by_name)
        if unknown_priority:
            names = ", ".join(sorted(unknown_priority))
            msg = f"Unknown prioritized subprotocol: {names}"
            raise SubprotocolConfigurationError(msg)

    def select(
        self,
        offer: SubprotocolOffer | Request,
    ) -> SubprotocolSelection | SubprotocolRejection:
        if isinstance(offer, Request):
            offer = SubprotocolOffer.from_request(offer)

        exclusions: list[SubprotocolExclusion] = []
        candidates: list[SubprotocolCandidate] = []
        for order, offered_name in enumerate(offer.subprotocols):
            version = self._versions_by_token.get(offered_name)
            if version is None:
                exclusions.append(
                    SubprotocolExclusion(offered_name, "unsupported subprotocol"),
                )
                continue

            missing_features = self.required_features - version.features
            if missing_features:
                exclusions.append(
                    SubprotocolExclusion(
                        offered_name,
                        "missing required features",
                        frozenset(missing_features),
                    ),
                )
                continue

            server_order = self._priority_for(version.name)
            candidates.append(
                SubprotocolCandidate(
                    client_order=order,
                    server_order=server_order,
                    subprotocol=offered_name,
                    version=version,
                ),
            )

        if not candidates:
            return SubprotocolRejection(offer=offer, exclusions=tuple(exclusions))

        selected = min(
            candidates,
            key=lambda candidate: (
                candidate.server_order,
                candidate.client_order,
            ),
        )
        for candidate in candidates:
            if candidate is selected:
                continue
            if candidate.server_order > selected.server_order:
                reason = "lower server priority"
            else:
                reason = "lower client preference"
            exclusions.append(
                SubprotocolExclusion(candidate.subprotocol, reason),
            )
        return SubprotocolSelection(
            subprotocol=selected.subprotocol,
            version=selected.version,
            offer=offer,
            exclusions=tuple(exclusions),
        )

    def _priority_for(self, name: str) -> int:
        try:
            return self.priority.index(name)
        except ValueError:
            return len(self.priority)

    @staticmethod
    def _build_version_index(
        supported: Sequence[Subprotocol],
    ) -> dict[str, Subprotocol]:
        versions_by_token: dict[str, Subprotocol] = {}
        for version in supported:
            tokens = (version.name, *version.aliases)
            for token in tokens:
                existing = versions_by_token.get(token)
                if existing is not None and existing is not version:
                    first_name, second_name = sorted((existing.name, version.name))
                    msg = f"Subprotocol alias {token!r} is defined by both {first_name!r} and {second_name!r}"
                    raise SubprotocolConfigurationError(msg)
                versions_by_token[token] = version

        return versions_by_token


def _resolve_subprotocol(
    offered_name: str,
    supported: Sequence[Subprotocol],
) -> Subprotocol:
    selector = SubprotocolSelector(supported)
    result = selector.select(SubprotocolOffer(offered_name))
    if isinstance(result, SubprotocolRejection):
        msg = f"unrecognized subprotocol {offered_name}"
        raise SubprotocolError(msg)
    return result.version
