from __future__ import annotations

import inspect
from collections.abc import Awaitable, Callable, Mapping, Sequence
from enum import StrEnum
from typing import Any, TypeAlias

from starlette.exceptions import HTTPException
from starlette.requests import Request
from starlette.responses import PlainTextResponse
from starlette.types import ASGIApp, Message, Receive, Scope, Send

__all__ = [
    "TakeoverAction",
    "TakeoverDecision",
    "TakeoverVerdict",
    "TakeoverProbe",
    "ConditionalFallback",
    "FallbackApp",
    "TakeoverApp",
    "ConditionalFallbackApp",
    "coerce_takeover_decision",
]


class TakeoverAction(StrEnum):
    """
    The outcome of an opt-in pre-takeover determination.

    ``TAKE_OVER`` means the new sub-application found the business object and
    should handle the request. ``FALL_BACK`` means the object is absent and
    the request must be handed to the legacy application. ``METHOD_NOT_ALLOWED``
    means the resource exists but the HTTP method is not supported.
    """

    TAKE_OVER = "take_over"
    FALL_BACK = "fall_back"
    METHOD_NOT_ALLOWED = "method_not_allowed"

    # Short, readable aliases for callers that prefer the wording of the
    # migration scenario ("takeover" / "fallback").
    TAKEOVER = "take_over"
    FALLBACK = "fall_back"


_ACTION_ALIASES: dict[str, TakeoverAction] = {
    "take_over": TakeoverAction.TAKE_OVER,
    "takeover": TakeoverAction.TAKE_OVER,
    "take-over": TakeoverAction.TAKE_OVER,
    "take": TakeoverAction.TAKE_OVER,
    "accept": TakeoverAction.TAKE_OVER,
    "fall_back": TakeoverAction.FALL_BACK,
    "fallback": TakeoverAction.FALL_BACK,
    "fall-back": TakeoverAction.FALL_BACK,
    "fall": TakeoverAction.FALL_BACK,
    "decline": TakeoverAction.FALL_BACK,
    "not_found": TakeoverAction.FALL_BACK,
    "not-found": TakeoverAction.FALL_BACK,
    "notfound": TakeoverAction.FALL_BACK,
    "missing": TakeoverAction.FALL_BACK,
    "method_not_allowed": TakeoverAction.METHOD_NOT_ALLOWED,
    "method-not-allowed": TakeoverAction.METHOD_NOT_ALLOWED,
    "methodnotallowed": TakeoverAction.METHOD_NOT_ALLOWED,
    "405": TakeoverAction.METHOD_NOT_ALLOWED,
}


def coerce_takeover_action(value: TakeoverAction | str) -> TakeoverAction:
    """Normalize an action enum member or a textual action alias."""
    if isinstance(value, TakeoverAction):
        return value
    if not isinstance(value, str):
        raise TypeError(f"Invalid takeover action: {value!r}")
    normalized = value.strip().lower()
    try:
        return TakeoverAction(normalized)
    except ValueError:
        pass
    try:
        return _ACTION_ALIASES[normalized]
    except KeyError:
        raise ValueError(f"Unknown takeover action: {value!r}") from None


class TakeoverDecision:
    """
    The verdict returned by a pre-takeover probe.

    Probes may return a full ``TakeoverDecision`` (used when the method mismatch
    needs an ``Allow`` header), the :class:`TakeoverAction` enum, a plain
    ``bool`` (``True`` takes over, ``False`` falls back), or ``None`` (which
    means "no resource, fall back").
    """

    __slots__ = ("action", "allow_methods", "headers", "detail")

    def __init__(
        self,
        action: TakeoverAction | str,
        *,
        allow_methods: Sequence[str] | None = None,
        headers: Mapping[str, str] | None = None,
        detail: str = "Method Not Allowed",
    ) -> None:
        self.action = coerce_takeover_action(action)
        self.allow_methods: tuple[str, ...] | None = tuple(allow_methods) if allow_methods is not None else None
        self.headers: dict[str, str] | None = dict(headers) if headers else None
        self.detail = detail

    @classmethod
    def take_over(cls) -> TakeoverDecision:
        """The new application owns the request."""
        return cls(TakeoverAction.TAKE_OVER)

    @classmethod
    def fall_back(cls) -> TakeoverDecision:
        """The new layer declines; the legacy application should handle it."""
        return cls(TakeoverAction.FALL_BACK)

    @classmethod
    def method_not_allowed(
        cls,
        allow_methods: Sequence[str] | None = None,
        *,
        headers: Mapping[str, str] | None = None,
        detail: str = "Method Not Allowed",
    ) -> TakeoverDecision:
        """The resource exists but the request method is not supported."""
        return cls(
            TakeoverAction.METHOD_NOT_ALLOWED,
            allow_methods=allow_methods,
            headers=headers,
            detail=detail,
        )

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, TakeoverDecision):
            return NotImplemented
        return (
            self.action == other.action
            and self.allow_methods == other.allow_methods
            and self.headers == other.headers
            and self.detail == other.detail
        )

    def __repr__(self) -> str:
        return (
            "TakeoverDecision("
            f"action={self.action.value!r}, allow_methods={self.allow_methods!r}, "
            f"headers={self.headers!r}, detail={self.detail!r})"
        )


TakeoverProbeResult: TypeAlias = TakeoverDecision | TakeoverAction | bool | None | Mapping[str, Any]
TakeoverProbe: TypeAlias = Callable[[Request], TakeoverProbeResult | Awaitable[TakeoverProbeResult]]


def coerce_takeover_decision(result: Any) -> TakeoverDecision:
    """Convert the loose probe return types into a :class:`TakeoverDecision`."""
    if isinstance(result, TakeoverDecision):
        return result
    if isinstance(result, TakeoverAction):
        return TakeoverDecision(result)
    if result is None:
        return TakeoverDecision.fall_back()
    if isinstance(result, bool):
        return TakeoverDecision.take_over() if result else TakeoverDecision.fall_back()
    if isinstance(result, Mapping):
        action = result.get("action", result.get("decision", TakeoverAction.FALL_BACK))
        allow = result.get("allow", result.get("allow_methods"))
        headers = result.get("headers")
        detail = result.get("detail", "Method Not Allowed")
        return TakeoverDecision(
            action,
            allow_methods=allow,
            headers=headers,
            detail=detail if isinstance(detail, str) else "Method Not Allowed",
        )
    raise TypeError(
        "A takeover probe must return a TakeoverDecision, TakeoverAction, bool, "
        f"None or a mapping, got {type(result).__name__}"
    )


async def _run_takeover_probe(probe: TakeoverProbe, request: Request) -> TakeoverDecision:
    result: Any = probe(request)
    if inspect.isawaitable(result):
        result = await result
    return coerce_takeover_decision(result)


async def _send_method_not_allowed(
    scope: Scope,
    receive: Receive,
    send: Send,
    decision: TakeoverDecision,
) -> None:
    headers: dict[str, str] = dict(decision.headers or {})
    if decision.allow_methods:
        headers.setdefault("allow", ", ".join(method.upper() for method in decision.allow_methods))

    # Inside a Starlette application the configured exception handlers own the
    # error response, mirroring Route.handle()'s 405 behaviour. Standalone use
    # (a bare ConditionalFallback mounted directly against a server) answers
    # with a plain response.
    if "app" in scope:
        raise HTTPException(status_code=405, detail=decision.detail, headers=headers or None)
    response = PlainTextResponse(decision.detail, status_code=405, headers=headers)
    await response(scope, receive, send)


class ConditionalFallback:
    """
    Two-layer ASGI switch for migrating old paths to a new sub-application.

    The primary ``app`` is the new sub-application. The ``fallback`` is the
    legacy handler. The opt-in ``decide`` probe performs the pre-takeover
    determination using request scope data (path parameters, method, query and
    headers). It must not read the request body: the body is consumed only by
    the route that finally takes over.

    Even if a probe accidentally pulls the receive channel, the wrapper buffers
    those messages and replays them to the winning application, so an explicit
    fallback still hands the legacy handler the complete request stream.

    A probe raising an exception is treated as a genuine failure and propagates
    (surfacing as a 500-class error through the surrounding application), rather
    than being swallowed and routed to the legacy app.
    """

    def __init__(self, app: ASGIApp, fallback: ASGIApp, *, decide: TakeoverProbe) -> None:
        self.app = app
        self.fallback = fallback
        self.decide = decide

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            # WebSocket and lifespan scopes are outside the HTTP takeover
            # contract; always let the primary application own them.
            await self.app(scope, receive, send)
            return

        buffered_messages: list[Message] = []

        async def recording_receive() -> Message:
            message = await receive()
            buffered_messages.append(message)
            return message

        probe_request = Request(scope, receive=recording_receive, send=send)
        decision = await _run_takeover_probe(self.decide, probe_request)
        scope["takeover_action"] = decision.action.value

        if decision.action is TakeoverAction.METHOD_NOT_ALLOWED:
            await _send_method_not_allowed(scope, receive, send, decision)
            return

        replay_index = 0

        async def replay_receive() -> Message:
            nonlocal replay_index
            if replay_index < len(buffered_messages):
                message = buffered_messages[replay_index]
                replay_index += 1
                return message
            return await receive()

        target = self.app if decision.action is TakeoverAction.TAKE_OVER else self.fallback
        await target(scope, replay_receive, send)

    def __repr__(self) -> str:
        return f"{self.__class__.__name__}(app={self.app!r}, fallback={self.fallback!r}, decide={self.decide!r})"


# Terminology aliases for the verdict and the two-layer switch.
TakeoverVerdict = TakeoverDecision
FallbackApp = ConditionalFallback
TakeoverApp = ConditionalFallback
ConditionalFallbackApp = ConditionalFallback
