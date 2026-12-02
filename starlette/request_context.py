from __future__ import annotations

from contextvars import ContextVar, Token
from typing import Any

from starlette.types import Scope


class RequestTrackingContext:
    def __init__(self) -> None:
        self.events: list[Any] = []

    def append_event(self, event: Any) -> None:
        self.events.append(event)


_request_tracking_context: ContextVar[RequestTrackingContext | None] = ContextVar(
    "request_tracking_context", default=None
)


def get_request_tracking_context() -> RequestTrackingContext | None:
    return _request_tracking_context.get()


def set_request_tracking_context(context: RequestTrackingContext) -> Token[RequestTrackingContext | None]:
    return _request_tracking_context.set(context)


def reset_request_tracking_context(token: Token[RequestTrackingContext | None]) -> None:
    _request_tracking_context.reset(token)


def ensure_request_tracking_context(scope: Scope) -> RequestTrackingContext:
    context = scope.get("starlette.request_tracking_context")
    if context is None:
        context = RequestTrackingContext()
        scope["starlette.request_tracking_context"] = context
    return context
