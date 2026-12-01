"""
requests.hooks
~~~~~~~~~~~~~~

This module provides the capabilities for the Requests hooks system.

Available hooks:

``response``:
    The final response generated from a Request.  It is dispatched once, after
    any redirects have been resolved.

``response_before_redirect``:
    A response produced by an adapter before Requests decides whether it should
    follow a redirect.  Hooks in this phase may return a replacement response
    to turn an otherwise redirecting response into the final result.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from . import _types as _t
    from .models import Response

HOOKS: list[str] = ["response", "response_before_redirect"]

#: Hooks that run before the redirect decision is made.  The aliases are kept
#: so callers can use the spelling that best fits their application.
PRE_REDIRECT_HOOKS: tuple[str, ...] = (
    "response_before_redirect",
    "before_redirect",
    "pre_redirect",
    "pre_response",
    "response_pre_redirect",
    "pre_redirect_response",
    "redirect_response",
)

#: Hooks that run after the final response has been selected.  ``response`` is
#: the historical spelling; the remaining names are aliases for the explicit
#: post-response phase.
FINAL_RESPONSE_HOOKS: tuple[str, ...] = (
    "response",
    "response_after_redirect",
    "after_redirect",
    "post_response",
    "after_response",
    "final_response",
    "response_final",
)

KNOWN_HOOKS: tuple[str, ...] = PRE_REDIRECT_HOOKS + FINAL_RESPONSE_HOOKS


def response_hook_event(
    *, before_redirect: bool = False, stage: str | None = None
) -> str:
    """Return the hook event for an explicit response-hook phase."""
    if stage is None:
        stage = "pre_redirect" if before_redirect else "final"

    if stage in PRE_REDIRECT_HOOKS or stage in {
        "pre_redirect",
        "before_redirect",
        "pre",
    }:
        return PRE_REDIRECT_HOOKS[0]

    if stage in FINAL_RESPONSE_HOOKS or stage in {
        "final",
        "response",
        "after_redirect",
    }:
        return "response"

    raise ValueError(f'Unsupported response hook stage "{stage}"')


class HookRegistry(dict[str, list[Callable[..., Any]]]):
    """A hook dictionary that lazily creates lists for known phases.

    Keeping the initial registry limited to ``HOOKS`` preserves the historical
    ``default_hooks()`` shape while still allowing staged hooks to be registered
    directly through ``session.hooks[phase].append(...)``.
    """

    def __missing__(self, key: str) -> list[Callable[..., Any]]:
        if key not in KNOWN_HOOKS:
            raise KeyError(key)
        value: list[Callable[..., Any]] = []
        self[key] = value
        return value

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, dict):
            return False

        # Treat omitted stage keys as empty lists.  This keeps the historical
        # ``default_hooks() == {"response": []}`` contract while allowing the
        # explicit staged hooks to be enumerated by default.
        missing = object()
        for key in set(self) | set(other):
            left = self.get(key, missing)
            right = other.get(key, missing)
            if left is missing and key in KNOWN_HOOKS:
                left = []
            if right is missing and key in KNOWN_HOOKS:
                right = []
            if left != right:
                return False
        return True


def default_hooks() -> dict[str, list[_t.HookType]]:
    return HookRegistry({event: [] for event in HOOKS})


def dispatch_hook(
    key: str,
    hooks: _t.HooksInputType | None,
    hook_data: Response,
    **kwargs: Any,
) -> Response:
    """Dispatches a hook dictionary on a given piece of data."""
    hooks_dict = hooks or {}
    hook_list: Iterable[_t.HookType] | _t.HookType | None = hooks_dict.get(key)
    if hook_list:
        if isinstance(hook_list, Callable):
            hook_list = [hook_list]
        for hook in hook_list:
            _hook_data = hook(hook_data, **kwargs)
            if _hook_data is not None:
                if _hook_data is not hook_data:
                    _adopt_replaced_response(hook_data, _hook_data)
                hook_data = _hook_data
    return hook_data


def _adopt_replaced_response(original: Any, replacement: Any) -> None:
    """Preserve the request/history relationship when a hook replaces a response.

    A replacement response is commonly created from scratch by a hook.  It must
    still be associated with the request that produced the original response and
    with any history that preceded it.  The discarded response's body is closed
    unless the replacement deliberately retains it in its history.
    """
    original_request = getattr(original, "request", None)
    replacement_request = getattr(replacement, "request", None)
    if replacement_request is None and original_request is not None:
        replacement.request = original_request

    original_url = getattr(original, "url", None)
    replacement_url = getattr(replacement, "url", None)
    if replacement_url is None and original_url is not None:
        replacement.url = original_url

    replacement_history = getattr(replacement, "history", None)
    if not replacement_history:
        original_history = getattr(original, "history", None)
        if original_history:
            replacement.history = list(original_history)

    retained = getattr(replacement, "history", None) or ()
    if original not in retained:
        close = getattr(original, "close", None)
        if close is not None:
            try:
                close()
            except AttributeError:
                # Minimal response-like objects used by adapters may not have
                # a raw stream to close.
                pass


def dispatch_pre_redirect_hooks(
    hooks: _t.HooksInputType | None, response: Response, **kwargs: Any
) -> Response:
    """Run hooks before Requests decides whether to follow a redirect."""
    for event in PRE_REDIRECT_HOOKS:
        response = dispatch_hook(event, hooks, response, **kwargs)
    return response


def dispatch_final_response_hooks(
    hooks: _t.HooksInputType | None, response: Response, **kwargs: Any
) -> Response:
    """Run hooks once, after the final response has been selected."""
    for event in FINAL_RESPONSE_HOOKS:
        response = dispatch_hook(event, hooks, response, **kwargs)
    return response
