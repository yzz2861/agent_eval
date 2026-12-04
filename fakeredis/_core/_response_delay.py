from __future__ import annotations

import asyncio
import inspect
import threading
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from typing import Any

ResponseDelayPredicate = Callable[..., bool]
ResponseDelayHook = Callable[..., Any]

_PARAMETER_ALIASES = {
    "socket": ("socket", "sock", "connection", "conn", "client"),
    "command": ("command", "cmd", "name"),
    "args": ("args", "arguments", "command_args", "cmd_args"),
    "reply": ("reply", "response", "result", "msg", "message"),
}


def _command_names(command: str | bytes | Iterable[str | bytes] | None) -> frozenset[str] | None:
    if command is None:
        return None
    if isinstance(command, (str, bytes)):
        commands = [command]
    else:
        commands = list(command)
    return frozenset((c.decode() if isinstance(c, bytes) else c).upper() for c in commands)


def call_with_supported_args(func: Callable[..., Any], /, **values: Any) -> Any:
    """Call a user hook with as many leading positional arguments as it accepts.

    Hooks are usually written for just the reply or the command, while the server has more context available. Parameters
    are matched by their names when they are recognisable (`reply`/`response`, `socket`/`sock`, and so on), falling back
    to the order in `values` for anonymous names.
    """
    try:
        parameters = inspect.signature(func).parameters.values()
    except (TypeError, ValueError):
        return func(*values.values())
    ordered = tuple(values.values())
    positional = [
        parameter
        for parameter in parameters
        if parameter.kind in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
    ]
    accepts_more = any(parameter.kind == inspect.Parameter.VAR_POSITIONAL for parameter in parameters)
    if accepts_more:
        return func(*ordered)
    arguments = []
    for index, parameter in enumerate(positional):
        name = parameter.name.lower()
        match = next((key for key, aliases in _PARAMETER_ALIASES.items() if name in aliases and key in values), None)
        arguments.append(values[match] if match is not None else (ordered[index] if index < len(ordered) else None))
    return func(*arguments)


def accepts_command_argument(func: Callable[..., Any]) -> bool:
    """Whether `func` can see the command name, rather than only its reply."""
    try:
        parameters = inspect.signature(func).parameters
    except (TypeError, ValueError):
        return False
    return any(
        parameter.kind == inspect.Parameter.VAR_POSITIONAL or parameter.name.lower() in _PARAMETER_ALIASES["command"]
        for parameter in parameters.values()
    )


def _is_closed(socket: Any) -> bool:
    closed = getattr(socket, "_closed_event", None)
    return bool(closed is not None and closed.is_set())


def _gate_is_set(gate: Any) -> bool | None:
    """Whether a gate is open, or None when it is an awaitable event rather than a polling one."""
    if isinstance(gate, asyncio.Event):
        return None
    if isinstance(gate, threading.Event):
        return gate.is_set()
    if callable(gate) and not hasattr(gate, "wait"):
        return bool(gate())
    is_set = getattr(gate, "is_set", None)
    if is_set is not None:
        return bool(is_set())
    return None


@dataclass
class ResponseDelay:
    """An opt-in pause between a command's effects and its reply to one client.

    The command has already run and written back its state when this is consulted, so, for example, an XREADGROUP
    that delivered an entry has already put it in the consumer group's PEL. Waiting here holds the reply back without
    holding the server lock, which lets other clients observe that pending state.

    :param command: The command(s) to pause, case-insensitively. None pauses any command.
    :param seconds: The longest time to wait. 0 with a gate waits until the gate opens.
    :param gate: A `threading.Event`/`asyncio.Event`, or a callable that returns true once the reply may be released.
    :param when: Called as `when(args, reply)` (or with fewer arguments) to select individual replies.
    :param scope: Called with the socket to restrict which connection is paused.
    :param once: Whether only the first matching reply is held back.
    """

    command: str | bytes | Iterable[str | bytes] | None = None
    seconds: float = 0.0
    gate: Any = None
    when: ResponseDelayPredicate | None = None
    scope: ResponseDelayPredicate | None = None
    once: bool = True
    _commands: frozenset[str] | None = field(default=None, init=False, repr=False)
    _lock: threading.Lock = field(default_factory=threading.Lock, init=False, repr=False)
    _claimed: bool = field(default=False, init=False, repr=False)
    _cancelled: threading.Event = field(default_factory=threading.Event, init=False, repr=False)

    def __post_init__(self) -> None:
        self._commands = _command_names(self.command)
        if self.seconds < 0:
            raise ValueError("response delay must not be negative")

    def matches(self, socket: Any, command: str, args: tuple[bytes, ...], reply: Any) -> bool:
        if self._commands is not None and command.upper() not in self._commands:
            return False
        if self.scope is not None and not call_with_supported_args(self.scope, socket=socket):
            return False
        if self.when is not None and not call_with_supported_args(self.when, args=args, reply=reply, socket=socket):
            return False
        if self.once:
            with self._lock:
                if self._claimed:
                    return False
                self._claimed = True
        return True

    def wait(self, socket: Any) -> None:
        """Hold a sync client's reply until the gate opens, the delay expires, or the socket closes."""
        deadline = time.monotonic() + self.seconds if self.seconds else None
        while not _is_closed(socket) and not self._cancelled.is_set():
            if self.gate is None:
                if deadline is None:
                    return
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return
                time.sleep(remaining)
                return

            open_ = _gate_is_set(self.gate)
            if open_ is True:
                return
            remaining = None if deadline is None else deadline - time.monotonic()
            if remaining is not None and remaining <= 0:
                return
            if isinstance(self.gate, threading.Event):
                if self.gate.wait(0.01 if remaining is None else min(remaining, 0.01)):
                    return
            elif open_ is None:
                # An asyncio.Event cannot be awaited from this sync path; poll its state without blocking the loop.
                time.sleep(0.01 if remaining is None else min(remaining, 0.01))
            else:
                return

    async def async_wait(self, socket: Any) -> None:
        """Hold an async client's reply without blocking the event loop."""
        loop = asyncio.get_running_loop()
        deadline = loop.time() + self.seconds if self.seconds else None
        if inspect.isawaitable(self.gate):
            remaining = None if deadline is None else max(0.0, deadline - loop.time())
            try:
                await asyncio.wait_for(self.gate, remaining)
            except asyncio.TimeoutError:
                pass
            return
        while not _is_closed(socket) and not self._cancelled.is_set():
            if self.gate is None:
                if deadline is None:
                    return
                remaining = deadline - loop.time()
                if remaining <= 0:
                    return
                await asyncio.sleep(remaining)
                return

            if isinstance(self.gate, asyncio.Event):
                remaining = None if deadline is None else deadline - loop.time()
                if remaining is not None and remaining <= 0:
                    return
                try:
                    await asyncio.wait_for(self.gate.wait(), remaining)
                except asyncio.TimeoutError:
                    pass
                return

            if _gate_is_set(self.gate) is True:
                return
            remaining = None if deadline is None else deadline - loop.time()
            if remaining is not None and remaining <= 0:
                return
            await asyncio.sleep(0.01 if remaining is None else min(remaining, 0.01))

    def release(self) -> None:
        """Open the gate, if it is an event or exposes a ``set`` method."""
        set_ = getattr(self.gate, "set", None)
        if set_ is not None:
            set_()
        else:
            self.cancel()

    def cancel(self) -> None:
        """Stop waiting and allow the held reply to be queued."""
        self._cancelled.set()

    def __enter__(self) -> ResponseDelay:
        return self

    def __exit__(self, *_: Any) -> None:
        self.release()


__all__ = [
    "ResponseDelay",
    "ResponseDelayHook",
    "ResponseDelayPredicate",
    "accepts_command_argument",
    "call_with_supported_args",
]
