# Copyright 2014-2026 The aiosmtpd Developers
# SPDX-License-Identifier: Apache-2.0

"""Configurable trailing-note (tail-handle) validation stage.

Instrument notifications are delivered by SMTP to a duty machine.  The last
line of the message body carries a *handle* which routes the notification to
one particular experiment.  The body may also contain quoted text that looks
like a handle (for example a line in a cited log); such decoys must never be
mistaken for the real tail note.

This module provides a small receive-side stage that:

* inspects only the bounded tail of the body (a fixed number of trailing
  octets and lines);
* selects one of two configurable handle formats from the SMTP envelope
  (``MAIL FROM`` / ``RCPT TO``);
* validates the final non-empty line against the selected format;
* hands the *original*, untouched ``Envelope`` to the existing handler only
  when validation succeeds;
* returns a 5xx status on rejection without dropping the connection, so the
  same SMTP session can deliver the next message.

Typical usage::

    from aiosmtpd.controller import Controller
    from aiosmtpd.tailnote import TailNoteGuard

    class ExperimentInbox:
        def __init__(self):
            self.messages = []

        async def handle_DATA(self, server, session, envelope):
            self.messages.append(envelope)
            return "250 OK"

    inbox = ExperimentInbox()
    guard = TailNoteGuard(
        inbox,
        routes={"@instrument.example": "experiment",
                "@trial.example": "trial"},
    )
    controller = Controller(guard, hostname="127.0.0.1", port=8025)
    controller.start()

"""

from __future__ import annotations

import inspect
import logging
import re
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Mapping, Optional, Pattern, Sequence, Union

from public import public

from aiosmtpd.smtp import Envelope as SMTPEnvelope
from aiosmtpd.smtp import Session as SMTPSession
from aiosmtpd.smtp import SMTP as SMTPServer

log = logging.getLogger("mail.debug")

#: Maximum number of trailing octets inspected for the tail note.
DEFAULT_MAX_TAIL_BYTES = 4096
#: Maximum number of trailing lines retained/inspected.
DEFAULT_MAX_TAIL_LINES = 4
#: Maximum accepted length of the tail-note line itself.
DEFAULT_MAX_NOTE_LENGTH = 128
#: Default SMTP status returned when the tail note does not validate.
DEFAULT_REJECT_STATUS = "550 5.7.1 Tail-note validation failed"

#: Flat experiment handle, e.g. ``EXP-2026-008``.
EXPERIMENT_HANDLE_PATTERN = rb"EXP-\d{4}-\d{3,6}"
#: Hierarchical trial handle, e.g. ``TRIAL/SH01/20261207-008``.
TRIAL_HANDLE_PATTERN = rb"TRIAL/[A-Z0-9]{2,16}/[A-Z0-9][A-Z0-9-]{1,31}"


@public
@dataclass(frozen=True)
class TailNoteFormat:
    """One supported tail-note grammar.

    The candidate tail line is matched with :py:meth:`re.Pattern.fullmatch`,
    so the whole last line must be the handle (surrounding spaces/tabs are
    tolerated).  A quoted look-alike such as ``> EXP-2026-008`` therefore
    does not match a bare-handle format.
    """

    name: str
    pattern: Union[Pattern[bytes], bytes, str]
    description: str = ""
    max_length: int = DEFAULT_MAX_NOTE_LENGTH

    def __post_init__(self) -> None:
        if not self.name:
            raise ValueError("TailNoteFormat.name must be non-empty")
        if isinstance(self.pattern, (bytes, str)):
            object.__setattr__(self, "pattern", re.compile(self.pattern))
        if not isinstance(self.pattern, re.Pattern):
            raise TypeError("pattern must be a regex, bytes pattern, or str pattern")
        if self.max_length < 1:
            raise ValueError("max_length must be positive")

    def match_handle(self, line: Union[bytes, bytearray]) -> Optional[str]:
        """Return the matched handle text, or ``None`` if ``line`` is invalid."""
        if not isinstance(line, (bytes, bytearray)):
            raise TypeError("tail line must be bytes-like")
        candidate = bytes(line).strip(b" \t")
        if not candidate or len(candidate) > self.max_length:
            return None
        assert isinstance(self.pattern, re.Pattern)
        match = self.pattern.fullmatch(candidate)
        if match is None:
            return None
        try:
            return match.group(0).decode("ascii")
        except UnicodeDecodeError:
            return None


public(
    EXPERIMENT_FORMAT=TailNoteFormat(
        "experiment",
        EXPERIMENT_HANDLE_PATTERN,
        description="Flat experiment code such as EXP-2026-008.",
    ),
    TRIAL_FORMAT=TailNoteFormat(
        "trial",
        TRIAL_HANDLE_PATTERN,
        description="Hierarchical trial path such as TRIAL/SH01/20261207-008.",
    ),
)

#: The two built-in formats, keyed by their :attr:`TailNoteFormat.name`.
DEFAULT_FORMATS: Mapping[str, TailNoteFormat] = {
    EXPERIMENT_FORMAT.name: EXPERIMENT_FORMAT,  # type: ignore[name-defined]
    TRIAL_FORMAT.name: TRIAL_FORMAT,  # type: ignore[name-defined]
}

#: Default envelope routes.  Deployments normally override ``routes`` or
#: supply their own ``selector``.
DEFAULT_ROUTES: Mapping[str, str] = {
    "@experiment.duty.local": EXPERIMENT_FORMAT.name,  # type: ignore[name-defined]
    "@trial.duty.local": TRIAL_FORMAT.name,  # type: ignore[name-defined]
    "experiment": EXPERIMENT_FORMAT.name,  # type: ignore[name-defined]
    "trial": TRIAL_FORMAT.name,  # type: ignore[name-defined]
}


@public
class TailNoteRejected(Exception):
    """Raised internally when a message fails the tail-note check."""

    def __init__(
        self,
        reason: str,
        *,
        status: str = DEFAULT_REJECT_STATUS,
        format_name: Optional[str] = None,
        line: Optional[bytes] = None,
    ) -> None:
        super().__init__(reason)
        self.reason = reason
        self.status = status
        self.format_name = format_name
        self.line = line


@public
@dataclass(frozen=True)
class TailNoteDecision:
    """The result of a successful tail-note check."""

    handle: str
    format: TailNoteFormat
    line: bytes
    tail_lines: List[bytes]


@public
def bounded_tail_lines(
    data: Union[bytes, bytearray],
    *,
    max_bytes: int = DEFAULT_MAX_TAIL_BYTES,
    max_lines: int = DEFAULT_MAX_TAIL_LINES,
) -> List[bytes]:
    """Return the last lines of ``data`` using a bounded read.

    Only the final ``max_bytes`` octets are copied/sliced and at most
    ``max_lines`` lines are returned (oldest first).  CRLF/CR/LF line
    terminators are removed.  A single empty segment produced by a trailing
    line break is dropped; further trailing blank lines are returned so the
    caller can decide whether to skip them.
    """
    if not isinstance(data, (bytes, bytearray)):
        raise TypeError("data must be bytes-like")
    if max_bytes <= 0:
        raise ValueError("max_bytes must be positive")
    if max_lines <= 0:
        raise ValueError("max_lines must be positive")
    window = bytes(data[-max_bytes:])
    segments = window.split(b"\n")
    if segments and segments[-1] == b"":
        segments.pop()
    lines: List[bytes] = []
    for segment in reversed(segments):
        line = segment[:-1] if segment.endswith(b"\r") else segment
        lines.append(line)
        if len(lines) >= max_lines:
            break
    lines.reverse()
    return lines


@public
def last_nonempty_line(lines: Sequence[bytes]) -> Optional[bytes]:
    """Return the last line that contains non-whitespace content."""
    for line in reversed(lines):
        if line.strip(b" \t\r\n"):
            return line
    return None


def _address_matches(route_key: str, address: str) -> bool:
    """Match a route key against one envelope address.

    Supported key forms:

    * ``"@example.com"`` -- any address in the domain;
    * ``"duty@example.com"`` -- exact address;
    * ``"duty-exp"`` -- exact local part.
    """
    key = route_key.strip().lower()
    addr = address.strip().lower()
    if key.startswith("@"):
        return addr.endswith(key)
    if "@" in key:
        return addr == key
    return addr.split("@", 1)[0] == key


@public
class EnvelopeFormatSelector:
    """Select a format name from an envelope using an ordered route table."""

    def __init__(
        self,
        routes: Mapping[str, str],
        formats: Mapping[str, TailNoteFormat],
        *,
        default_format: Union[str, TailNoteFormat, None] = "experiment",
    ) -> None:
        self.routes = dict(routes)
        self.formats = dict(formats)
        for format_name in self.routes.values():
            if format_name not in self.formats:
                raise ValueError(
                    f"route references unknown format {format_name!r}; "
                    f"known: {sorted(self.formats)}"
                )
        if default_format is not None:
            if isinstance(default_format, TailNoteFormat):
                default_name = default_format.name
            else:
                default_name = default_format
            if default_name not in self.formats:
                raise ValueError(f"unknown default format {default_name!r}")
            self.default_format: Optional[str] = default_name
        else:
            self.default_format = None

    def select_name(self, envelope: SMTPEnvelope) -> Optional[str]:
        """Return the routed format name, or ``None`` when nothing matches."""
        addresses: List[str] = list(envelope.rcpt_tos)
        if envelope.mail_from:
            addresses.append(envelope.mail_from)
        for route_key, format_name in self.routes.items():
            if any(_address_matches(route_key, addr) for addr in addresses):
                return format_name
        return self.default_format

    def select(self, envelope: SMTPEnvelope) -> TailNoteFormat:
        """Return the :class:`TailNoteFormat` for ``envelope``."""
        name = self.select_name(envelope)
        if name is None:
            raise TailNoteRejected(
                "no tail-note format selected for this envelope",
                format_name=None,
            )
        return self.formats[name]


@public
class TailNoteChecker:
    """Configurable tail-note validation stage.

    Combine the two built-in formats (or supply custom
    :class:`TailNoteFormat` instances) with an envelope route table or a
    custom ``selector``.  All reads of the message body are bounded by
    ``max_tail_bytes`` / ``max_tail_lines``.
    """

    def __init__(
        self,
        *,
        formats: Optional[Mapping[str, TailNoteFormat]] = None,
        routes: Optional[Mapping[str, str]] = None,
        selector: Optional[Callable[[SMTPEnvelope], TailNoteFormat]] = None,
        default_format: Union[str, TailNoteFormat, None] = "experiment",
        max_tail_bytes: int = DEFAULT_MAX_TAIL_BYTES,
        max_tail_lines: int = DEFAULT_MAX_TAIL_LINES,
        max_note_length: int = DEFAULT_MAX_NOTE_LENGTH,
        reject_status: str = DEFAULT_REJECT_STATUS,
        skip_trailing_blank_lines: bool = True,
    ) -> None:
        self.formats: Dict[str, TailNoteFormat] = dict(formats or DEFAULT_FORMATS)
        if not self.formats:
            raise ValueError("at least one TailNoteFormat is required")
        if max_tail_bytes <= 0:
            raise ValueError("max_tail_bytes must be positive")
        if max_tail_lines <= 0:
            raise ValueError("max_tail_lines must be positive")
        if max_note_length <= 0:
            raise ValueError("max_note_length must be positive")
        self.max_tail_bytes = max_tail_bytes
        self.max_tail_lines = max_tail_lines
        self.max_note_length = max_note_length
        self.reject_status = reject_status
        self.skip_trailing_blank_lines = skip_trailing_blank_lines

        if selector is not None:
            self._selector: Callable[[SMTPEnvelope], TailNoteFormat] = selector
        else:
            route_table = DEFAULT_ROUTES if routes is None else routes
            self._selector = EnvelopeFormatSelector(
                route_table,
                self.formats,
                default_format=default_format,
            ).select

    def select_format(self, envelope: SMTPEnvelope) -> TailNoteFormat:
        """Select the format applicable to ``envelope``."""
        fmt = self._selector(envelope)
        if not isinstance(fmt, TailNoteFormat):
            raise TypeError("format selector must return a TailNoteFormat")
        return fmt

    def tail_lines(self, content: Union[bytes, bytearray]) -> List[bytes]:
        """Return the bounded tail lines of ``content``."""
        return bounded_tail_lines(
            content,
            max_bytes=self.max_tail_bytes,
            max_lines=self.max_tail_lines,
        )

    def check_content(
        self,
        envelope: SMTPEnvelope,
        content: Union[bytes, bytearray, str],
    ) -> TailNoteDecision:
        """Validate ``content`` against the format selected for ``envelope``."""
        try:
            fmt = self.select_format(envelope)
        except TailNoteRejected as rejected:
            rejected.status = self.reject_status
            raise
        if isinstance(content, str):
            content_bytes = content.encode("utf-8", errors="surrogateescape")
        elif isinstance(content, (bytes, bytearray)):
            content_bytes = bytes(content)
        else:
            raise TailNoteRejected(
                "message content must be bytes or str",
                status=self.reject_status,
                format_name=fmt.name,
            )
        tail_lines = self.tail_lines(content_bytes)
        if self.skip_trailing_blank_lines:
            candidate = last_nonempty_line(tail_lines)
        else:
            candidate = tail_lines[-1] if tail_lines else None
        if candidate is None:
            raise TailNoteRejected(
                "message has no tail note line",
                status=self.reject_status,
                format_name=fmt.name,
            )
        if len(candidate.strip(b" \t")) > self.max_note_length:
            raise TailNoteRejected(
                "tail note line exceeds the configured maximum length",
                status=self.reject_status,
                format_name=fmt.name,
                line=candidate,
            )
        handle = fmt.match_handle(candidate)
        if handle is None:
            raise TailNoteRejected(
                f"tail note does not match {fmt.name!r} handle format: "
                f"{candidate!r}",
                status=self.reject_status,
                format_name=fmt.name,
                line=candidate,
            )
        return TailNoteDecision(
            handle=handle,
            format=fmt,
            line=candidate,
            tail_lines=tail_lines,
        )

    def verify(self, envelope: SMTPEnvelope) -> TailNoteDecision:
        """Validate the tail note of the message carried by ``envelope``."""
        content: Union[bytes, str, None] = envelope.original_content
        if content is None:
            content = envelope.content
        if content is None:
            raise TailNoteRejected(
                "envelope carries no message content",
                status=self.reject_status,
            )
        return self.check_content(envelope, content)


#: Convenience alias for callers that prefer the "validator" naming.
TailNoteValidator = TailNoteChecker


async def _dispatch_to_handler(
    handler: Any,
    server: SMTPServer,
    session: SMTPSession,
    envelope: SMTPEnvelope,
) -> str:
    """Invoke the wrapped handler using the modern or legacy API."""
    handle_data = getattr(handler, "handle_DATA", None)
    if handle_data is not None:
        result = handle_data(server, session, envelope)
        if inspect.isawaitable(result):
            result = await result
        if result is None:
            return "250 OK"
        return str(result)
    process_message = getattr(handler, "process_message", None)
    if process_message is not None:
        assert session is not None
        result = process_message(
            session.peer,
            envelope.mail_from,
            envelope.rcpt_tos,
            envelope.content,
        )
        if inspect.isawaitable(result):
            result = await result
        return "250 OK" if result is None else str(result)
    raise TypeError(
        "TailNoteGuard wraps a handler that implements neither "
        "handle_DATA() nor process_message()"
    )


@public
class TailNoteGuard:
    """SMTP handler wrapper implementing the configurable tail-note stage.

    Construct it with the existing receiver handler (the one that actually
    routes/stores instrument notifications) and an optional
    :class:`TailNoteChecker`.  The guard is what you pass to
    :class:`aiosmtpd.controller.Controller`.
    """

    def __init__(
        self,
        handler: Any,
        checker: Optional[TailNoteChecker] = None,
        *,
        routes: Optional[Mapping[str, str]] = None,
        formats: Optional[Mapping[str, TailNoteFormat]] = None,
        selector: Optional[Callable[[SMTPEnvelope], TailNoteFormat]] = None,
        on_accept: Optional[Callable[[SMTPEnvelope, TailNoteDecision], None]] = None,
        on_reject: Optional[Callable[[SMTPEnvelope, TailNoteRejected], None]] = None,
        **checker_kwargs: Any,
    ) -> None:
        self.handler = handler
        self.checker = checker or TailNoteChecker(
            formats=formats,
            routes=routes,
            selector=selector,
            **checker_kwargs,
        )
        self.on_accept = on_accept
        self.on_reject = on_reject

    async def handle_DATA(
        self,
        server: SMTPServer,
        session: SMTPSession,
        envelope: SMTPEnvelope,
    ) -> str:
        """Validate the tail note; forward the original envelope on success."""
        try:
            decision = self.checker.verify(envelope)
        except TailNoteRejected as rejected:
            log.warning(
                "Tail-note check rejected %s -> %s: %s",
                envelope.mail_from,
                envelope.rcpt_tos,
                rejected.reason,
            )
            if self.on_reject is not None:
                self.on_reject(envelope, rejected)
            return rejected.status
        log.info(
            "Tail-note accepted handle=%r format=%s from=%s rcpt=%s",
            decision.handle,
            decision.format.name,
            envelope.mail_from,
            envelope.rcpt_tos,
        )
        if self.on_accept is not None:
            self.on_accept(envelope, decision)
        return await _dispatch_to_handler(self.handler, server, session, envelope)


#: Alias for pipelines that think of the guard as the check "stage".
TailNoteStage = TailNoteGuard

#: Alias matching the common aiosmtpd "handler" naming convention.
TailNoteHandler = TailNoteGuard

public(
    TailNoteValidator=TailNoteChecker,
    TailNoteStage=TailNoteGuard,
    TailNoteHandler=TailNoteGuard,
    DEFAULT_FORMATS=DEFAULT_FORMATS,
    DEFAULT_ROUTES=DEFAULT_ROUTES,
    DEFAULT_REJECT_STATUS=DEFAULT_REJECT_STATUS,
    DEFAULT_MAX_TAIL_BYTES=DEFAULT_MAX_TAIL_BYTES,
    DEFAULT_MAX_TAIL_LINES=DEFAULT_MAX_TAIL_LINES,
    DEFAULT_MAX_NOTE_LENGTH=DEFAULT_MAX_NOTE_LENGTH,
    EXPERIMENT_HANDLE_PATTERN=EXPERIMENT_HANDLE_PATTERN,
    TRIAL_HANDLE_PATTERN=TRIAL_HANDLE_PATTERN,
)
