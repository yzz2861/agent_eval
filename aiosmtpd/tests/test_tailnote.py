# Copyright 2014-2026 The aiosmtpd Developers
# SPDX-License-Identifier: Apache-2.0

"""Tests for the configurable trailing-note validation stage.

The headline scenario is a real loopback SMTP delivery:

* a message whose body contains dot-stuffed lines and quoted look-alike
  handles (a fake tail note as the final line) is rejected with 550 and
  never reaches the existing handler;
* the very same TCP connection then delivers a valid message (using the
  second envelope-selected format) which is accepted and forwarded with its
  original body intact.
"""

from __future__ import annotations

import asyncio
import contextlib
import socket
import smtplib
from contextlib import closing
from typing import List, Tuple

import pytest

from aiosmtpd.controller import Controller
from aiosmtpd.smtp import Envelope
from aiosmtpd.tailnote import (
    DEFAULT_REJECT_STATUS,
    TailNoteChecker,
    TailNoteFormat,
    TailNoteGuard,
    TailNoteRejected,
    bounded_tail_lines,
)

ROUTE_TABLE = {
    "@instrument-notify.example": "experiment",
    "@trial-notify.example": "trial",
}

EXPERIMENT_RCPT = "duty@instrument-notify.example"
TRIAL_RCPT = "duty@trial-notify.example"


def free_port() -> int:
    """Return an unused loopback TCP port."""
    with closing(socket.socket(socket.AF_INET, socket.SOCK_STREAM)) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


class RecordingHandler:
    """The pre-existing handler that actually stores/routes notifications."""

    def __init__(self) -> None:
        self.envelopes: List[Envelope] = []

    async def handle_DATA(self, server, session, envelope: Envelope) -> str:
        self.envelopes.append(envelope)
        return "250 OK"


@pytest.fixture
def duty_server() -> Tuple[Controller, RecordingHandler, int]:
    port = free_port()
    inbox = RecordingHandler()
    guard = TailNoteGuard(inbox, routes=ROUTE_TABLE)
    controller = Controller(guard, hostname="127.0.0.1", port=port)
    controller.start()
    try:
        yield controller, inbox, port
    finally:
        controller.stop()


def read_smtp_reply(stream) -> Tuple[int, bytes]:
    """Read one SMTP reply, honoring multi-line 250-style responses."""
    chunks: List[bytes] = []
    while True:
        line = stream.readline()
        if not line:
            raise ConnectionError("SMTP connection closed while reading reply")
        chunks.append(line)
        if len(line) >= 4 and line[3:4] == b" ":
            break
    code = int(chunks[-1][:3])
    return code, b"".join(chunks)


class RawLoopbackClient:
    """Minimal raw SMTP client that keeps one connection across transactions."""

    def __init__(self, port: int, host: str = "127.0.0.1") -> None:
        self.sock = socket.create_connection((host, port), timeout=5.0)
        self.stream = self.sock.makefile("rb")
        code, _ = read_smtp_reply(self.stream)
        assert code == 220
        code, _ = self.command(b"EHLO loopback-duty")
        assert code == 250

    def command(self, command: bytes) -> Tuple[int, bytes]:
        self.sock.sendall(command + b"\r\n")
        return read_smtp_reply(self.stream)

    def deliver(
        self,
        *,
        mail_from: str,
        rcpt_to: str,
        logical_lines: List[bytes],
    ) -> Tuple[int, bytes]:
        """Run one MAIL/RCPT/DATA transaction with explicit dot-stuffing."""
        code, _ = self.command(b"MAIL FROM:<%b>" % mail_from.encode("ascii"))
        assert code == 250, f"MAIL FROM failed: {code}"
        code, _ = self.command(b"RCPT TO:<%b>" % rcpt_to.encode("ascii"))
        assert code == 250, f"RCPT TO failed: {code}"
        code, _ = self.command(b"DATA")
        assert code == 354, f"DATA refused: {code}"
        payload = bytearray()
        for line in logical_lines:
            # RFC 5321 transparency: a content line beginning with '.' is
            # transmitted with an extra leading dot.
            if line.startswith(b"."):
                payload += b"."
            payload += line
            payload += b"\r\n"
        payload += b".\r\n"
        self.sock.sendall(bytes(payload))
        return read_smtp_reply(self.stream)

    def close(self) -> None:
        with contextlib.suppress(OSError):
            self.command(b"QUIT")
        self.stream.close()
        self.sock.close()


# region #### Pure checker behaviour ##################################################


def test_bounded_tail_lines_respect_byte_and_line_caps() -> None:
    data = b"line-one\r\nline-two\r\nline-three\r\nline-four\r\n"
    lines = bounded_tail_lines(data, max_bytes=1000, max_lines=2)
    assert lines == [b"line-three", b"line-four"]

    # The byte bound is honoured: a 6-octet window cuts inside the last
    # line, so only its tail fragment "four" is returned.
    lines = bounded_tail_lines(data, max_bytes=6, max_lines=10)
    assert lines == [b"four"]

    # A window covering exactly the last line returns it whole.
    lines = bounded_tail_lines(data, max_bytes=11, max_lines=10)
    assert lines == [b"line-four"]

    with pytest.raises(ValueError):
        bounded_tail_lines(data, max_bytes=0)
    with pytest.raises(ValueError):
        bounded_tail_lines(data, max_lines=0)


def test_builtin_formats_accept_canonical_handles() -> None:
    checker = TailNoteChecker(routes=ROUTE_TABLE)
    exp_env = Envelope()
    exp_env.mail_from = "s@instrument-notify.example"
    exp_env.rcpt_tos = [EXPERIMENT_RCPT]
    exp_env.original_content = b"notes\r\nEXP-2026-008\r\n"
    decision = checker.verify(exp_env)
    assert decision.handle == "EXP-2026-008"
    assert decision.format.name == "experiment"

    trial_env = Envelope()
    trial_env.mail_from = "s@trial-notify.example"
    trial_env.rcpt_tos = [TRIAL_RCPT]
    trial_env.original_content = b"notes\r\nTRIAL/SH01/20261207-008\r\n"
    decision = checker.verify(trial_env)
    assert decision.handle == "TRIAL/SH01/20261207-008"
    assert decision.format.name == "trial"


@pytest.mark.parametrize(
    "candidate",
    [
        b"> EXP-2026-008",          # quoted look-alike as the last line
        b'"EXP-2026-008"',         # quoted handle inside quotes
        b"handle: EXP-2026-008",   # prefixed note
        b"EXP-2026-00X",           # malformed sequence
        b"EXP-2026-8",             # too few digits
        b"",                       # empty note
    ],
)
def test_experiment_format_rejects_fake_tail_notes(candidate: bytes) -> None:
    fmt = TailNoteFormat("experiment", rb"EXP-\d{4}-\d{3,6}")
    assert fmt.match_handle(candidate) is None


def test_quoted_decoys_earlier_in_body_do_not_route() -> None:
    checker = TailNoteChecker(routes=ROUTE_TABLE)
    envelope = Envelope()
    envelope.mail_from = "s@instrument-notify.example"
    envelope.rcpt_tos = [EXPERIMENT_RCPT]
    envelope.original_content = (
        b"See the old citation EXP-2026-007 and the joke EXP-2026-008.\r\n"
        b"> EXP-2026-009 was quoted in the log\r\n"
        b".dot-leading content line\r\n"
        b"EXP-2026-010\r\n"
    )
    decision = checker.verify(envelope)
    # Only the genuine final line is selected, despite valid-looking decoys.
    assert decision.handle == "EXP-2026-010"


def test_envelope_selector_supports_domain_exact_and_local_part() -> None:
    checker = TailNoteChecker(
        routes={
            "@lab.example": "experiment",
            "duty-trial@ops.example": "trial",
            "duty-exp": "experiment",
        },
        default_format="trial",
    )
    domain_env = Envelope()
    domain_env.rcpt_tos = ["anyone@lab.example"]
    assert checker.select_format(domain_env).name == "experiment"

    exact_env = Envelope()
    exact_env.rcpt_tos = ["duty-trial@ops.example"]
    assert checker.select_format(exact_env).name == "trial"

    local_env = Envelope()
    local_env.rcpt_tos = ["duty-exp@somewhere.example"]
    assert checker.select_format(local_env).name == "experiment"

    default_env = Envelope()
    default_env.rcpt_tos = ["nobody@else.example"]
    assert checker.select_format(default_env).name == "trial"


def test_unknown_route_format_is_configuration_error() -> None:
    with pytest.raises(ValueError):
        TailNoteChecker(routes={"@x.example": "does-not-exist"})


def test_bounded_window_still_finds_final_handle_in_huge_body() -> None:
    checker = TailNoteChecker(max_tail_bytes=256, max_tail_lines=2)
    envelope = Envelope()
    envelope.rcpt_tos = [EXPERIMENT_RCPT]
    envelope.mail_from = "s@instrument-notify.example"
    envelope.original_content = b"z" * 100_000 + b"\r\nEXP-2026-042\r\n"
    assert checker.verify(envelope).handle == "EXP-2026-042"


def test_rejection_carries_configurable_status() -> None:
    checker = TailNoteChecker(
        routes=ROUTE_TABLE,
        reject_status="550 5.7.9 custom tail note reject",
    )
    envelope = Envelope()
    envelope.rcpt_tos = [EXPERIMENT_RCPT]
    envelope.original_content = b"no handle here\r\n"
    with pytest.raises(TailNoteRejected) as exc_info:
        checker.verify(envelope)
    assert exc_info.value.status == "550 5.7.9 custom tail note reject"


def test_guard_forwards_same_envelope_to_sync_inner_handler() -> None:
    seen: dict = {}

    class SyncInner:
        def handle_DATA(self, server, session, envelope):  # noqa: ANN001
            seen["envelope"] = envelope
            return "250 OK"

    guard = TailNoteGuard(SyncInner(), routes=ROUTE_TABLE)
    envelope = Envelope()
    envelope.rcpt_tos = [TRIAL_RCPT]
    envelope.original_content = b"body\r\nTRIAL/SH01/20261207-008\r\n"
    status = asyncio.run(guard.handle_DATA(None, None, envelope))
    assert status == "250 OK"
    assert seen["envelope"] is envelope
    assert envelope.original_content == b"body\r\nTRIAL/SH01/20261207-008\r\n"


def test_guard_rejection_does_not_call_inner_handler() -> None:
    called = []

    class Inner:
        async def handle_DATA(self, server, session, envelope):
            called.append(envelope)
            return "250 OK"

    guard = TailNoteGuard(Inner(), routes=ROUTE_TABLE)
    envelope = Envelope()
    envelope.rcpt_tos = [EXPERIMENT_RCPT]
    envelope.original_content = b"body\r\nnot-a-handle\r\n"
    status = asyncio.run(guard.handle_DATA(None, None, envelope))
    assert status == DEFAULT_REJECT_STATUS
    assert called == []


# endregion

# region #### Loopback acceptance scenarios ###########################################


def test_raw_loopback_reject_then_accept_on_same_connection(
    duty_server: Tuple[Controller, RecordingHandler, int],
) -> None:
    _controller, inbox, port = duty_server
    client = RawLoopbackClient(port)
    try:
        # 1) Rejected delivery: dot-stuffed content line plus quoted
        #    look-alike handles, with a quoted fake tail note as the last line.
        rejected_lines = [
            b"Instrument notification for chamber 3.",
            b"> Quoted from the duty log: EXP-2026-007",
            b'The operator wrote "EXP-2026-008" as a decoy.',
            b".calibration-dot-line",
            b"Readings nominal; awaiting the real note.",
            b"> EXP-2026-008",
        ]
        code, text = client.deliver(
            mail_from="sensor-3@instrument-notify.example",
            rcpt_to=EXPERIMENT_RCPT,
            logical_lines=rejected_lines,
        )
        assert code == 550, text
        assert b"Tail-note" in text
        assert inbox.envelopes == []

        # The rejected transaction must not have torn down the connection.
        code, _ = client.command(b"NOOP")
        assert code == 250

        # 2) Accepted delivery on the SAME socket, routed by the second
        #    envelope-selected format; it also carries dot lines and decoys.
        accepted_lines = [
            b"Trial telemetry batch 2026-12-07.",
            b"> Cross-system quote: EXP-2026-008 (different grammar).",
            b".trial-dot-line",
            b"Status nominal.",
            b"TRIAL/SH01/20261207-008",
        ]
        code, text = client.deliver(
            mail_from="rig@trial-notify.example",
            rcpt_to=TRIAL_RCPT,
            logical_lines=accepted_lines,
        )
        assert code == 250, text

        assert len(inbox.envelopes) == 1
        received = inbox.envelopes[0]
        assert received.rcpt_tos == [TRIAL_RCPT]
        expected_body = b"\r\n".join(accepted_lines) + b"\r\n"
        # The existing handler receives the original body: dot transparency has
        # been undone by the SMTP layer and nothing was stripped/rewritten.
        assert received.original_content == expected_body
        assert received.content == expected_body
        assert b".trial-dot-line" in received.original_content
        assert received.original_content.endswith(b"TRIAL/SH01/20261207-008\r\n")
    finally:
        client.close()


def test_smtplib_same_client_rejects_then_accepts(
    duty_server: Tuple[Controller, RecordingHandler, int],
) -> None:
    _controller, inbox, port = duty_server
    client = smtplib.SMTP("127.0.0.1", port, timeout=5.0)
    try:
        bad_message = (
            "From: sensor-3@instrument-notify.example\r\n"
            "To: duty@instrument-notify.example\r\n"
            "Subject: fake tail note\r\n"
            "\r\n"
            "Instrument reading.\r\n"
            "> Quoted old handle EXP-2026-007\r\n"
            "> EXP-2026-008\r\n"
        )
        with pytest.raises(smtplib.SMTPDataError) as exc_info:
            client.sendmail(
                "sensor-3@instrument-notify.example",
                [EXPERIMENT_RCPT],
                bad_message,
            )
        assert exc_info.value.smtp_code == 550
        assert inbox.envelopes == []
        assert client.sock is not None  # connection still open after rejection

        good_message = (
            "From: rig@trial-notify.example\r\n"
            "To: duty@trial-notify.example\r\n"
            "Subject: valid tail note\r\n"
            "\r\n"
            "Trial telemetry.\r\n"
            "> Cross-system decoy EXP-2026-008\r\n"
            ".dot-line-in-body\r\n"
            "TRIAL/SH01/20261207-008\r\n"
        )
        client.sendmail(
            "rig@trial-notify.example",
            [TRIAL_RCPT],
            good_message,
        )
        assert len(inbox.envelopes) == 1
        received = inbox.envelopes[0]
        assert b".dot-line-in-body" in received.original_content
        assert received.original_content.endswith(b"TRIAL/SH01/20261207-008\r\n")
        client.quit()
    finally:
        with contextlib.suppress(OSError):
            client.close()


# endregion
