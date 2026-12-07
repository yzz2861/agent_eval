# Copyright 2014-2021 The aiosmtpd Developers
# SPDX-License-Identifier: Apache-2.0

"""Test custom ESMTP extension parameters registered at startup."""

import asyncio
from contextlib import suppress
from smtplib import SMTP as SMTPClient
from typing import Generator, Tuple
from unittest import mock
from urllib.parse import unquote_plus

import pytest

from aiosmtpd.controller import Controller
from aiosmtpd.handlers import Sink
from aiosmtpd.smtp import SMTP as Server, ExtensionParameter
from aiosmtpd.testing.helpers import ReceivingHandler, catchup_delay


BCRLF = b"\r\n"

# Four legacy measurement devices, each submitting its own parameter on MAIL
# and/or RCPT. XLOC carries an encoded value that decodes to a string
# containing spaces.
DEVICE_PARAMS = [
    ExtensionParameter("XDEVID", commands=("MAIL",), value_required=True),
    ExtensionParameter(
        "XLOC",
        commands=("MAIL",),
        value_required=True,
        decoder=unquote_plus,
        requires=("XDEVID",),
    ),
    ExtensionParameter(
        "XMODE", commands=("MAIL", "RCPT"), conflicts=("XLEGACY",)
    ),
    ExtensionParameter("XLEGACY", commands=("RCPT",)),
]

DEVICE_KEYWORDS = {"xdevid", "xloc", "xmode", "xlegacy"}

# The exact parameter set the devices submit, reused for every profile.
MAIL_CMD = (
    "MAIL FROM: <device@example.com> XDEVID=UA-137 XLOC=Hall+4+North XMODE"
)
RCPT_CMD = "RCPT TO: <collector@example.com> XMODE"

PROFILE_A_PORT = 8141
PROFILE_B_PORT = 8142

HandlerController = Tuple[ReceivingHandler, Controller]


@pytest.fixture
def profile_a(get_controller) -> Generator[HandlerController, None, None]:
    """Server profile with the device extension parameters registered."""
    handler = ReceivingHandler()
    controller = get_controller(
        handler,
        hostname="127.0.0.1",
        port=PROFILE_A_PORT,
        extension_params=DEVICE_PARAMS,
    )
    controller.start()
    #
    yield handler, controller
    #
    controller.stop()


@pytest.fixture
def profile_b(get_controller) -> Generator[HandlerController, None, None]:
    """Server profile without any registered extension parameters."""
    handler = ReceivingHandler()
    controller = get_controller(handler, hostname="127.0.0.1", port=PROFILE_B_PORT)
    controller.start()
    #
    yield handler, controller
    #
    controller.stop()


def send_device_mail(client: SMTPClient) -> None:
    code, _ = client.docmd(MAIL_CMD)
    assert code == 250
    code, _ = client.docmd(RCPT_CMD)
    assert code == 250
    client.data(b"Subject: reading" + b"\r\n" * 2 + b"42.0")
    catchup_delay()


class TestTwoProfiles:
    """Same parameter set sent to two local SMTP profiles."""

    def test_ehlo_capabilities_differ(self, profile_a, profile_b):
        _, contr_a = profile_a
        _, contr_b = profile_b
        with SMTPClient(contr_a.hostname, contr_a.port) as client:
            client.ehlo("testclient")
            assert DEVICE_KEYWORDS <= set(client.esmtp_features)
        with SMTPClient(contr_b.hostname, contr_b.port) as client:
            client.ehlo("testclient")
            assert not DEVICE_KEYWORDS & set(client.esmtp_features)

    def test_envelope_on_profile_a(self, profile_a):
        handler, controller = profile_a
        with SMTPClient(controller.hostname, controller.port) as client:
            client.ehlo("testclient")
            send_device_mail(client)
        assert len(handler.box) == 1
        envelope = handler.box[0]
        # Structured, decoded values
        assert envelope.mail_extensions == {
            "XDEVID": "UA-137",
            "XLOC": "Hall 4 North",
            "XMODE": True,
        }
        assert envelope.rcpt_extensions == [{"XMODE": True}]
        # Raw parameters are preserved as well
        assert envelope.mail_options == [
            "XDEVID=UA-137",
            "XLOC=HALL+4+NORTH",
            "XMODE",
        ]
        assert envelope.rcpt_options == ["XMODE"]

    def test_envelope_on_profile_b(self, profile_b):
        handler, controller = profile_b
        with SMTPClient(controller.hostname, controller.port) as client:
            client.ehlo("testclient")
            code, mesg = client.docmd(MAIL_CMD)
            assert code == 555
            assert b"not recognized or not implemented" in mesg
            code, _ = client.docmd("MAIL FROM: <device@example.com>")
            assert code == 250
            code, mesg = client.docmd(RCPT_CMD)
            assert code == 555
            assert b"not recognized or not implemented" in mesg
        catchup_delay()
        assert handler.box == []


class TestCombinations:
    """Command and parameter-combination constraints."""

    def test_param_rejected_on_wrong_command(self, profile_a):
        _, controller = profile_a
        with SMTPClient(controller.hostname, controller.port) as client:
            client.ehlo("testclient")
            # XDEVID is registered for MAIL only
            code, _ = client.docmd("MAIL FROM: <device@example.com>")
            assert code == 250
            code, mesg = client.docmd(
                "RCPT TO: <collector@example.com> XDEVID=UA-137"
            )
            assert code == 555
            # XLEGACY is registered for RCPT only
            code, mesg = client.docmd(
                "MAIL FROM: <device@example.com> XLEGACY"
            )
            assert code == 555

    def test_missing_required_value(self, profile_a):
        _, controller = profile_a
        with SMTPClient(controller.hostname, controller.port) as client:
            client.ehlo("testclient")
            code, mesg = client.docmd("MAIL FROM: <device@example.com> XLOC")
            assert code == 501

    def test_requires_combination(self, profile_a):
        _, controller = profile_a
        with SMTPClient(controller.hostname, controller.port) as client:
            client.ehlo("testclient")
            # XLOC requires XDEVID on the same command
            code, mesg = client.docmd(
                "MAIL FROM: <device@example.com> XLOC=Hall+4+North"
            )
            assert code == 555
            assert b"requires XDEVID" in mesg

    def test_conflicting_combination(self, profile_a):
        _, controller = profile_a
        with SMTPClient(controller.hostname, controller.port) as client:
            client.ehlo("testclient")
            code, _ = client.docmd("MAIL FROM: <device@example.com> XMODE")
            assert code == 250
            code, mesg = client.docmd(
                "RCPT TO: <collector@example.com> XMODE XLEGACY"
            )
            assert code == 555
            assert b"conflicts with XLEGACY" in mesg


class TestStateReset:
    """Rejected commands, RSET, and re-handshakes must not leak state."""

    def test_rejected_params_not_leaked(self, profile_a):
        handler, controller = profile_a
        with SMTPClient(controller.hostname, controller.port) as client:
            client.ehlo("testclient")
            # Rejected: XLOC without the required XDEVID
            code, _ = client.docmd(
                "MAIL FROM: <device@example.com> XLOC=Hall+4+North"
            )
            assert code == 555
            # The next envelope must not see the rejected parameters
            code, _ = client.docmd("MAIL FROM: <device@example.com>")
            assert code == 250
            code, _ = client.docmd("RCPT TO: <collector@example.com>")
            assert code == 250
            client.data(b"Subject: clean" + b"\r\n" * 2 + b"0.0")
            catchup_delay()
        assert len(handler.box) == 1
        envelope = handler.box[0]
        assert envelope.mail_extensions == {}
        assert envelope.mail_options == []
        assert envelope.rcpt_extensions == [{}]

    def test_rset_resets_extensions(self, profile_a):
        handler, controller = profile_a
        with SMTPClient(controller.hostname, controller.port) as client:
            client.ehlo("testclient")
            code, _ = client.docmd(MAIL_CMD)
            assert code == 250
            code, _ = client.docmd("RSET")
            assert code == 250
            code, _ = client.docmd("MAIL FROM: <device@example.com>")
            assert code == 250
            code, _ = client.docmd("RCPT TO: <collector@example.com>")
            assert code == 250
            client.data(b"Subject: clean" + b"\r\n" * 2 + b"0.0")
            catchup_delay()
        assert len(handler.box) == 1
        envelope = handler.box[0]
        assert envelope.mail_extensions == {}
        assert envelope.mail_options == []
        assert envelope.rcpt_extensions == [{}]

    def test_rehandshake_resets_extensions(self, profile_a):
        handler, controller = profile_a
        with SMTPClient(controller.hostname, controller.port) as client:
            client.ehlo("testclient")
            code, _ = client.docmd(MAIL_CMD)
            assert code == 250
            # Re-handshake in the middle of the connection
            client.ehlo("testclient")
            assert DEVICE_KEYWORDS <= set(client.esmtp_features)
            code, _ = client.docmd("MAIL FROM: <device@example.com>")
            assert code == 250
            code, _ = client.docmd("RCPT TO: <collector@example.com>")
            assert code == 250
            client.data(b"Subject: clean" + b"\r\n" * 2 + b"0.0")
            catchup_delay()
        assert len(handler.box) == 1
        envelope = handler.box[0]
        assert envelope.mail_extensions == {}
        assert envelope.mail_options == []
        assert envelope.rcpt_extensions == [{}]


class TestRegistration:
    """Startup-time registration of extension parameter definitions."""

    def test_register_after_construction(self):
        server = Server(Sink())
        assert server._ehlo_extension_lines() == []
        server.register_extension_param(DEVICE_PARAMS[0])
        assert server._ehlo_extension_lines() == ["XDEVID"]

    def test_duplicate_registration_rejected(self):
        server = Server(Sink(), extension_params=DEVICE_PARAMS)
        with pytest.raises(ValueError, match="Duplicate"):
            server.register_extension_param(DEVICE_PARAMS[0])

    def test_invalid_command_rejected(self):
        with pytest.raises(ValueError, match="Invalid commands"):
            ExtensionParameter("XFROB", commands=("DATA",))

    def test_invalid_name_rejected(self):
        with pytest.raises(ValueError, match="Invalid extension parameter"):
            ExtensionParameter("X-FROB")


def make_protocol(loop, handler, **kwargs) -> Tuple[Server, list]:
    """Build an SMTP protocol instance driven in-process (no sockets)."""
    responses = []
    transport = mock.Mock()
    transport.write = responses.append
    proto = Server(handler, loop=loop, **kwargs)
    proto.connection_made(transport)
    return proto, responses


def transact(loop, proto: Server, lines: list) -> None:
    proto.data_received(BCRLF.join(lines))
    with suppress(asyncio.CancelledError):
        loop.run_until_complete(proto._handler_coroutine)


class TestInProcess:
    """Same-profile checks that do not need a network stack."""

    def test_profile_a_inprocess(self, temp_event_loop):
        handler = ReceivingHandler()
        proto, responses = make_protocol(
            temp_event_loop, handler, extension_params=DEVICE_PARAMS
        )
        transact(
            temp_event_loop,
            proto,
            [
                b"EHLO device.local",
                MAIL_CMD.encode(),
                RCPT_CMD.encode(),
                b"DATA",
                b"Subject: reading",
                b"",
                b"42.0",
                b".",
                b"QUIT\r\n",
            ],
        )
        ehlo = b"".join(responses)
        for keyword in (b"XDEVID", b"XLOC", b"XMODE", b"XLEGACY"):
            assert keyword in ehlo
        assert len(handler.box) == 1
        envelope = handler.box[0]
        assert envelope.mail_extensions == {
            "XDEVID": "UA-137",
            "XLOC": "Hall 4 North",
            "XMODE": True,
        }
        assert envelope.rcpt_extensions == [{"XMODE": True}]
        assert envelope.mail_options == [
            "XDEVID=UA-137",
            "XLOC=HALL+4+NORTH",
            "XMODE",
        ]
        assert envelope.rcpt_options == ["XMODE"]

    def test_profile_b_inprocess(self, temp_event_loop):
        handler = ReceivingHandler()
        proto, responses = make_protocol(temp_event_loop, handler)
        transact(
            temp_event_loop,
            proto,
            [
                b"EHLO device.local",
                MAIL_CMD.encode(),
                b"QUIT\r\n",
            ],
        )
        ehlo = b"".join(responses)
        for keyword in (b"XDEVID", b"XLOC", b"XMODE", b"XLEGACY"):
            assert keyword not in ehlo
        assert any(
            r.startswith(b"555 MAIL FROM parameters not recognized")
            for r in responses
        )
        assert handler.box == []

    def test_rejected_combo_then_clean_envelope(self, temp_event_loop):
        handler = ReceivingHandler()
        proto, responses = make_protocol(
            temp_event_loop, handler, extension_params=DEVICE_PARAMS
        )
        transact(
            temp_event_loop,
            proto,
            [
                b"EHLO device.local",
                # Rejected: XLOC requires XDEVID
                b"MAIL FROM: <device@example.com> XLOC=Hall+4+North",
                # Rejected: XMODE conflicts with XLEGACY
                b"MAIL FROM: <device@example.com> XDEVID=UA-137 XMODE",
                b"RCPT TO: <collector@example.com> XMODE XLEGACY",
                b"RSET",
                b"MAIL FROM: <device@example.com>",
                b"RCPT TO: <collector@example.com>",
                b"DATA",
                b".",
                b"QUIT\r\n",
            ],
        )
        assert any(r.startswith(b"555 MAIL FROM parameter XLOC") for r in responses)
        assert any(
            r.startswith(b"555 RCPT TO parameter XMODE") for r in responses
        )
        assert len(handler.box) == 1
        envelope = handler.box[0]
        assert envelope.mail_extensions == {}
        assert envelope.mail_options == []
        assert envelope.rcpt_extensions == [{}]
        assert envelope.rcpt_options == []

    def test_rehandshake_resets_inprocess(self, temp_event_loop):
        handler = ReceivingHandler()
        proto, responses = make_protocol(
            temp_event_loop, handler, extension_params=DEVICE_PARAMS
        )
        transact(
            temp_event_loop,
            proto,
            [
                b"EHLO device.local",
                MAIL_CMD.encode(),
                # Re-handshake in the middle of the connection
                b"EHLO device.local",
                b"MAIL FROM: <device@example.com>",
                b"RCPT TO: <collector@example.com>",
                b"DATA",
                b".",
                b"QUIT\r\n",
            ],
        )
        assert len(handler.box) == 1
        envelope = handler.box[0]
        assert envelope.mail_extensions == {}
        assert envelope.mail_options == []
        assert envelope.rcpt_extensions == [{}]
