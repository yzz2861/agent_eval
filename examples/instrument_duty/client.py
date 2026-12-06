# Copyright 2014-2026 The aiosmtpd Developers
# SPDX-License-Identifier: Apache-2.0

"""Loopback client for examples/instrument_duty/server.py.

Uses a single smtplib.SMTP connection to deliver two messages:

1. a message with dot-stuffed content and a quoted fake tail note as the
   last line, which the receiver rejects with 550;
2. a valid message for the second envelope-selected format, which the same
   connection accepts.

Usage::

    python examples/instrument_duty/client.py [host] [port]
"""

from __future__ import annotations

import contextlib
import smtplib
import sys

HOST = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
PORT = int(sys.argv[2]) if len(sys.argv) > 2 else 8025

BAD_MESSAGE = (
    "From: sensor-3@instrument.example\r\n"
    "To: duty@instrument.example\r\n"
    "Subject: fake tail note\r\n"
    "\r\n"
    "Instrument notification for chamber 3.\r\n"
    "> Quoted from the duty log: EXP-2026-007\r\n"
    'The operator wrote "EXP-2026-008" as a decoy.\r\n'
    ".calibration-dot-line\r\n"
    "Readings nominal; awaiting the real note.\r\n"
    "> EXP-2026-008\r\n"
)

GOOD_MESSAGE = (
    "From: rig@trial.example\r\n"
    "To: duty@trial.example\r\n"
    "Subject: valid tail note\r\n"
    "\r\n"
    "Trial telemetry batch.\r\n"
    "> Cross-system quote: EXP-2026-008 (different grammar).\r\n"
    ".trial-dot-line\r\n"
    "Status nominal.\r\n"
    "TRIAL/SH01/20261207-008\r\n"
)


def main(host: str = HOST, port: int = PORT) -> int:
    client = smtplib.SMTP(host, port, timeout=10.0)
    try:
        try:
            client.sendmail(
                "sensor-3@instrument.example",
                ["duty@instrument.example"],
                BAD_MESSAGE,
            )
        except smtplib.SMTPDataError as exc:
            print(f"first message rejected as expected: {exc.smtp_code}")
            if exc.smtp_code != 550:
                raise
        else:
            print("ERROR: the fake tail-note message was accepted")
            return 1

        # The same SMTP connection must still accept the next transaction.
        client.sendmail(
            "rig@trial.example",
            ["duty@trial.example"],
            GOOD_MESSAGE,
        )
        print("second message accepted on the same connection")
        client.quit()
    finally:
        with contextlib.suppress(OSError):
            client.close()
    print("instrument_duty loopback client OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
