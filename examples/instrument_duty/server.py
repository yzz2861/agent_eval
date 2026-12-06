# Copyright 2014-2026 The aiosmtpd Developers
# SPDX-License-Identifier: Apache-2.0

"""Configurable duty-machine receiver for instrument notifications.

Instrument notifications are delivered over SMTP to the duty machine.  The
last line of each body carries a handle that routes the notification to a
particular experiment; quoted lines earlier in the body may contain
look-alike handles and must be ignored.

This example wires the configurable TailNoteGuard stage (from
aiosmtpd.tailnote) in front of ExperimentInbox, the pre-existing handler
that files notifications.  Two handle grammars are selected by the envelope
recipient domain:

* @instrument.example -> the flat experiment format, e.g. EXP-2026-008;
* @trial.example      -> the hierarchical trial format, e.g.
  TRIAL/SH01/20261207-008.

Run from a checkout (the repository root is added to sys.path so the script
works without installing aiosmtpd):

    python examples/instrument_duty/server.py --host 127.0.0.1 --port 8025

Then, in another terminal:

    python examples/instrument_duty/client.py 127.0.0.1 8025
"""

from __future__ import annotations

import argparse
import logging
import os
import sys
import threading
from pathlib import Path
from typing import Dict, List, Optional, Tuple

_REPO_ROOT = Path(__file__).resolve().parents[2]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from aiosmtpd.controller import Controller
from aiosmtpd.smtp import Envelope, Session, SMTP as SMTPServer
from aiosmtpd.tailnote import TailNoteGuard

log = logging.getLogger("instrument_duty")

#: Default envelope route table: recipient-domain suffix -> format name.
DEFAULT_ROUTES: Dict[str, str] = {
    "@instrument.example": "experiment",
    "@trial.example": "trial",
}


class ExperimentInbox:
    """The existing handler that stores/routes validated notifications.

    The tail-note stage runs before this handler and guarantees that the
    final non-empty body line is a handle matching the envelope-selected
    grammar.  This handler then reads that last line itself and files the
    untouched original envelope.
    """

    def __init__(self) -> None:
        self.deliveries: List[Dict[str, object]] = []

    @staticmethod
    def _last_nonempty_line(content: bytes) -> str:
        for line in reversed(content.splitlines()):
            if line.strip():
                return line.decode("ascii", errors="replace").strip()
        return ""

    async def handle_DATA(
        self,
        server: SMTPServer,
        session: Session,
        envelope: Envelope,
    ) -> str:
        content = envelope.original_content
        if content is None:
            content = envelope.content if isinstance(envelope.content, bytes) else b""
        handle = self._last_nonempty_line(content) if isinstance(content, bytes) else ""
        record: Dict[str, object] = {
            "handle": handle,
            "mail_from": envelope.mail_from,
            "rcpt_tos": list(envelope.rcpt_tos),
            "body": content,
        }
        self.deliveries.append(record)
        log.info(
            "Filed notification handle=%s mail_from=%s rcpt=%s",
            handle,
            envelope.mail_from,
            envelope.rcpt_tos,
        )
        return "250 OK"


def parse_routes(items: Optional[List[str]]) -> Dict[str, str]:
    """Parse repeatable KEY=FORMAT CLI options into a route table."""
    routes = dict(DEFAULT_ROUTES)
    for item in items or []:
        if "=" not in item:
            raise argparse.ArgumentTypeError(
                f"route must be KEY=FORMAT, got {item!r}"
            )
        key, format_name = item.split("=", 1)
        routes[key.strip()] = format_name.strip()
    return routes


def build_controller(
    inbox: Optional[ExperimentInbox] = None,
    *,
    host: str = "127.0.0.1",
    port: int = 8025,
    routes: Optional[Dict[str, str]] = None,
    max_tail_bytes: int = 4096,
    max_tail_lines: int = 4,
) -> Tuple[Controller, ExperimentInbox]:
    """Build a Controller with the tail-note stage wrapping the inbox."""
    inbox = inbox or ExperimentInbox()
    guard = TailNoteGuard(
        inbox,
        routes=dict(DEFAULT_ROUTES if routes is None else routes),
        max_tail_bytes=max_tail_bytes,
        max_tail_lines=max_tail_lines,
    )
    controller = Controller(guard, hostname=host, port=port)
    return controller, inbox


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Instrument notification duty receiver with tail-note checks"
    )
    parser.add_argument(
        "--host",
        default=os.environ.get("DUTY_SMTP_HOST", "127.0.0.1"),
        help="listen address (default: 127.0.0.1 or DUTY_SMTP_HOST env)",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=int(os.environ.get("DUTY_SMTP_PORT", "8025")),
        help="listen port (default: 8025 or DUTY_SMTP_PORT env)",
    )
    parser.add_argument(
        "--route",
        action="append",
        default=[],
        metavar="KEY=FORMAT",
        help=(
            "envelope route such as '@instrument.example=experiment' or "
            "'duty-exp=experiment'; repeatable; merged over the default table"
        ),
    )
    parser.add_argument("--tail-bytes", type=int, default=4096,
                        help="bounded tail window in octets (default: 4096)")
    parser.add_argument("--tail-lines", type=int, default=4,
                        help="maximum trailing lines inspected (default: 4)")
    parser.add_argument("--verbose", action="store_true",
                        help="enable debug logging")
    args = parser.parse_args(argv)

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime %(levelname)s %(name)s: %(message)s",
    )
    routes = parse_routes(args.route) if args.route else dict(DEFAULT_ROUTES)
    controller, _inbox = build_controller(
        host=args.host,
        port=args.port,
        routes=routes,
        max_tail_bytes=args.tail_bytes,
        max_tail_lines=args.tail_lines,
    )
    controller.start()
    log.info("Duty receiver listening on %s:%s routes=%s", args.host, args.port, routes)
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        log.info("Keyboard interrupt; stopping receiver")
    finally:
        controller.stop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
