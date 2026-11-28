from __future__ import annotations

import json
from typing import Any

from django.core.management.base import BaseCommand, CommandError, CommandParser

from csp.reporting import audit_reporting, parse_datetime


class Command(BaseCommand):
    help = "Preview CSP reporting endpoint coverage and the first release that may lose reports."

    def add_arguments(self, parser: CommandParser) -> None:
        parser.add_argument(
            "--at",
            dest="at",
            help="Evaluate the plan at an ISO-8601 date or timestamp instead of the current time.",
        )
        parser.add_argument(
            "--fail-on-loss",
            action="store_true",
            help="Exit with an error if any current or future release can lose reports.",
        )

    def handle(self, *args: Any, **options: Any) -> None:
        at = parse_datetime(options.get("at"))
        if options.get("at") and at is None:
            raise CommandError("Could not parse --at as an ISO-8601 date or timestamp.")

        plan = audit_reporting(now=at)
        self.stdout.write(json.dumps(plan.as_dict(), indent=2, sort_keys=True))

        if options.get("fail_on_loss") and (plan.current_losses or plan.first_loss_release is not None):
            raise CommandError("CSP reporting may lose reports; see the preview above.")
