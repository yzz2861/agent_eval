from __future__ import annotations

from pathlib import Path
from typing import Any

from django.core.management.base import BaseCommand, CommandError, CommandParser

from csp.ancestors import AncestorConfigError, compare_matrices, matrix_from_file


class Command(BaseCommand):
    help = "Render a frame-ancestors permission matrix or compare two deployment manifests."

    def add_arguments(self, parser: CommandParser) -> None:
        parser.add_argument("manifest", help="Path to the candidate ancestor manifest.")
        parser.add_argument("--baseline", help="Compare the candidate against this baseline manifest.")
        parser.add_argument("--entry", help="Only compare this canonical entry name.")
        parser.add_argument("--format", choices=("markdown", "json", "csv"), default="markdown")
        parser.add_argument("--output", help="Write the report to this path instead of stdout.")
        parser.add_argument("--fail-on-loss", action="store_true", help="Fail when an embedding is lost.")

    def handle(self, *args: Any, **options: Any) -> None:
        manifest = str(options["manifest"])
        output_format = str(options["format"])
        output_path = options["output"]
        if options["baseline"] is None and (options["entry"] or options["fail_on_loss"]):
            raise CommandError("--entry and --fail-on-loss require --baseline")
        if options["baseline"] and output_format == "csv":
            raise CommandError("comparison reports support markdown or json, not csv")
        try:
            candidate = matrix_from_file(manifest)
            if options["baseline"]:
                baseline = matrix_from_file(str(options["baseline"]))
                diff = compare_matrices(baseline, candidate, entry=options["entry"])
                text = diff.to_json() if output_format == "json" else diff.to_markdown()
                losses = diff.has_losses
            else:
                text = candidate.to_json() if output_format == "json" else candidate.to_csv() if output_format == "csv" else candidate.to_markdown()
                losses = False
        except AncestorConfigError as exc:
            raise CommandError(str(exc)) from exc

        if output_path:
            Path(str(output_path)).write_text(text, encoding="utf-8")
        else:
            self.stdout.write(text, ending="")

        if losses and options["fail_on_loss"]:
            raise CommandError("ancestor permission regression: at least one embedding was lost")
