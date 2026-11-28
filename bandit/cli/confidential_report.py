# SPDX-License-Identifier: Apache-2.0
"""Generate an explainable confidential-metadata report."""
from __future__ import annotations

import argparse
import json
import sys
from typing import Any

import yaml

from bandit.core import confidential_metadata


def _load_plugin_config(path: str | None) -> dict[str, Any]:
    if not path:
        return {}
    with open(path, encoding="utf-8") as config_file:
        config = yaml.safe_load(config_file) or {}
    if not isinstance(config, dict):
        return {}
    section = config.get("confidential_metadata")
    return section if isinstance(section, dict) else {}


def _merge_config(
    config: dict[str, Any], args: argparse.Namespace
) -> dict[str, Any]:
    merged = dict(config)
    for key, values in (
        ("privacy_fields", args.privacy_fields),
        ("public_interfaces", args.public_interfaces),
        ("safe_transforms", args.safe_transforms),
    ):
        if values:
            current = list(merged.get(key, []))
            for value in values:
                if value not in current:
                    current.append(value)
            merged[key] = current
    return merged


def _report_markdown(reports: list[dict[str, Any]]) -> str:
    total = sum(item["summary"]["findings"] for item in reports)
    reviews = sum(item["summary"]["review_items"] for item in reports)
    lines = [
        "# Confidential metadata report",
        "",
        f"Findings: {total}  ",
        f"Needs review: {reviews}",
        "",
    ]
    for report in reports:
        lines.extend(
            [
                f"## {report['filename']}",
                "",
                report["explanation"],
                "",
            ]
        )
        for index, finding in enumerate(report["findings"], start=1):
            fields = ", ".join(finding["privacy_fields"])
            lines.append(
                f"### {index}. {finding['status']}: "
                f"{finding['sink']} (line {finding['line_number']})"
            )
            lines.append("")
            lines.append(f"- Fields: {fields}")
            if finding["unknown_transforms"]:
                transforms = ", ".join(finding["unknown_transforms"])
                lines.append(f"- Unknown propagation: {transforms}")
            lines.append(f"- Why: {finding['reason']}")
            for step in finding["flow"]:
                lines.append(
                    "- Flow: "
                    f"{step['kind']} {step['label']} "
                    f"(line {step['line_number']})"
                )
            lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def _parse_args(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Report only declared confidential metadata that reaches "
            "declared public interfaces."
        )
    )
    parser.add_argument("source", nargs="+", help="Python source file")
    parser.add_argument(
        "-c",
        "--config",
        help="Bandit YAML file containing a confidential_metadata section",
    )
    parser.add_argument(
        "--privacy-field",
        action="append",
        dest="privacy_fields",
        default=[],
        help="Declared confidential field (repeatable)",
    )
    parser.add_argument(
        "--public-interface",
        action="append",
        dest="public_interfaces",
        default=[],
        help="Declared public interface (repeatable)",
    )
    parser.add_argument(
        "--safe-transform",
        action="append",
        dest="safe_transforms",
        default=[],
        help="Explicitly declared safe transformation (repeatable)",
    )
    parser.add_argument(
        "-f",
        "--format",
        choices=("json", "markdown"),
        default="json",
        help="Report format",
    )
    parser.add_argument("-o", "--output", help="Write the report to a file")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> None:
    args = _parse_args(argv)
    config = _merge_config(_load_plugin_config(args.config), args)
    reports = []
    for source in args.source:
        report = confidential_metadata.analyze_file(source, config)
        reports.append(report.to_dict())

    if args.format == "json":
        payload = reports[0] if len(reports) == 1 else {"files": reports}
        output = json.dumps(payload, indent=2) + "\n"
    else:
        output = _report_markdown(reports)

    if args.output:
        with open(args.output, "w", encoding="utf-8") as report_file:
            report_file.write(output)
    else:
        sys.stdout.write(output)

    if any(report["summary"]["findings"] for report in reports):
        raise SystemExit(1)


if __name__ == "__main__":
    main()
