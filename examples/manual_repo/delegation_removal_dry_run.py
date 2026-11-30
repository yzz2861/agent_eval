#!/usr/bin/env python3
# Copyright 2026, New York University and the TUF contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Offline dry-run for removing a delegated targets role.

Example:
    ./delegation_removal_dry_run.py metadata/ role1 file1.txt file3.txt

The command never accesses the network and never rewrites metadata. It computes
the exact client lookup trace before and after the hypothetical removal and
exits with status 1 if any target that had a publisher loses it.
"""

import argparse
import json
import sys

from tuf.ngclient.delegation import (
    DelegationRemovalReport,
    TargetLookupTrace,
    TargetsMetadataStore,
    analyze_delegation_removal,
    load_target_paths,
)


def _trace_lines(label: str, trace: TargetLookupTrace) -> list[str]:
    lines = [f"  {label}:"]
    for reached in trace.reached:
        parent = "<none>" if reached.parent is None else reached.parent
        term = " [terminating]" if reached.terminating else ""
        lines.append(f"    {reached.role} <- {parent} ({reached.basis}){term}")
    if trace.found_in is not None:
        lines.append(f"    found in {trace.found_in}")
    else:
        lines.append("    not found")
        if trace.blocking_delegation is not None:
            edge = trace.blocking_delegation
            lines.append(
                "    blocked by terminating delegation "
                f"{edge.parent} -> {edge.child} ({edge.basis})"
            )
        if trace.error is not None:
            lines.append(f"    lookup error: {trace.error}")
        if trace.max_delegations_exceeded:
            lines.append("    stopped at max_delegations")
    return lines


def _human_report(report: DelegationRemovalReport) -> str:
    lines = [
        f"Simulated removal of role {report.removed_role!r}"
        f" from delegator(s): {', '.join(report.removed_parents)}",
    ]

    if report.lost_targets:
        lines.append("")
        lines.append("Targets that lose their verifiable publisher:")
        for result in report.lost_targets:
            lines.append(
                f"  {result.target_path}: {result.publisher_before}"
                f" -> {result.publisher_after or '<none>'} [{result.status}]"
            )
    else:
        lines.append("")
        lines.append("No existing target loses its verifiable publisher.")

    if report.unknown_targets:
        lines.append("")
        lines.append("Targets absent from the supplied old metadata:")
        for target in report.unknown_targets:
            lines.append(f"  {target}")

    lines.append("")
    lines.append("Lookup traces:")
    for result in report.results:
        lines.append(f"  {result.target_path} [{result.status}]")
        lines.extend(_trace_lines("before", result.before))
        lines.extend(_trace_lines("after", result.after))

    return "\n".join(lines)


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        description="Offline dry-run for delegated-role removal"
    )
    parser.add_argument("metadata", help="metadata directory to read")
    parser.add_argument("role", help="delegated role to remove")
    parser.add_argument(
        "targets",
        nargs="*",
        metavar="TARGET",
        help="target path to check (repeatable)",
    )
    parser.add_argument(
        "--target-file",
        action="append",
        default=[],
        metavar="PATH",
        help="text or JSON file containing target paths",
    )
    parser.add_argument(
        "--all-targets",
        action="store_true",
        help="check every target present in the supplied old metadata",
    )
    parser.add_argument(
        "--parent",
        help="remove only this delegator's link to the role",
    )
    parser.add_argument(
        "--max-delegations",
        type=int,
        default=32,
        help="client delegation limit (default: 32)",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="print the full report as JSON",
    )
    args = parser.parse_args(argv)

    targets = list(args.targets)
    for path in args.target_file:
        targets.extend(load_target_paths(path))

    store = TargetsMetadataStore.from_directory(args.metadata)
    if args.all_targets:
        targets.extend(sorted(store.all_target_paths()))
    if not targets:
        parser.error("provide at least one target path or use --all-targets")

    report = analyze_delegation_removal(
        store,
        targets,
        args.role,
        parent=args.parent,
        max_delegations=args.max_delegations,
    )

    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        print(_human_report(report))

    return 0 if report.safe else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
