#!/usr/bin/env python
"""Demonstrate duplicate-content provenance without starting Office."""

from __future__ import print_function

import argparse
import json
import os
import sys
import tempfile


PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from oletools.oleevidence import EvidenceLimits, collect_evidence
from oletools.oleevidence_synthetic import build_demo_case


def _attachment_duplicate(report):
    for duplicate in report["duplicates"]:
        for provider in duplicate["providers"]:
            if (provider["kind"] == "zip-member" and
                    "xl/embeddings/oleObject" in provider["display_path"]):
                return duplicate
    return None


def _print_duplicate(duplicate):
    print("duplicate sha256=%s size=%s occurrences=%s independent=%s" % (
        duplicate["sha256"], duplicate["size"],
        duplicate["occurrence_count"],
        duplicate["independent_provenance"]))
    for provider in duplicate["providers"]:
        print("  location: %s" % provider["display_path"])
        for chain in provider["reference_chains"]:
            print("    provenance: %s" % " -> ".join(chain))


def main(cmd_line_args=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--outdir", default=None,
                        help="directory for synthetic files and JSON evidence")
    args = parser.parse_args(cmd_line_args)

    outdir = args.outdir
    if outdir is None:
        outdir = tempfile.mkdtemp(prefix="oleevidence-demo-")
    if not os.path.isdir(outdir):
        os.makedirs(outdir)
    case = build_demo_case(outdir)

    limits = EvidenceLimits(
        max_total_bytes=4 * 1024 * 1024,
        max_member_bytes=2 * 1024 * 1024,
        max_metadata_bytes=4 * 1024 * 1024)

    reports = {}
    for label in ("xlsx", "ole"):
        report = collect_evidence(case[label], limits)
        reports[label] = report
        evidence_path = os.path.join(outdir, "evidence-%s.json" % label)
        with open(evidence_path, "w") as stream:
            json.dump(report, stream, indent=2, ensure_ascii=False)
            stream.write("\n")
        print("\n[%s] %s" % (label, case[label]))
        print("read: %d content bytes, %d metadata bytes, exhausted=%s" % (
            report["read"]["content_bytes"], report["read"]["metadata_bytes"],
            report["read"]["exhausted"]))
        print("records=%d duplicate_groups=%d errors=%d" % (
            report["summary"]["records"],
            report["summary"]["duplicate_groups"],
            report["summary"]["errors"]))
        print("evidence: %s" % evidence_path)

    duplicate = _attachment_duplicate(reports["xlsx"])
    if duplicate is None or not duplicate["independent_provenance"]:
        print("FAILED: expected two independent chart embeddings",
              file=sys.stderr)
        return 1

    print("\nAttachment occurrences sharing one digest:")
    _print_duplicate(duplicate)

    charts = set()
    for provider in duplicate["providers"]:
        for chain in provider["reference_chains"]:
            charts.update(part for part in chain
                          if part.startswith("xl/charts/chart"))
    if charts != {"xl/charts/chart1.xml", "xl/charts/chart2.xml"}:
        print("FAILED: chart provenance was not preserved: %r" % charts,
              file=sys.stderr)
        return 1
    print("chart provenance preserved: %s" % ", ".join(sorted(charts)))

    low = collect_evidence(case["xlsx"], EvidenceLimits(
        max_total_bytes=500,
        max_member_bytes=2000,
        max_metadata_bytes=100000,
        chunk_size=64))
    truncated = [record for record in low["records"]
                 if not record["content"].get("complete")]
    partial_hashes = set(record["content"].get("sha256_partial")
                         for record in truncated
                         if record["content"].get("sha256_partial"))
    indexed_hashes = set(key.split(":", 1)[1] for key in low["content_index"])
    print("\nLow-budget run: exhausted=%s stop_reason=%s content_bytes=%d "
          "truncated_records=%d" % (
              low["read"]["exhausted"], low["read"]["stop_reason"],
              low["read"]["content_bytes"], len(truncated)))
    print("No partial digest is placed in the content index: %s" %
          (not (partial_hashes & indexed_hashes)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
