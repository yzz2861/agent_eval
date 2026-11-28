"""Command line interface for :mod:`cvss.ranking`."""

from __future__ import print_function

import argparse
import json
import sys

from .ranking import RankingError, analyze_ranking, load_candidates, load_rule


def build_parser():
    parser = argparse.ArgumentParser(
        prog="cvss_rank",
        description=(
            "Rank fix options with an existing CVSS scorer under allowed alternative "
            "metric values, and report required / possible / excluded sets."
        ),
    )
    parser.add_argument("--candidates", required=True, help="candidate JSON file")
    parser.add_argument("--rule", required=True, help="separate ranking rule JSON file")
    parser.add_argument(
        "--format", choices=("text", "json"), default="text", help="output format"
    )
    parser.add_argument("--output", help="write to this file instead of stdout")
    parser.add_argument(
        "--summary",
        action="store_true",
        help="omit full per-condition rankings from text output",
    )
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        candidates = load_candidates(args.candidates)
        rule = load_rule(args.rule)
        report = analyze_ranking(rule, candidates)
        if args.format == "json":
            payload = report.as_dict()
            payload["sources"] = {
                "candidates": args.candidates,
                "rule": args.rule,
            }
            output = json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
        else:
            output = report.render_text(summary=args.summary)
    except (RankingError, OSError, ValueError) as exc:
        print("cvss_rank: error: {0}".format(exc), file=sys.stderr)
        return 2

    if args.output:
        try:
            with open(args.output, "w", encoding="utf-8") as handle:
                handle.write(output)
        except OSError as exc:
            print("cvss_rank: error: {0}".format(exc), file=sys.stderr)
            return 2
    else:
        print(output, end="")
    return 0


if __name__ == "__main__":
    sys.exit(main())
