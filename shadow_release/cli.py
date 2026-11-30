"""Command line interface for the shadow-release comparison."""

import argparse
import json
import sys

from shadow_release import compare as compare_mod
from shadow_release import report
from shadow_release import scan as scan_mod


def _load_json(path):
    with open(path) as fp:
        return json.load(fp)


def _emit(payload, out):
    text = json.dumps(payload, indent=2, sort_keys=True)
    if out:
        with open(out, "w") as fp:
            fp.write(text + "\n")
    else:
        print(text)


def _cmd_scan(args):
    profile = scan_mod.load_profile(args.profile)
    findings = scan_mod.scan(args.target, profile)
    _emit(findings, args.out)
    return 0


def _cmd_compare(args):
    ledger = _load_json(args.ledger)
    baseline = _load_json(args.baseline)
    shadow = _load_json(args.shadow)
    decisions, resolved = compare_mod.compare(ledger, shadow)
    run_diff = compare_mod.diff_runs(baseline, shadow)
    payload = {
        "decisions": decisions,
        "resolved": resolved,
        "run_diff": run_diff,
    }
    print(report.render_text(decisions, resolved, run_diff))
    if args.out:
        _emit(payload, args.out)
    needs_human = sum(1 for d in decisions if d["status"] != "carried")
    print(
        "\n%d finding(s): %d carried, %d need human attention"
        % (len(decisions), len(decisions) - needs_human, needs_human)
    )
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="shadow_release",
        description=(
            "Compare a shadow Bandit run against the baseline and the "
            "human review ledger before rolling out rule changes."
        ),
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_scan = sub.add_parser("scan", help="run Bandit under a profile")
    p_scan.add_argument("--target", required=True)
    p_scan.add_argument("--profile", required=True)
    p_scan.add_argument("--out")
    p_scan.set_defaults(func=_cmd_scan)

    p_cmp = sub.add_parser(
        "compare", help="match shadow findings against the ledger"
    )
    p_cmp.add_argument("--ledger", required=True)
    p_cmp.add_argument("--baseline", required=True)
    p_cmp.add_argument("--shadow", required=True)
    p_cmp.add_argument("--out")
    p_cmp.set_defaults(func=_cmd_compare)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())

