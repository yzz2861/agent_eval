"""Command-line interface for secure pcap-ng inspection and export."""

import argparse
import json
import sys

from pcapng.export import ExportPolicy, export_capture, scan_restricted


def _block_type(value):
    return int(value, 0)


def _common_policy_args(parser):
    parser.add_argument("--mode", default="cleanup")
    parser.add_argument("--quarantine", default=None)
    parser.add_argument(
        "--approve-block-type", action="append", type=_block_type, default=[]
    )
    parser.add_argument("--allow-unknown-blocks", action="store_true")
    parser.add_argument("--allow-unknown-options", action="store_true")
    parser.add_argument("--include-comments", action="store_true")


def build_parser():
    parser = argparse.ArgumentParser(
        prog="python -m pcapng",
        description="Classify and securely export pcap-ng captures.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="report restricted blocks without writing")
    scan.add_argument("source")
    scan.add_argument(
        "--approve-block-type", action="append", type=_block_type, default=[]
    )

    sanitize = sub.add_parser("sanitize", help="write a policy-filtered capture")
    sanitize.add_argument("source")
    sanitize.add_argument("destination")
    _common_policy_args(sanitize)
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    if args.command == "scan":
        result = scan_restricted(args.source, args.approve_block_type)
        json.dump(result, sys.stdout, indent=2, sort_keys=True)
        sys.stdout.write("\n")
        return 1 if result else 0

    policy = ExportPolicy(
        mode=args.mode,
        approved_block_types=args.approve_block_type,
        allow_unknown_blocks=args.allow_unknown_blocks,
        allow_unknown_options=args.allow_unknown_options,
        include_comments=args.include_comments,
        quarantine=args.quarantine,
    )
    result = export_capture(args.source, args.destination, policy=policy)
    json.dump(result.audit.to_dict(), sys.stdout, indent=2, sort_keys=True)
    sys.stdout.write("\n")
    return 0 if result.published else 1


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
