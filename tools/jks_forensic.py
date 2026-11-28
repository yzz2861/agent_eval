#!/usr/bin/env python
# vim: set et ai ts=4 sts=4 sw=4:
"""Command line tool for JKS/JCEKS forensic receipts.

Subcommands:

  receipt   Generate a re-verifiable forensic receipt for a keystore's
            entry catalog, recording the source tool's capability and
            the read phases performed.
  verify    Re-verify a previously generated receipt against a keystore.
  compare   Compare two receipts (e.g. one from an integrity-verifying
            archivist, one from an entry-counting archivist) and report
            exactly which classes of evidence are missing on each side.
"""
from __future__ import print_function
import json
import sys
from argparse import ArgumentParser

from jks import forensic


def _print_json(obj, out):
    out.write(json.dumps(obj, indent=2, sort_keys=True))
    out.write("\n")


def _load_receipt(path):
    with open(path, "rb") as f:
        return json.loads(f.read().decode("utf-8"))


def cmd_receipt(args):
    receipt = forensic.generate_receipt(
        args.keystore_file,
        store_password=args.keystore_password,
        profile=args.profile,
        tool_name=args.tool_name)
    _print_json(receipt, sys.stdout)
    return 0


def cmd_verify(args):
    receipt = _load_receipt(args.receipt_file)
    result = forensic.verify_receipt(receipt, args.keystore_file,
                                     store_password=args.keystore_password)
    if args.json:
        _print_json(result, sys.stdout)
    else:
        if result["valid"]:
            print("Receipt is VALID for %s" % args.keystore_file)
        else:
            print("Receipt is INVALID for %s:" % args.keystore_file)
            for problem in result["problems"]:
                print("  - %s" % problem)
    return 0 if result["valid"] else 1


def _print_comparison_text(report):
    stores = report["stores"]
    entries = report["entries"]
    print("Tool A: %s (profile=%s, phases=%s)"
          % (report["tools"]["a"].get("name"),
             report["tools"]["a"].get("profile"),
             ",".join(report["tools"]["a"].get("read_phases", []))))
    print("Tool B: %s (profile=%s, phases=%s)"
          % (report["tools"]["b"].get("name"),
             report["tools"]["b"].get("profile"),
             ",".join(report["tools"]["b"].get("read_phases", []))))
    print("")
    print("Same file:            %s" % stores["same_file"])
    print("Entry count:          A=%s B=%s (match=%s)"
          % (stores["entry_count"]["a"], stores["entry_count"]["b"],
             stores["entry_count"]["match"]))
    print("Store trust level:    A=%s B=%s"
          % (stores["trust_level"]["a"], stores["trust_level"]["b"]))
    print("Missing evidence (A): %s"
          % (", ".join(stores["missing_evidence"]["a"]) or "none"))
    print("Missing evidence (B): %s"
          % (", ".join(stores["missing_evidence"]["b"]) or "none"))
    print("")
    print("Entries only in A:       %s" % (", ".join(entries["only_in_a"]) or "none"))
    print("Entries only in B:       %s" % (", ".join(entries["only_in_b"]) or "none"))
    print("Fingerprints matching:   %s" % (", ".join(entries["fingerprint_match"]) or "none"))
    print("Fingerprints mismatched: %s" % (", ".join(entries["fingerprint_mismatch"]) or "none"))
    print("Unverifiable entries:    %s" % (", ".join(entries["unverifiable"]) or "none"))
    print("")
    print("Findings:")
    for finding in report["findings"]:
        print("  - %s" % finding)


def cmd_compare(args):
    report = forensic.compare_receipts(_load_receipt(args.receipt_a),
                                       _load_receipt(args.receipt_b))
    if args.json:
        _print_json(report, sys.stdout)
    else:
        _print_comparison_text(report)
    return 0


def main(argv=None):
    parser = ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command")

    p = sub.add_parser("receipt", help="Generate a forensic receipt.")
    p.add_argument("keystore_file")
    p.add_argument("--password", dest="keystore_password", default=None,
                   help="Keystore password. Required for whole-store"
                        " integrity verification; omit to record the"
                        " integrity check as skipped.")
    p.add_argument("--profile", default="integrity",
                   choices=sorted(forensic.TOOL_PROFILES),
                   help="Tool capability profile to exercise."
                        " Defaults to 'integrity'.")
    p.add_argument("--tool-name", dest="tool_name", default=None,
                   help="Name recorded as the receipt's source tool.")
    p.set_defaults(func=cmd_receipt)

    p = sub.add_parser("verify", help="Re-verify a receipt against a keystore.")
    p.add_argument("receipt_file")
    p.add_argument("keystore_file")
    p.add_argument("--password", dest="keystore_password", default=None)
    p.add_argument("--json", action="store_true", help="Emit JSON output.")
    p.set_defaults(func=cmd_verify)

    p = sub.add_parser("compare", help="Compare two forensic receipts.")
    p.add_argument("receipt_a")
    p.add_argument("receipt_b")
    p.add_argument("--json", action="store_true", help="Emit JSON output.")
    p.set_defaults(func=cmd_compare)

    args = parser.parse_args(argv)
    if not getattr(args, "func", None):
        parser.print_help()
        return 2
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())

