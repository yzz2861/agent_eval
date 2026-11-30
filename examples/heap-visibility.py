#!/usr/bin/env python3
"""Report static metadata heap visibility for a .NET executable.

Each raw metadata index is checked against the bytes visible in the stream,
then compared with the object dnfile actually parsed for that row.
"""

import argparse
import json

import dnfile


def format_value(value):
    if value is None:
        return "-"
    return json.dumps(value, ensure_ascii=False)


def format_index(index):
    if index is None:
        return "-"
    return "0x{:x}".format(index)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("path", help="path to a .NET PE file")
    parser.add_argument("--json", action="store_true", help="emit the full audit as JSON")
    parser.add_argument("--no-rows", action="store_true", help="only summarize heaps")
    args = parser.parse_args()

    result = dnfile.heapaudit.audit_pe(args.path, include_rows=not args.no_rows)

    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
        return

    print("heaps:")
    for heap in result["heaps"]:
        print(
            "  {name}: declared={declared_size} available={available_size} "
            "truncated={truncated} index_base={index_base} delimiter={delimiter}".format(**heap)
        )
        if "strings" in heap:
            scan = heap["strings"]
            print(
                "    entries={canonical_entries} nul={nul_delimiters} "
                "unterminated_at={unterminated_at}".format(**scan)
            )

    if result["references"]:
        print("references:")
        for ref in result["references"]:
            fields = dict(ref)
            fields["value"] = format_value(ref["value"])
            fields["index_text"] = format_index(ref["raw_index"])
            print(
                "  {table}[{row}].{field}: {heap}+{index_text} {status} "
                "raw={raw_data} value={value} delimiter={delimiter} "
                "tail={shares_tail_with} parser_match={parser_matches_segment}".format(**fields)
            )

    if result["errors"]:
        print("errors:")
        for error in result["errors"]:
            print("  " + error)


if __name__ == "__main__":
    main()
