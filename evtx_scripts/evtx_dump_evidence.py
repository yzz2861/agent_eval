#!/usr/bin/env python3
import argparse
import json

import Evtx.Evtx as evtx
import Evtx.Views as e_views


def main():
    parser = argparse.ArgumentParser(description="Dump EVTX timestamps, receipt order, and missing records as JSON.")
    parser.add_argument("evtx", type=str, help="Path to the Windows EVTX event log file")
    parser.add_argument("-o", "--output", type=str, help="Path of the output JSON file")
    args = parser.parse_args()

    with evtx.Evtx(args.evtx) as log:
        evidence = e_views.evtx_evidence_view(log.get_file_header())

    rendered = json.dumps(evidence, indent=2, sort_keys=True)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as output_file:
            output_file.write(rendered)
            output_file.write("\n")
    else:
        print(rendered)


if __name__ == "__main__":
    main()
