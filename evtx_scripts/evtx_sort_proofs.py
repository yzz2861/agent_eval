#!/usr/bin/env python3
import argparse

from Evtx.SortProof import write_sort_proofs


def main():
    parser = argparse.ArgumentParser(
        description="Write physical-order and stable timestamp-order forensic proofs for an EVTX file."
    )
    parser.add_argument("evtx", type=str, help="Path to the Windows EVTX event log file")
    parser.add_argument("-o", "--output-dir", type=str, help="Directory for the two JSON proof files")
    parser.add_argument("--physical-output", type=str, help="Path for the physical-order JSON proof")
    parser.add_argument("--timestamp-output", type=str, help="Path for the timestamp-order JSON proof")
    args = parser.parse_args()

    physical_path, timestamp_path = write_sort_proofs(
        args.evtx,
        output_dir=args.output_dir,
        physical_path=args.physical_output,
        timestamp_path=args.timestamp_output,
    )
    print(physical_path)
    print(timestamp_path)


if __name__ == "__main__":
    main()
