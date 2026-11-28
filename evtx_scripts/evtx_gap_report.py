#!/usr/bin/env python
"""
Report continuity evidence for the gaps between consecutive EVTX records.

Unlike a naive timeline report, this tool does not treat every blank
between events as "nothing happened". Each inter-record interval is
assessed and marked CONFIRMED_GAP only when record positions and a
declared trusted collection window prove it; everything else is UNKNOWN.
"""

import datetime

import Evtx.Evtx as evtx
import Evtx.Continuity as e_continuity


def _parse_timestamp(value):
    return datetime.datetime.fromisoformat(value)


def main():
    import argparse

    parser = argparse.ArgumentParser(
        description="Assess the gaps between consecutive EVTX records and only mark "
        "the observation gaps that record positions and a trusted collection window can prove."
    )
    parser.add_argument("evtx", type=str, help="Path to the Windows EVTX file")
    parser.add_argument(
        "--trusted-window-start",
        type=str,
        default=None,
        help="ISO 8601 start of the scenario-declared trusted collection window",
    )
    parser.add_argument(
        "--trusted-window-end",
        type=str,
        default=None,
        help="ISO 8601 end of the scenario-declared trusted collection window",
    )
    parser.add_argument(
        "--window-source",
        type=str,
        default="command line scenario declaration",
        help="Label describing where the trusted window declaration comes from",
    )
    parser.add_argument(
        "--min-gap-seconds",
        type=float,
        default=0.0,
        help="Only print gaps at least this many seconds wide (default: 0)",
    )
    args = parser.parse_args()

    if (args.trusted_window_start is None) != (args.trusted_window_end is None):
        parser.error("--trusted-window-start and --trusted-window-end must be given together")

    window = None
    if args.trusted_window_start is not None:
        window = e_continuity.TrustedWindow(
            start=_parse_timestamp(args.trusted_window_start),
            end=_parse_timestamp(args.trusted_window_end),
            source=args.window_source,
        )

    counts = {verdict: 0 for verdict in e_continuity.GapVerdict}
    with evtx.Evtx(args.evtx) as log:
        for assessment in e_continuity.assess_record_sequence(log.records(), trusted_window=window):
            counts[assessment.verdict] += 1
            if assessment.delta.total_seconds() < args.min_gap_seconds:
                continue
            print(
                "records %d -> %d | %s -> %s | delta %.6fs | %s"
                % (
                    assessment.left_record_num,
                    assessment.right_record_num,
                    assessment.left_timestamp.isoformat(),
                    assessment.right_timestamp.isoformat(),
                    assessment.delta.total_seconds(),
                    assessment.verdict.value,
                )
            )
            for reason in assessment.reasons:
                print("    - %s" % reason)

    print("")
    print("Summary:")
    for verdict, count in counts.items():
        print("  %-14s %d" % (verdict.value, count))


if __name__ == "__main__":
    main()
