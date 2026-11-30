from __future__ import annotations

import argparse

from dissect.eventlog.index import OfflineIndex


def main() -> None:
    parser = argparse.ArgumentParser(description="Build an offline index of raw event-log parameter names.")
    parser.add_argument("evidence", nargs="+", help="EVT or EVTX evidence files, in any import order")
    parser.add_argument("--database", required=True, help="Path of the SQLite index to create or extend")
    parser.add_argument("--lookup", help="Optional displayed name to reverse-lookup after indexing")
    args = parser.parse_args()

    with OfflineIndex(args.database) as index:
        for evidence_path in args.evidence:
            evidence_id = index.add_evidence(evidence_path)
            print(f"indexed {evidence_path} as {evidence_id}")

        if args.lookup:
            variants = index.variants_for_display_name(args.lookup)
            print(f"displayed name {args.lookup!r} has {len(variants)} raw encoding(s)")
            for variant in variants:
                occurrences = index.occurrences_for_variant(variant.variant_id)
                print(
                    f"  {variant.architecture_id} {variant.name_kind} {variant.raw_bytes.hex()}"
                    f" -> {len(occurrences)} physical occurrence(s)"
                )


if __name__ == "__main__":
    main()
