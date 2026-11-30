#!/usr/bin/python

from __future__ import print_function
from __future__ import unicode_literals

import argparse

from Registry import Registry
from Registry.EvidenceExport import dumps, export_partial_evidence


def main():
    parser = argparse.ArgumentParser(
        description="Export key names and value types without value data")
    parser.add_argument("registry_hive",
                        help="Path to the Windows Registry hive to read")
    parser.add_argument("key_path", nargs="?", default=None,
                        help="Registry subtree to export; defaults to hive root")
    parser.add_argument("--max-depth", type=int, default=None,
                        help="Maximum key depth below the selected subtree to export")
    args = parser.parse_args()

    registry = Registry.Registry(args.registry_hive)
    try:
        evidence = export_partial_evidence(
            registry, root_path=args.key_path, max_depth=args.max_depth)
    except Registry.RegistryKeyNotFoundException:
        parser.error("specified registry key was not found")
    except ValueError as error:
        parser.error(str(error))

    print(dumps(evidence))


if __name__ == "__main__":
    main()
