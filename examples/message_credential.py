#!/usr/bin/env python
"""Create and verify offline message reproduction credentials.

A credential pins the identity of an event record, its template resource and
its localization separately, so a message recorded on-site can later be
reproduced offline, even if the language pack on the archive server was
updated in the meantime.

Examples:
    Create a credential for record 0 of an EVTX file, using a localized
    message format string from a file and binding %1 to the Data field:

        python examples/message_credential.py create TestLogX.evtx 0 message_v1.txt --fields Data

    Verify it later with structure only (any wording, field positions must
    be unchanged):

        python examples/message_credential.py verify credential.json --message-file message_v2.txt --structure-only

    Or fully recompute with a specific version of the localized resource:

        python examples/message_credential.py verify credential.json TestLogX.evtx 0 --message-file message_v1.txt
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from dissect.eventlog.credential import MessageCredential
from dissect.eventlog.evtx import Evtx


def read_record(evtx_path: str, record_index: int) -> dict:
    with Path(evtx_path).open("rb") as f:
        for index, record in enumerate(Evtx(f)):
            if index == record_index:
                return record
    raise SystemExit(f"record {record_index} not found in {evtx_path}")


def read_message(message_file: str) -> str:
    return Path(message_file).read_text(encoding="utf-8").rstrip("\r\n")


def cmd_create(args: argparse.Namespace) -> int:
    record = read_record(args.evtx, args.record)
    credential = MessageCredential.create(record, read_message(args.message_file), args.fields.split(","))
    print(credential.to_json())
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    credential = MessageCredential.from_json(Path(args.credential).read_text(encoding="utf-8"))

    record = read_record(args.evtx, args.record) if args.evtx else None
    message = read_message(args.message_file) if args.message_file else None

    if args.structure_only or record is None:
        if record is None and message is None:
            raise SystemExit("nothing to verify: supply an EVTX file and/or --message-file")
        result = credential.verify_structure(record=record, message=message)
    else:
        if message is None:
            raise SystemExit("full verification requires --message-file")
        result = credential.verify(record, message)

    print(json.dumps(result.to_dict(), indent=2, sort_keys=True))
    return 0 if result.ok else 1


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    subparsers = parser.add_subparsers(dest="command", required=True)

    create_parser = subparsers.add_parser("create", help="create a credential and print it as JSON")
    create_parser.add_argument("evtx", help="EVTX file containing the recorded event")
    create_parser.add_argument("record", type=int, help="index of the record in the EVTX file")
    create_parser.add_argument("message_file", help="file with the localized message format string")
    create_parser.add_argument("--fields", required=True, help="comma separated template field names for %1, %2, ...")
    create_parser.set_defaults(func=cmd_create)

    verify_parser = subparsers.add_parser("verify", help="verify a credential, exit code 1 on mismatch")
    verify_parser.add_argument("credential", help="credential JSON file created earlier")
    verify_parser.add_argument("evtx", nargs="?", help="EVTX file to re-read the record from")
    verify_parser.add_argument("record", type=int, nargs="?", default=0, help="index of the record in the EVTX file")
    verify_parser.add_argument("--message-file", help="file with the (possibly updated) localized message string")
    verify_parser.add_argument(
        "--structure-only",
        action="store_true",
        help="only verify the record and template structure, not the exact wording",
    )
    verify_parser.set_defaults(func=cmd_verify)

    args = parser.parse_args()
    sys.exit(args.func(args))


if __name__ == "__main__":
    main()
