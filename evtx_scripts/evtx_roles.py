#!/usr/bin/env python3
#    This file is part of python-evtx.
#
#   Licensed under the Apache License, Version 2.0 (the "License");
#   you may not use this file except in compliance with the License.
#   You may obtain a copy of the License at
#
#       http://www.apache.org/licenses/LICENSE-2.0
#
#   Unless required by applicable law or agreed to in writing, software
#   distributed under the License is distributed on an "AS IS" BASIS,
#   WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
#   See the License for the specific language governing permissions and
#   limitations under the License.
"""
export explicit, pattern-driven identity role assignments from an EVTX file.

Each record is emitted as one JSON object per line, keyed by event record ID,
so an investigator can review why every identity was placed in its role (or
why it was left unresolved). Raw SIDs are kept verbatim; no directory lookup
is performed.
"""

import json

import Evtx.Evtx as evtx
import Evtx.Views as views
import Evtx.Roles as roles


def main():
    import argparse

    parser = argparse.ArgumentParser(
        description="Export pattern-driven identity role assignments from a Windows EVTX event log file."
    )
    parser.add_argument("evtx", type=str, action="store", help="Path to the Windows EVTX event log file")
    parser.add_argument("-o", "--output", type=str, action="store", help="Path of output JSONL file")
    args = parser.parse_args()

    lines = []
    with evtx.Evtx(args.evtx) as log:
        for record in log.records():
            xml = views.evtx_record_xml_view(record)
            extraction = roles.extract_roles(xml)
            entry = {
                "event_record_id": record.record_num(),
                "timestamp": record.timestamp().isoformat(),
            }
            entry.update(extraction.to_dict())
            lines.append(json.dumps(entry, indent=2 if args.output else None))

    if args.output:
        with open(args.output, "w") as f:
            f.write("\n".join(lines))
            f.write("\n")
    else:
        for line in lines:
            print(line)


if __name__ == "__main__":
    main()
