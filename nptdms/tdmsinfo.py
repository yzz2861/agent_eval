from __future__ import print_function

import json
from argparse import ArgumentParser
import logging

from nptdms import TdmsFile
from nptdms.log import log_manager
from nptdms.metadata_audit import format_metadata_audit


def main():
    parser = ArgumentParser(
        description="List the contents of a LabView TDMS file.")
    parser.add_argument(
        '-p', '--properties', action="store_true",
        help="Include channel properties.")
    parser.add_argument(
        '-d', '--debug', action="store_true",
        help="Print debugging information to stderr.")
    parser.add_argument(
        '--audit', '--metadata-audit', '--metadata', '--reading-list', '--read-only',
        '--readonly', '--report', '--metadata-report', '--tail-audit',
        dest='audit', action="store_true",
        help="Print a read-only audit of segment counts and incomplete tail bounds.")
    parser.add_argument(
        '--json', dest='json_output', action='store_true',
        help="Print the read-only metadata audit as JSON.")
    parser.add_argument(
        '--format', choices=('text', 'json'), default='text',
        help="Output format for the metadata audit.")
    parser.add_argument(
        'tdms_file',
        help="TDMS file to read.")
    args = parser.parse_args()

    if args.debug:
        log_manager.set_level(logging.DEBUG)

    tdmsinfo(
        args.tdms_file, args.properties, audit=args.audit,
        json_output=args.json_output or args.format == 'json')


def tdmsinfo(file, show_properties=False, audit=False, json_output=False):
    tdms_file = TdmsFile.read_metadata(file)
    metadata_audit_report = tdms_file.metadata_audit()
    if json_output:
        print(json.dumps(metadata_audit_report.to_dict(), indent=2, ensure_ascii=False))
        return

    level = 0
    display('/', level)
    if show_properties:
        display_properties(tdms_file, level + 1)
    for group in tdms_file.groups():
        level = 1
        display("%s" % group.path, level)
        if show_properties:
            display_properties(group, level + 1)
        for channel in group.channels():
            level = 2
            display("%s" % channel.path, level)
            if show_properties:
                level = 3
                if channel.data_type is not None:
                    display("data type: %s" % channel.data_type.__name__, level)
                display("length: %d" % len(channel), level)
                display_properties(channel, level)

    if audit or metadata_audit_report.incomplete_segment_count > 0:
        print()
        print(format_metadata_audit(metadata_audit_report))


def display_properties(tdms_object, level):
    if tdms_object.properties:
        display("properties:", level)
        for prop, val in tdms_object.properties.items():
            display("%s: %s" % (prop, val), level + 1)


def display(s, level):
    print("%s%s" % (" " * 2 * level, s))


if __name__ == "__main__":
    main()
