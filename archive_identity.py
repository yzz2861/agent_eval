#!/usr/bin/env python3
'''Domain entry point for the archive-transfer deferred identity example.

The story behind this example: archive transfers stream large record
objects whose business number (archive_no) is written as the last member of
each object. The ijson event layer therefore sees all early segments before
the identity is known. ijson.deferred_identity optionally attaches object
identity late, keeps bounded correlation handles for early events, and turns
budget exhaustion into a recognizable missing marker.

Run from a source checkout without installing ijson (the script bootstraps
the src/ layout itself):

    .venv/bin/python archive_identity.py record
    .venv/bin/python archive_identity.py budget-demo
    .venv/bin/python archive_identity.py check
'''

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent
SRC_DIR = REPO_ROOT / 'src'
if SRC_DIR.is_dir() and str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from ijson.deferred_identity import is_identity_missing, record_correlation  # noqa: E402

EXAMPLE_DIR = REPO_ROOT / 'examples' / 'archive_identity'
TRANSFER_INPUT = EXAMPLE_DIR / 'archive_transfer.json'
TRANSFER_SEQUENCE = EXAMPLE_DIR / 'recorded_sequence.json'
BUDGET_INPUT = EXAMPLE_DIR / 'budget_case.json'
BUDGET_SEQUENCE = EXAMPLE_DIR / 'budget_sequence.json'

TRANSFER_CONFIG = {
    'identity_key': 'archive_no',
    'object_prefix': 'item',
    'budget': 64,
    'verify_trailing': True,
}
BUDGET_CONFIG = {
    'identity_key': 'archive_no',
    'object_prefix': lambda prefix: prefix in ('item', 'item.child'),
    'budget': 1,
}


def _record(input_path: Path, output_path: Path, config: dict):
    with input_path.open('rb') as handle:
        trace = record_correlation(handle, **config)
    trace.write_json(output_path)
    return trace


def _print_object_summary(trace) -> None:
    for record in trace.objects:
        position = record.position
        if position is not None:
            location = '%s.%s member %d/%d trailing=%s verified=%s' % (
                position.prefix,
                position.key,
                position.member_index + 1,
                position.member_count or 0,
                position.is_last_member,
                position.verified,
            )
        else:
            location = 'no identity position recorded'
        print(
            '  object#%d prefix=%s status=%s identity=%r [%s]'
            % (record.object_seq, record.prefix, record.status, record.identity, location)
        )
        if record.observed_identity is not None and record.observed_identity != record.identity:
            print('    observed late number under budget pressure: %r' % record.observed_identity)


def cmd_record(args: argparse.Namespace) -> int:
    output = Path(args.out) if args.out else TRANSFER_SEQUENCE
    trace = _record(TRANSFER_INPUT, output, TRANSFER_CONFIG)
    print('[record] %s -> %s' % (TRANSFER_INPUT.name, output))
    print('  events=%d objects=%d bound=%d missing=%d' % (
        len(trace.events), len(trace.objects), trace.stats['bound'], trace.stats['missing']))
    _print_object_summary(trace)
    early_ok = True
    for record in trace.objects:
        value_seq = (record.position.value_event_index + 1) if record.position else None
        early = [
            event for event in trace.events
            if event.object_seq == record.object_seq
            and value_seq is not None
            and event.seq < value_seq
        ]
        if any(event.identity != record.identity for event in early):
            early_ok = False
    print('  early events retroactively matched to source identity: %s' % early_ok)
    return 0 if early_ok else 1


def cmd_budget_demo(args: argparse.Namespace) -> int:
    output = Path(args.out) if args.out else BUDGET_SEQUENCE
    trace = _record(BUDGET_INPUT, output, BUDGET_CONFIG)
    print('[budget-demo] %s -> %s (budget=1)' % (BUDGET_INPUT.name, output))
    print('  events=%d objects=%d budget_rejections=%d missing=%d' % (
        len(trace.events), len(trace.objects),
        trace.stats['budget_rejections'], trace.stats['missing']))
    _print_object_summary(trace)
    markers = [event for event in trace.events if is_identity_missing(event.identity)]
    print('  events carrying the recognizable missing marker: %d' % len(markers))
    return 0 if trace.stats['budget_rejections'] == 1 and markers else 1


def cmd_check(_args: argparse.Namespace) -> int:
    cases = [
        ('recorded_sequence.json', TRANSFER_INPUT, TRANSFER_SEQUENCE, TRANSFER_CONFIG),
        ('budget_sequence.json', BUDGET_INPUT, BUDGET_SEQUENCE, BUDGET_CONFIG),
    ]
    failures = 0
    for artifact_name, input_path, golden_path, config in cases:
        with input_path.open('rb') as handle:
            actual = record_correlation(handle, **config).to_jsonable()
        expected = json.loads(golden_path.read_text(encoding='utf-8'))
        if actual == expected:
            print('[check] OK %s is up to date (%d events)' % (
                artifact_name, actual['stats']['events_processed']))
        else:
            failures += 1
            print('[check] MISMATCH %s differs from a fresh recording; '
                  're-run the corresponding subcommand to refresh it.' % artifact_name)
    if failures:
        print('[check] %d recorded sequence artifact(s) out of date.' % failures)
        return 1
    print('[check] all recorded sequences match the current implementation.')
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description='档案传输大对象：迟到业务编号的可选延后附着与序列录制',
    )
    subparsers = parser.add_subparsers(dest='command')

    record_parser = subparsers.add_parser('record', help='录制两个同形对象的输出序列')
    record_parser.add_argument('--out', default=None, help='输出 JSON 路径（默认刷新 golden）')
    record_parser.set_defaults(func=cmd_record)

    budget_parser = subparsers.add_parser(
        'budget-demo', help='演示关联预算超限返回可识别缺失'
    )
    budget_parser.add_argument('--out', default=None, help='输出 JSON 路径（默认刷新 golden）')
    budget_parser.set_defaults(func=cmd_budget_demo)

    check_parser = subparsers.add_parser('check', help='重新录制并比对已提交的 golden 序列')
    check_parser.set_defaults(func=cmd_check)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command is None:
        return cmd_record(argparse.Namespace(out=None))
    return args.func(args)


if __name__ == '__main__':
    raise SystemExit(main())
