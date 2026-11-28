import argparse
from typing import cast
from typing import List

from ..revocation import DEFAULT_LEDGER_FILENAME


def add_write_off_action(parent: argparse._SubParsersAction) -> argparse.ArgumentParser:
    parser = parent.add_parser(
        'write-off',
        help='Tracks independent rotation attestations for baseline findings.',
        description=(
            'Maintains a local revocation ledger of fake-credential occurrences found in a '
            'baseline scan, recording the responsible owner, the time each occurrence was '
            'first seen, and rotation sign-offs limited to approved copy domains.'
        ),
    )

    parser.add_argument(
        'baseline',
        help='Baseline file whose findings are reconciled into the revocation ledger.',
    )
    parser.add_argument(
        '--ledger',
        default=DEFAULT_LEDGER_FILENAME,
        help='Revocation ledger file (default: %(default)s).',
    )
    parser.add_argument(
        '--approved-domain',
        action='append',
        default=[],
        dest='approved_domains',
        metavar='DOMAIN',
        help='Approved copy domain for sign-off; may be supplied multiple times.',
    )
    parser.add_argument(
        '--claim',
        nargs=2,
        metavar=('INSTANCE_ID', 'OWNER'),
        help='Assigns an owner to one tracked instance.',
    )
    parser.add_argument(
        '--sign-off',
        nargs=3,
        metavar=('INSTANCE_ID', 'DOMAIN', 'ATTESTATION'),
        help='Signs off one instance with a fake rotation attestation for an approved domain.',
    )
    parser.add_argument(
        '--report',
        action='store_true',
        help='Prints the revocation report, including every unclaimed pending responsibility.',
    )
    parser.add_argument(
        '--json',
        action='store_true',
        help='When used with --report, prints the report as JSON.',
    )
    return cast(argparse.ArgumentParser, parser)


def parse_args(args: argparse.Namespace) -> None:
    if args.action != 'write-off':
        return

    if args.json and not args.report:
        raise argparse.ArgumentTypeError('--json can only be used together with --report.')

    operations: List[bool] = [bool(args.claim), bool(args.sign_off)]
    if any(operations) and sum(operations) > 1:
        raise argparse.ArgumentTypeError('Only one write-off operation can run per invocation.')
