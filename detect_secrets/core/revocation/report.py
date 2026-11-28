from collections import defaultdict
from typing import Any
from typing import Dict
from typing import List

from .ledger import RevocationLedger


def build_report(
    ledger: RevocationLedger,
    baseline_filename: str,
    ledger_filename: str,
) -> Dict[str, Any]:
    instances = list(ledger.instances.values())
    signed_off = [item for item in instances if item.is_signed_off]
    pending = [item for item in instances if not item.is_signed_off]
    unclaimed = [item for item in pending if item.owner is None]

    grouped: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    secret_types: Dict[str, str] = {}
    for instance in sorted(instances, key=lambda item: item.instance_id):
        grouped[instance.hashed_secret].append(instance.json())
        secret_types[instance.hashed_secret] = instance.secret_type

    credentials = [
        {
            'hashed_secret': hashed_secret,
            'secret_type': secret_types[hashed_secret],
            'instance_count': len(entries),
            'instances': entries,
        }
        for hashed_secret, entries in sorted(grouped.items())
    ]

    return {
        'baseline_filename': baseline_filename,
        'ledger_filename': ledger_filename,
        'approved_domains': list(ledger.approved_domains),
        'summary': {
            'total_instances': len(instances),
            'signed_off_instances': len(signed_off),
            'pending_instances': len(pending),
            'unclaimed_instances': len(unclaimed),
            'distinct_credentials': len(grouped),
        },
        'credentials': credentials,
        # This section is always present: unclaimed/unsigned work must not be
        # silently dropped when historical scan conclusions are sent out.
        'pending_responsibilities': [item.json() for item in pending],
    }


def format_report(report: Dict[str, Any]) -> str:
    summary = report['summary']
    lines = [
        'Rotation revocation report',
        '  baseline: {}'.format(report['baseline_filename']),
        '  ledger: {}'.format(report['ledger_filename']),
        '  approved copy domains: {}'.format(
            ', '.join(report['approved_domains']) or '(none configured)',
        ),
        '  instances: {} total, {} signed off, {} pending ({} unclaimed)'.format(
            summary['total_instances'],
            summary['signed_off_instances'],
            summary['pending_instances'],
            summary['unclaimed_instances'],
        ),
        '',
    ]

    for credential in report['credentials']:
        lines.append(
            'Credential {} ({}) - {} instance(s)'.format(
                credential['hashed_secret'],
                credential['secret_type'],
                credential['instance_count'],
            ),
        )
        for instance in credential['instances']:
            lines.append(
                '  [{}] {}:{} first seen {}{}'.format(
                    instance['status'],
                    instance['filename'],
                    instance['line_number'],
                    instance['first_seen_at'],
                    _owner_suffix(instance),
                ),
            )
        lines.append('')

    pending = report['pending_responsibilities']
    lines.append('Pending disposition responsibilities ({})'.format(len(pending)))
    if not pending:
        lines.append('  (none)')
    for instance in pending:
        owner = instance['owner'] or 'UNCLAIMED'
        lines.append(
            '  - {} {}:{} owner={} first seen {}'.format(
                instance['instance_id'],
                instance['filename'],
                instance['line_number'],
                owner,
                instance['first_seen_at'],
            ),
        )

    return '\n'.join(lines)


def _owner_suffix(instance: Dict[str, Any]) -> str:
    if instance['status'] == 'signed_off':
        signoff = instance['signoff']
        return ' owner={} signed off at {} via {}'.format(
            signoff['owner'],
            signoff['signed_off_at'],
            signoff['domain'],
        )
    if instance['owner'] is None:
        return ' owner=UNCLAIMED'
    return ' owner={} awaiting sign-off'.format(instance['owner'])
