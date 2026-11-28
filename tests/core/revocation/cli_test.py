import json
import os

import pytest

from detect_secrets import main as main_module
from detect_secrets.__version__ import VERSION
from detect_secrets.core.revocation import DEFAULT_LEDGER_FILENAME
from detect_secrets.core.revocation import load_ledger
from testing.mocks import mock_printer


def _write_baseline(directory, entries):
    baseline = {
        'version': VERSION,
        'plugins_used': [],
        'filters_used': [],
        'generated_at': '2026-01-01T00:00:00Z',
        'results': {
            entry['filename']: [entry]
            for entry in entries
        },
    }
    filename = os.path.join(directory, 'baseline.json')
    with open(filename, 'w') as handle:
        handle.write(json.dumps(baseline))
    return filename


def _entry(filename, line_number, hashed_secret='a' * 40, secret_type='Fake Token'):
    return {
        'type': secret_type,
        'filename': filename,
        'hashed_secret': hashed_secret,
        'is_verified': False,
        'line_number': line_number,
    }


def test_sync_creates_ledger_and_tracks_instances(tmp_path):
    baseline_filename = _write_baseline(
        str(tmp_path),
        [
            _entry('config/a.yaml', 3, hashed_secret='1' * 40),
            _entry('config/b.yaml', 9, hashed_secret='1' * 40),
        ],
    )
    ledger_filename = str(tmp_path / DEFAULT_LEDGER_FILENAME)

    main_module.main([
        'write-off',
        baseline_filename,
        '--ledger',
        ledger_filename,
        '--approved-domain',
        'rotation.example.com',
    ])

    ledger = load_ledger(ledger_filename)
    assert ledger is not None
    assert ledger.approved_domains == ['rotation.example.com']
    assert len(ledger.instances) == 2
    assert all(instance.owner is None for instance in ledger.instances.values())


def test_claim_then_sign_off_and_report(tmp_path):
    baseline_filename = _write_baseline(
        str(tmp_path),
        [_entry('config/a.yaml', 3), _entry('config/b.yaml', 9)],
    )
    ledger_filename = str(tmp_path / 'ledger.json')
    common_args = [
        'write-off',
        baseline_filename,
        '--ledger',
        ledger_filename,
        '--approved-domain',
        'rotation.example.com',
    ]

    main_module.main(common_args)
    ledger = load_ledger(ledger_filename)
    instance_id = next(
        instance_id
        for instance_id, instance in ledger.instances.items()
        if instance.filename == 'config/a.yaml'
    )

    main_module.main(common_args + ['--claim', instance_id, 'alice'])
    main_module.main([
        *common_args,
        '--sign-off',
        instance_id,
        'rotation.example.com',
        'fake-attestation-token',
    ])

    with mock_printer(main_module) as printer:
        main_module.main(common_args + ['--report', '--json'])

    report = json.loads(printer.message)
    assert report['summary']['total_instances'] == 2
    assert report['summary']['signed_off_instances'] == 1
    assert report['summary']['unclaimed_instances'] == 1
    pending_files = {item['filename'] for item in report['pending_responsibilities']}
    assert pending_files == {'config/b.yaml'}

    ledger = load_ledger(ledger_filename)
    signed = ledger.instances[instance_id]
    assert signed.signoff.domain == 'rotation.example.com'
    assert 'fake-attestation-token' not in json.dumps(ledger.json())


def test_sign_off_is_rejected_for_unapproved_domain(tmp_path):
    baseline_filename = _write_baseline(str(tmp_path), [_entry('config/a.yaml', 3)])
    ledger_filename = str(tmp_path / 'ledger.json')
    common_args = [
        'write-off',
        baseline_filename,
        '--ledger',
        ledger_filename,
        '--approved-domain',
        'rotation.example.com',
    ]
    main_module.main(common_args)
    instance_id = next(iter(load_ledger(ledger_filename).instances))
    main_module.main(common_args + ['--claim', instance_id, 'alice'])

    with pytest.raises(SystemExit):
        main_module.main([
            *common_args,
            '--sign-off',
            instance_id,
            'evil.example.com',
            'fake-attestation-token',
        ])

    ledger = load_ledger(ledger_filename)
    assert ledger.instances[instance_id].signoff is None


def test_json_flag_requires_report(tmp_path):
    baseline_filename = _write_baseline(str(tmp_path), [_entry('config/a.yaml', 3)])

    with pytest.raises(SystemExit):
        main_module.main([
            'write-off',
            baseline_filename,
            '--ledger',
            str(tmp_path / 'ledger.json'),
            '--json',
        ])


def test_missing_baseline_exits_cleanly(tmp_path):
    with pytest.raises(SystemExit):
        main_module.main([
            'write-off',
            str(tmp_path / 'missing-baseline.json'),
            '--ledger',
            str(tmp_path / 'ledger.json'),
        ])
