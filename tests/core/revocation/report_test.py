import json
import os

from detect_secrets.core.revocation import build_report
from detect_secrets.core.revocation import format_report
from detect_secrets.core.revocation import load_ledger
from detect_secrets.core.revocation import RevocationLedger
from detect_secrets.core.revocation import save_ledger
from detect_secrets.exceptions import InvalidRevocationLedgerError
from detect_secrets.exceptions import UnableToReadBaselineError
from testing.factories import potential_secret_factory


def _collection(secrets):
    from detect_secrets.core.secrets_collection import SecretsCollection

    collection = SecretsCollection()
    for secret in secrets:
        collection[secret.filename].add(secret)
    return collection


def _populated_ledger():
    shared = 'fake-credential-value'
    ledger = RevocationLedger(approved_domains=['rotation.example.com'])
    ledger.sync_from_collection(
        _collection([
            potential_secret_factory(filename='config/a.yaml', secret=shared, line_number=3),
            potential_secret_factory(filename='config/b.yaml', secret=shared, line_number=9),
            potential_secret_factory(
                type='Other Fake',
                filename='config/c.yaml',
                secret='other-fake-value',
                line_number=1),
        ]),
    )
    signed_id = next(
        instance_id
        for instance_id, instance in ledger.instances.items()
        if instance.filename == 'config/a.yaml'
    )
    ledger.claim(signed_id, 'alice')
    ledger.sign_off(signed_id, 'rotation.example.com', 'fake-attestation')
    pending_claimed_id = next(
        instance_id
        for instance_id, instance in ledger.instances.items()
        if instance.filename == 'config/b.yaml'
    )
    ledger.claim(pending_claimed_id, 'bob')
    return ledger


class TestReport:
    def test_groups_occurrences_by_credential_hash(self):
        ledger = _populated_ledger()

        report = build_report(ledger, 'baseline.json', 'ledger.json')

        assert report['summary'] == {
            'total_instances': 3,
            'signed_off_instances': 1,
            'pending_instances': 2,
            'unclaimed_instances': 1,
            'distinct_credentials': 2,
        }
        grouped = {item['hashed_secret']: item for item in report['credentials']}
        shared_group = next(item for item in grouped.values() if item['instance_count'] == 2)
        assert {entry['filename'] for entry in shared_group['instances']} == {
            'config/a.yaml',
            'config/b.yaml',
        }

    def test_keeps_pending_responsibilities_including_unclaimed(self):
        report = build_report(_populated_ledger(), 'baseline.json', 'ledger.json')

        pending = report['pending_responsibilities']
        assert len(pending) == 2
        assert {item['status'] for item in pending} == {
            'unclaimed',
            'claimed_pending_signoff',
        }
        rendered = format_report(report)
        assert 'Pending disposition responsibilities (2)' in rendered
        assert 'owner=UNCLAIMED' in rendered

    def test_renders_empty_pending_section_when_complete(self):
        ledger = RevocationLedger(approved_domains=['rotation.example.com'])
        ledger.sync_from_collection(
            _collection([potential_secret_factory(filename='config/a.yaml')]),
        )
        instance_id = next(iter(ledger.instances))
        ledger.claim(instance_id, 'alice')
        ledger.sign_off(instance_id, 'rotation.example.com', 'token')

        rendered = format_report(build_report(ledger, 'baseline.json', 'ledger.json'))
        assert 'Pending disposition responsibilities (0)' in rendered


class TestStorage:
    def test_load_returns_none_when_missing(self):
        assert load_ledger(os.path.join('does', 'not', 'exist.json')) is None

    def test_round_trip_through_file(self):
        ledger = _populated_ledger()
        filename = os.path.join(os.environ['TMPDIR'], 'revocation-ledger.json')

        save_ledger(ledger, filename)
        restored = load_ledger(filename)

        assert restored is not None
        assert restored.instances.keys() == ledger.instances.keys()
        with open(filename) as handle:
            assert json.loads(handle.read())['version'] == ledger.version

    def test_rejects_unreadable_json(self):
        filename = os.path.join(os.environ['TMPDIR'], 'revocation-bad.json')
        with open(filename, 'w') as handle:
            handle.write('{not valid json')

        try:
            self._assert_load_fails(filename, UnableToReadBaselineError)
        finally:
            os.remove(filename)

    def test_rejects_non_object_ledger(self):
        filename = os.path.join(os.environ['TMPDIR'], 'revocation-list.json')
        with open(filename, 'w') as handle:
            handle.write('[]')

        try:
            self._assert_load_fails(filename, InvalidRevocationLedgerError)
        finally:
            os.remove(filename)

    @staticmethod
    def _assert_load_fails(filename, expected_error):
        import pytest

        with pytest.raises(expected_error):
            load_ledger(filename)
