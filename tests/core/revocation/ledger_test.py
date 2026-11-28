import pytest

from detect_secrets.core.revocation import build_instance_id
from detect_secrets.core.revocation import hash_attestation
from detect_secrets.core.revocation import is_approved_domain
from detect_secrets.core.revocation import normalize_domain
from detect_secrets.core.revocation import RevocationLedger
from detect_secrets.exceptions import InstanceNotFoundError
from detect_secrets.exceptions import InvalidRevocationLedgerError
from detect_secrets.exceptions import UnclaimedInstanceError
from detect_secrets.exceptions import UnapprovedDomainError
from testing.factories import potential_secret_factory


APPROVED_DOMAINS = ['rotation.example.com', 'backup.example.com']


def _collection(secrets):
    from detect_secrets.core.secrets_collection import SecretsCollection

    collection = SecretsCollection()
    for secret in secrets:
        collection[secret.filename].add(secret)
    return collection


def _clock():
    clock = iter([
        '2026-01-01T00:00:00Z',
        '2026-01-02T00:00:00Z',
        '2026-01-03T00:00:00Z',
        '2026-01-04T00:00:00Z',
    ])
    return lambda: next(clock)


class TestDomainRules:
    @staticmethod
    @pytest.mark.parametrize(
        'domain',
        ('rotation.example.com', 'ROTATION.Example.COM ', 'backup.example.com.'),
    )
    def test_normalizes_approved_domains(domain):
        assert normalize_domain(domain) in APPROVED_DOMAINS

    @staticmethod
    @pytest.mark.parametrize(
        'domain',
        ('localhost', 'not a domain', '-bad.example.com', 'singlelabel'),
    )
    def test_rejects_invalid_domains(domain):
        with pytest.raises(UnapprovedDomainError):
            normalize_domain(domain)

    @staticmethod
    def test_is_approved_domain_only_matches_allowlist():
        assert is_approved_domain('rotation.example.com', APPROVED_DOMAINS)
        assert not is_approved_domain('evil.example.com', APPROVED_DOMAINS)
        assert not is_approved_domain('localhost', APPROVED_DOMAINS)


class TestSyncFromCollection:
    @staticmethod
    def test_tracks_each_occurrence_of_same_fake_credential():
        shared_secret = 'fake-credential-value'
        collection = _collection([
            potential_secret_factory(
                type='Fake Token',
                filename='config/a.yaml',
                secret=shared_secret,
                line_number=3,
            ),
            potential_secret_factory(
                type='Fake Token',
                filename='config/b.yaml',
                secret=shared_secret,
                line_number=7,
            ),
        ])
        ledger = RevocationLedger(approved_domains=APPROVED_DOMAINS)

        ledger.sync_from_collection(collection, clock=_clock())

        instances = list(ledger.instances.values())
        assert len(instances) == 2
        assert {item.filename for item in instances} == {'config/a.yaml', 'config/b.yaml'}
        assert len({item.hashed_secret for item in instances}) == 1
        assert all(item.owner is None and item.signoff is None for item in instances)
        assert sorted(item.first_seen_at for item in instances) == [
            '2026-01-01T00:00:00Z',
            '2026-01-02T00:00:00Z',
        ]

    @staticmethod
    def test_preserves_owner_and_seen_time_on_resync():
        secret = potential_secret_factory(filename='config/a.yaml', line_number=3)
        collection = _collection([secret])
        ledger = RevocationLedger(approved_domains=APPROVED_DOMAINS)
        ledger.sync_from_collection(collection, clock=_clock())
        instance_id = next(iter(ledger.instances))
        ledger.claim(instance_id, 'alice', clock=_clock())
        original = ledger.instances[instance_id]

        ledger.sync_from_collection(collection, clock=_clock())

        synced = ledger.instances[instance_id]
        assert synced.owner == 'alice'
        assert synced.first_seen_at == original.first_seen_at
        assert synced.claimed_at == original.claimed_at

    @staticmethod
    def test_drops_instances_that_leave_the_baseline():
        secret = potential_secret_factory(filename='config/a.yaml', line_number=3)
        ledger = RevocationLedger(approved_domains=APPROVED_DOMAINS)
        ledger.sync_from_collection(_collection([secret]))
        assert len(ledger.instances) == 1

        ledger.sync_from_collection(_collection([]))
        assert ledger.instances == {}

    @staticmethod
    def test_instance_id_is_stable_and_distinct_per_occurrence():
        secret_hash = 'deadbeef'
        first = build_instance_id(secret_hash, 'config/a.yaml', 3)
        second = build_instance_id(secret_hash, 'config/b.yaml', 7)

        assert first == build_instance_id(secret_hash, 'config/a.yaml', 3)
        assert first != second

    @staticmethod
    def test_handles_slim_baseline_without_line_numbers():
        secret = potential_secret_factory(filename='config/a.yaml')
        secret.line_number = 0
        ledger = RevocationLedger(approved_domains=APPROVED_DOMAINS)

        ledger.sync_from_collection(_collection([secret]))

        instance = next(iter(ledger.instances.values()))
        assert instance.line_number == 0
        assert instance.instance_id == build_instance_id(
            instance.hashed_secret,
            'config/a.yaml',
            0,
        )


class TestClaimAndSignOff:
    @staticmethod
    def _ledger_with_one_instance():
        ledger = RevocationLedger(approved_domains=APPROVED_DOMAINS)
        ledger.sync_from_collection(
            _collection([potential_secret_factory(filename='config/a.yaml', line_number=3)]),
            clock=_clock(),
        )
        return ledger, next(iter(ledger.instances))

    def test_claim_records_owner_and_time(self):
        ledger, instance_id = self._ledger_with_one_instance()

        instance = ledger.claim(instance_id, 'bob', clock=_clock())

        assert instance.owner == 'bob'
        assert instance.claimed_at == '2026-01-01T00:00:00Z'
        assert instance.status == 'claimed_pending_signoff'

    def test_sign_off_requires_claim_first(self):
        ledger, instance_id = self._ledger_with_one_instance()

        with pytest.raises(UnclaimedInstanceError):
            ledger.sign_off(instance_id, 'rotation.example.com', 'fake-attestation')

    def test_sign_off_rejects_unapproved_domain(self):
        ledger, instance_id = self._ledger_with_one_instance()
        ledger.claim(instance_id, 'bob')

        with pytest.raises(UnapprovedDomainError):
            ledger.sign_off(instance_id, 'evil.example.com', 'fake-attestation')

    def test_sign_off_limited_to_approved_copy_domain(self):
        ledger, instance_id = self._ledger_with_one_instance()
        ledger.claim(instance_id, 'bob')

        instance = ledger.sign_off(
            instance_id,
            'rotation.example.com',
            'fake-attestation-token',
            clock=_clock(),
        )

        assert instance.is_signed_off
        assert instance.status == 'signed_off'
        assert instance.signoff.owner == 'bob'
        assert instance.signoff.domain == 'rotation.example.com'
        assert instance.signoff.attestation_hash == hash_attestation('fake-attestation-token')
        assert 'fake-attestation-token' not in str(ledger.json())

    def test_unknown_instance_raises(self):
        ledger = RevocationLedger(approved_domains=APPROVED_DOMAINS)

        with pytest.raises(InstanceNotFoundError):
            ledger.claim('missing-id', 'bob')


class TestSerialization:
    @staticmethod
    def test_round_trip_preserves_full_state():
        ledger = RevocationLedger(approved_domains=APPROVED_DOMAINS)
        ledger.sync_from_collection(
            _collection([potential_secret_factory(filename='config/a.yaml', line_number=3)]),
            clock=_clock(),
        )
        instance_id = next(iter(ledger.instances))
        ledger.claim(instance_id, 'carol', clock=_clock())
        ledger.sign_off(instance_id, 'rotation.example.com', 'token', clock=_clock())

        restored = RevocationLedger.from_dict(ledger.json())

        assert set(restored.approved_domains) == set(ledger.approved_domains)
        restored_instance = restored.instances[instance_id]
        assert restored_instance.owner == 'carol'
        assert restored_instance.signoff.domain == 'rotation.example.com'
        assert restored_instance.signoff.attestation_hash == hash_attestation('token')

    @staticmethod
    def test_rejects_malformed_ledger():
        with pytest.raises(InvalidRevocationLedgerError):
            RevocationLedger.from_dict({'approved_domains': []})

        with pytest.raises(InvalidRevocationLedgerError):
            RevocationLedger.from_dict({
                'approved_domains': [],
                'instances': ['not-an-object'],
            })

    @staticmethod
    def test_sorts_approved_domains_and_instances():
        ledger = RevocationLedger(approved_domains=[])
        ledger.add_approved_domains(['b.example.com', 'a.example.com'])

        assert ledger.json()['approved_domains'] == ['a.example.com', 'b.example.com']
        assert isinstance(ledger.json()['instances'], list)
