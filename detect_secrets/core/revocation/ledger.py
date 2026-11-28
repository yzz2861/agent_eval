import hashlib
import re
import time
from dataclasses import dataclass
from dataclasses import field
from typing import Callable
from typing import Dict
from typing import Iterable
from typing import List
from typing import Optional
from typing import TYPE_CHECKING

from ...exceptions import InstanceNotFoundError
from ...exceptions import InvalidRevocationLedgerError
from ...exceptions import UnclaimedInstanceError
from ...exceptions import UnapprovedDomainError

if TYPE_CHECKING:
    from ..secrets_collection import SecretsCollection

LEDGER_VERSION = '1.0'
DEFAULT_LEDGER_FILENAME = '.secrets.revocation.json'

# A domain needs at least two labels (e.g. "rotation.example.com"), so that an
# unqualified hostname such as "localhost" can never be treated as a copy domain.
_DOMAIN_PATTERN = re.compile(
    r'^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)'
    r'(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))+$',
)


def utc_now() -> str:
    return time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())


def build_instance_id(hashed_secret: str, filename: str, line_number: int) -> str:
    """Stable identifier for one concrete occurrence of a fake credential."""
    payload = '{}:{}:{}'.format(hashed_secret, filename, line_number)
    return hashlib.sha1(payload.encode('utf-8')).hexdigest()


def hash_attestation(attestation: str) -> str:
    """Only the digest of a rotation attestation is ever persisted."""
    return hashlib.sha1(attestation.encode('utf-8')).hexdigest()


def normalize_domain(domain: str) -> str:
    candidate = domain.strip().lower().rstrip('.')
    if not _DOMAIN_PATTERN.match(candidate):
        raise UnapprovedDomainError(
            '{!r} is not a valid fully-qualified copy domain.'.format(domain),
        )
    return candidate


def is_approved_domain(domain: str, approved_domains: Iterable[str]) -> bool:
    try:
        candidate = normalize_domain(domain)
    except UnapprovedDomainError:
        return False
    return candidate in {normalize_domain(item) for item in approved_domains}


@dataclass
class Signoff:
    owner: str
    domain: str
    attestation_hash: str
    signed_off_at: str

    def json(self) -> Dict[str, str]:
        return {
            'owner': self.owner,
            'domain': self.domain,
            'attestation_hash': self.attestation_hash,
            'signed_off_at': self.signed_off_at,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, str]) -> 'Signoff':
        return cls(
            owner=data['owner'],
            domain=data['domain'],
            attestation_hash=data['attestation_hash'],
            signed_off_at=data['signed_off_at'],
        )


@dataclass
class Instance:
    instance_id: str
    hashed_secret: str
    secret_type: str
    filename: str
    line_number: int
    first_seen_at: str
    owner: Optional[str] = None
    claimed_at: Optional[str] = None
    signoff: Optional[Signoff] = None

    @property
    def is_signed_off(self) -> bool:
        return self.signoff is not None

    @property
    def status(self) -> str:
        if self.is_signed_off:
            return 'signed_off'
        if self.owner is None:
            return 'unclaimed'
        return 'claimed_pending_signoff'

    def json(self) -> Dict[str, object]:
        output: Dict[str, object] = {
            'instance_id': self.instance_id,
            'hashed_secret': self.hashed_secret,
            'secret_type': self.secret_type,
            'filename': self.filename,
            'line_number': self.line_number,
            'first_seen_at': self.first_seen_at,
            'owner': self.owner,
            'claimed_at': self.claimed_at,
            'status': self.status,
            'signoff': self.signoff.json() if self.signoff else None,
        }
        return output

    @classmethod
    def from_dict(cls, data: Dict[str, object]) -> 'Instance':
        if not isinstance(data, dict):
            raise InvalidRevocationLedgerError('Each ledger instance must be a JSON object.')
        signoff_data = data.get('signoff')
        return cls(
            instance_id=str(data['instance_id']),
            hashed_secret=str(data['hashed_secret']),
            secret_type=str(data['secret_type']),
            filename=str(data['filename']),
            line_number=int(data['line_number']),
            first_seen_at=str(data['first_seen_at']),
            owner=None if data.get('owner') is None else str(data.get('owner')),
            claimed_at=None if data.get('claimed_at') is None else str(data.get('claimed_at')),
            signoff=Signoff.from_dict(signoff_data) if signoff_data else None,
        )


@dataclass
class RevocationLedger:
    """Tracks every occurrence of the same fake credential across files.

    The ledger deliberately stores hashed secret values only: it never keeps
    plaintext credentials, and it performs no network verification itself.
    """

    approved_domains: List[str]
    instances: Dict[str, Instance] = field(default_factory=dict)
    version: str = LEDGER_VERSION

    @classmethod
    def from_dict(cls, data: Dict[str, object]) -> 'RevocationLedger':
        try:
            raw_instances = data['instances']
            if not isinstance(raw_instances, list) or not isinstance(
                data['approved_domains'],
                list,
            ):
                raise InvalidRevocationLedgerError(
                    'Ledger fields "instances" and "approved_domains" must be lists.',
                )
            instances = {
                instance.instance_id: instance
                for instance in (
                    Instance.from_dict(item) for item in raw_instances  # type: ignore[arg-type]
                )
            }
            return cls(
                version=str(data.get('version', LEDGER_VERSION)),
                approved_domains=[str(item) for item in data['approved_domains']],
                instances=instances,
            )
        except (KeyError, TypeError, ValueError) as e:
            raise InvalidRevocationLedgerError(
                'Ledger is missing required fields or is malformed.',
            ) from e

    def json(self) -> Dict[str, object]:
        return {
            'version': self.version,
            'approved_domains': sorted(self.approved_domains),
            'instances': [
                self.instances[key].json()
                for key in sorted(self.instances)
            ],
        }

    def add_approved_domains(self, domains: Iterable[str]) -> None:
        normalized = {normalize_domain(domain) for domain in domains}
        existing = set(self.approved_domains)
        self.approved_domains = sorted(existing | normalized)

    def sync_from_collection(
        self,
        secrets: 'SecretsCollection',
        clock: Callable[[], str] = utc_now,
    ) -> None:
        """Reconciles the ledger against a baseline scan.

        New occurrences get a "first seen" timestamp and stay unclaimed.
        Occurrences that disappeared from the baseline are dropped together
        with any unfinished responsibility attached to them.
        """
        current_ids = set()
        for filename in sorted(secrets.files):
            for secret in sorted(
                secrets.data[filename],
                key=lambda item: (item.line_number, item.secret_hash, item.type),
            ):
                instance_id = build_instance_id(
                    secret.secret_hash,
                    filename,
                    secret.line_number,
                )
                current_ids.add(instance_id)
                if instance_id in self.instances:
                    continue

                self.instances[instance_id] = Instance(
                    instance_id=instance_id,
                    hashed_secret=secret.secret_hash,
                    secret_type=secret.type,
                    filename=filename,
                    line_number=secret.line_number,
                    first_seen_at=clock(),
                )

        for stale_id in set(self.instances) - current_ids:
            del self.instances[stale_id]

    def claim(
        self,
        instance_id: str,
        owner: str,
        clock: Callable[[], str] = utc_now,
    ) -> Instance:
        instance = self._get_instance(instance_id)
        instance.owner = owner
        instance.claimed_at = clock()
        return instance

    def sign_off(
        self,
        instance_id: str,
        domain: str,
        attestation: str,
        clock: Callable[[], str] = utc_now,
    ) -> Instance:
        instance = self._get_instance(instance_id)
        if instance.owner is None:
            raise UnclaimedInstanceError(
                'Instance {} has no owner; claim it before signing off.'.format(instance_id),
            )

        normalized_domain = normalize_domain(domain)
        if not is_approved_domain(normalized_domain, self.approved_domains):
            raise UnapprovedDomainError(
                'Domain {!r} is not on the approved copy-domain list.'.format(domain),
            )

        instance.signoff = Signoff(
            owner=instance.owner,
            domain=normalized_domain,
            attestation_hash=hash_attestation(attestation),
            signed_off_at=clock(),
        )
        return instance

    def _get_instance(self, instance_id: str) -> Instance:
        try:
            return self.instances[instance_id]
        except KeyError as e:
            raise InstanceNotFoundError(
                'No tracked instance with id {}.'.format(instance_id),
            ) from e
