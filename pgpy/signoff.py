"""Release-package sign-off receipts on top of OpenPGP signature material.

The module models the pieces that a release review usually needs:

* :class:`Artifact` -- a sub-component (binary, manifest, manual, ...).
* :class:`ApprovalPolicy` -- maps an artifact (by id, role, or glob) to an
  approval purpose and the clauses that purpose is allowed to satisfy.
* :class:`SignatureMaterial` -- a detached OpenPGP signature plus the public
  key and the exact subject bytes, parsed statically from files or blobs.
* :class:`ReleasePackage` -- artifacts, policies, and signature material;
  evaluation produces a :class:`Receipt`.
* :class:`Receipt` -- per-artifact clause results, missing sign-off purposes,
  unattributed material, and text/JSON/HTML renderers.

The implementation deliberately does not execute signed artifacts.  It only
parses OpenPGP packets, extracts notation/side-car metadata, verifies detached
signatures against exact byte strings, and applies the declared approval
policies.
"""

import base64
import fnmatch
import hashlib
import json
import os
import warnings

from enum import Enum

from .constants import SecurityIssues
from .pgp import PGPKey, PGPSignature


__all__ = ['SignoffStatus',
           'Artifact',
           'ApprovalPolicy',
           'SignatureMaterial',
           'ClauseReceipt',
           'MissingSignoff',
           'ArtifactReceipt',
           'MaterialReceipt',
           'Receipt',
           'ReleasePackage',
           'load_signature_material',
           'load_release_package',
           'evaluate_release',
           'render_receipt',
           'split_release',
           'merge_releases',
           'signoff',
           'build_receipt',
           'receipt',
           'parse_signature_material',
           'evaluate_manifest']


_PURPOSE_KEYS = ('approval-purpose', 'signoff-purpose', 'purpose', 'approval', 'use')
_COVERS_KEYS = ('approval-covers', 'signoff-covers', 'covers', 'artifacts')
_CLAUSE_KEYS = ('approval-clauses', 'signoff-clauses', 'clauses')

_FATAL_ISSUES = (int(SecurityIssues.WrongSig) |
                 int(SecurityIssues.Invalid) |
                 int(SecurityIssues.NoSelfSignature) |
                 int(SecurityIssues.Revoked) |
                 int(SecurityIssues.Disabled))

_UNSET = object()


class SignoffStatus(str, Enum):
    """Result state used for artifacts, clauses, material, and receipts."""

    SATISFIED = 'satisfied'
    PARTIAL = 'partial'
    MISSING = 'missing'
    INVALID = 'invalid'
    PENDING = 'pending_confirmation'
    PENDING_CONFIRMATION = 'pending_confirmation'
    STALE = 'stale'
    UNVERIFIED = 'unverified'
    PARTIALLY_SATISFIED = 'partial'

    def __str__(self):
        return self.value


_STATUS_LABELS = {
    'zh': {
        SignoffStatus.SATISFIED: '已满足',
        SignoffStatus.PARTIAL: '部分满足',
        SignoffStatus.MISSING: '缺失',
        SignoffStatus.INVALID: '无效',
        SignoffStatus.PENDING: '待确认',
        SignoffStatus.STALE: '材料失效',
        SignoffStatus.UNVERIFIED: '未验证',
    },
    'en': {
        SignoffStatus.SATISFIED: 'satisfied',
        SignoffStatus.PARTIAL: 'partial',
        SignoffStatus.MISSING: 'missing',
        SignoffStatus.INVALID: 'invalid',
        SignoffStatus.PENDING: 'pending confirmation',
        SignoffStatus.STALE: 'stale',
        SignoffStatus.UNVERIFIED: 'unverified',
    },
}


def _status_label(status, lang='zh'):
    return _STATUS_LABELS.get(lang, _STATUS_LABELS['en']).get(status, str(status))


def _sha256(data):
    return hashlib.sha256(bytes(data)).hexdigest()


def _read_bytes(path):
    with open(path, 'rb') as file:
        return file.read()


def _as_tuple(value):
    if value is None:
        return ()
    if isinstance(value, str):
        return tuple(part.strip() for part in value.replace(';', ',').split(',') if part.strip())
    return tuple(value)


def _as_optional_tuple(value):
    if value is None:
        return None
    return _as_tuple(value)


def _normalize_covers(value, default=None):
    def normalize(parts):
        return {'*' if part in ('*', 'all', 'package', 'manifest') else part for part in parts}

    if value is None:
        return normalize(default or ())
    if isinstance(value, str):
        parts = [part.strip() for part in value.replace(';', ',').split(',') if part.strip()]
        return normalize(parts)
    if isinstance(value, dict):
        value = value.keys()
    return normalize(part for part in value if isinstance(part, str))


def _digest_matches(expected, actual):
    """Return True/False when a hex digest is usable, otherwise None."""
    if not expected or not actual:
        return None
    expected = str(expected).lower()
    if ':' in expected:
        algorithm, expected = expected.split(':', 1)
        if algorithm not in ('sha256', 'sha-256'):
            return None
    if len(expected) != 64 or any(ch not in '0123456789abcdef' for ch in expected):
        return None
    return expected == str(actual).lower()


def _issue_names(value):
    value = int(value or 0)
    if value == 0:
        return []
    names = []
    for name, member in SecurityIssues.__members__.items():
        member_value = int(member)
        if member_value and (value & member_value) == member_value:
            names.append(name)
    return names


def _first_notation(notations, keys):
    lower = {str(k).lower(): v for k, v in notations.items()}
    for key in keys:
        if key in lower and lower[key] not in (None, ''):
            return lower[key]
    return None


def _match_selector(selector, artifact):
    selector = str(selector)
    if selector in ('*', 'all', 'package', 'manifest'):
        return True
    if selector.startswith('id:'):
        return fnmatch.fnmatchcase(artifact.id, selector[3:])
    if selector.startswith('role:'):
        return fnmatch.fnmatchcase(artifact.role, selector[5:])
    return (fnmatch.fnmatchcase(artifact.id, selector) or
            fnmatch.fnmatchcase(artifact.role, selector) or
            (artifact.path is not None and
             (selector == artifact.path or selector == os.path.basename(artifact.path))))


class Artifact(object):
    """A sub-component of a release package."""

    def __init__(self, id, role='artifact', path=None, digest=None, clauses=None, metadata=None):
        if not id:
            raise ValueError('artifact id is required')
        self.id = str(id)
        self.role = str(role or 'artifact')
        self.path = path
        self.digest = digest
        self.clauses = _as_tuple(clauses)
        self.metadata = dict(metadata or {})

    def __repr__(self):
        return '<Artifact {0!r} role={1!r}>'.format(self.id, self.role)

    @classmethod
    def from_dict(cls, value):
        if isinstance(value, str):
            return cls(value)
        return cls(id=value.get('id') or value.get('name'),
                   role=value.get('role') or value.get('kind') or 'artifact',
                   path=value.get('path'),
                   digest=value.get('digest') or value.get('sha256'),
                   clauses=value.get('clauses'),
                   metadata=value.get('metadata'))

    def to_dict(self):
        result = {'id': self.id, 'role': self.role}
        if self.path is not None:
            result['path'] = self.path
        if self.digest is not None:
            result['digest'] = self.digest
        if self.clauses:
            result['clauses'] = list(self.clauses)
        if self.metadata:
            result['metadata'] = dict(self.metadata)
        return result


class ApprovalPolicy(object):
    """Maps artifacts and clauses to an approval purpose."""

    def __init__(self, name, purpose, applies_to=('*',), clauses=None, description='',
                 allowed_signers=None, required=True, metadata=None):
        if not name:
            raise ValueError('policy name is required')
        if not purpose:
            raise ValueError('policy purpose is required')
        self.name = str(name)
        self.purpose = str(purpose)
        self.applies_to = _as_tuple(applies_to) or ('*',)
        self.clauses = _as_optional_tuple(clauses)
        self.description = str(description or '')
        self.allowed_signers = tuple(str(s).upper().replace(' ', '') for s in _as_tuple(allowed_signers))
        self.required = bool(required)
        self.metadata = dict(metadata or {})

    def __repr__(self):
        return '<ApprovalPolicy {0!r} purpose={1!r}>'.format(self.name, self.purpose)

    def matches(self, artifact):
        return any(_match_selector(selector, artifact) for selector in self.applies_to)

    def covers_clause(self, clause):
        return self.clauses is None or clause in self.clauses

    def allows_signer(self, material):
        if not self.allowed_signers:
            return True
        signer = (material.signer or '').upper()
        fingerprint = (material.signer_fingerprint or '').upper()
        return any(candidate in (signer, fingerprint) or
                   signer.endswith(candidate) or fingerprint.endswith(candidate)
                   for candidate in self.allowed_signers)

    @classmethod
    def from_dict(cls, value):
        return cls(name=value.get('name') or value.get('id'),
                   purpose=value.get('purpose') or value.get('approval') or value.get('use'),
                   applies_to=value.get('applies_to') or value.get('artifacts') or value.get('roles') or ('*',),
                   clauses=value.get('clauses'),
                   description=value.get('description'),
                   allowed_signers=value.get('allowed_signers') or value.get('signers'),
                   required=value.get('required', True),
                   metadata=value.get('metadata'))

    def to_dict(self):
        result = {'name': self.name,
                  'purpose': self.purpose,
                  'applies_to': list(self.applies_to),
                  'required': self.required}
        if self.clauses is not None:
            result['clauses'] = list(self.clauses)
        if self.description:
            result['description'] = self.description
        if self.allowed_signers:
            result['allowed_signers'] = list(self.allowed_signers)
        if self.metadata:
            result['metadata'] = dict(self.metadata)
        return result


class SignatureMaterial(object):
    """Statically parsed detached OpenPGP signature material."""

    _counter = 0

    def __init__(self, signature, key=None, subject=None, purpose=None, covers=None,
                 clauses=None, label=None, source=None, metadata=None,
                 signature_path=None, key_path=None, subject_path=None):
        if not isinstance(signature, PGPSignature):
            raise TypeError('signature must be a PGPSignature')
        if key is not None and not isinstance(key, PGPKey):
            raise TypeError('key must be a PGPKey')
        if subject is not None and not isinstance(subject, (bytes, bytearray)):
            subject = str(subject).encode('utf-8')

        self.signature = signature
        self.key = key
        self.subject = bytes(subject) if subject is not None else None
        self.metadata = dict(metadata or {})
        self.signature_path = signature_path
        self.key_path = key_path
        self.subject_path = subject_path
        self.source = source or signature_path

        notations = self.notations
        self.purpose = str(purpose or self.metadata.get('purpose') or
                           self.metadata.get('approval') or
                           _first_notation(notations, _PURPOSE_KEYS) or '') or None
        self.clauses = _as_optional_tuple(clauses if clauses is not None else
                                          self.metadata.get('clauses', _UNSET) if 'clauses' in self.metadata else
                                          _first_notation(notations, _CLAUSE_KEYS))

        default_covers = ()
        if subject_path:
            default_covers = (os.path.basename(subject_path),)
        raw_covers = covers
        if raw_covers is None:
            if 'covers' in self.metadata or 'artifacts' in self.metadata:
                raw_covers = self.metadata.get('covers', self.metadata.get('artifacts'))
            else:
                raw_covers = _first_notation(notations, _COVERS_KEYS)
        self.covers = _normalize_covers(raw_covers, default=default_covers)

        SignatureMaterial._counter += 1
        self.id = str(label or self.metadata.get('id') or 'material-{0:02d}'.format(SignatureMaterial._counter))
        self._verification = None

    def __repr__(self):
        return '<SignatureMaterial {0!r} purpose={1!r} covers={2!r}>'.format(self.id, self.purpose, sorted(self.covers))

    @property
    def notations(self):
        try:
            return dict(self.signature.notation)
        except Exception:
            return {}

    @property
    def signer(self):
        try:
            return self.signature.signer
        except Exception:
            return ''

    @property
    def signer_fingerprint(self):
        try:
            return self.signature.signer_fingerprint
        except Exception:
            return ''

    @property
    def signature_type(self):
        try:
            return self.signature.type.name
        except Exception:
            return ''

    @property
    def created(self):
        try:
            return self.signature.created.isoformat()
        except Exception:
            return None

    @property
    def hash_algorithm(self):
        try:
            return self.signature.hash_algorithm.name
        except Exception:
            return ''

    @property
    def subject_digest(self):
        return _sha256(self.subject) if self.subject is not None else None

    def covers_clause(self, clause):
        return self.clauses is None or clause in self.clauses

    def verify(self):
        """Return and cache the material verification result."""
        if self._verification is not None:
            return self._verification

        result = {'cryptographically_valid': None,
                  'status': SignoffStatus.PENDING,
                  'issues': [],
                  'warnings': [],
                  'reason': None}

        if self.key is None:
            result['reason'] = 'no public key available'
            self._verification = result
            return result
        if self.subject is None:
            result['reason'] = 'no subject bytes available'
            self._verification = result
            return result

        keyids = {self.key.fingerprint.keyid} | set(self.key.subkeys)
        if self.signer and self.signer not in keyids:
            result.update(cryptographically_valid=False,
                          status=SignoffStatus.INVALID,
                          reason='signer {0} does not match supplied key'.format(self.signer))
            self._verification = result
            return result

        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter('always')
            try:
                verification = self.key.verify(self.subject, self.signature)
            except Exception as ex:
                result.update(cryptographically_valid=False,
                              status=SignoffStatus.INVALID,
                              reason=str(ex))
                self._verification = result
                return result

        result['warnings'] = [str(item.message) for item in caught]
        subjects = list(getattr(verification, '_subjects', []))
        if not subjects:
            result.update(cryptographically_valid=False,
                          status=SignoffStatus.INVALID,
                          reason='signature did not verify')
            self._verification = result
            return result

        combined = 0
        for sigsub in subjects:
            combined |= int(sigsub.issues or 0)
        result['issues'] = _issue_names(combined)

        if combined & _FATAL_ISSUES:
            result.update(cryptographically_valid=False,
                          status=SignoffStatus.INVALID,
                          reason='signature issues: ' + ', '.join(result['issues']))
        else:
            result.update(cryptographically_valid=True,
                          status=SignoffStatus.SATISFIED,
                          reason=None)

        self._verification = result
        return result

    def clone(self, covers=_UNSET, clauses=_UNSET, label=None):
        clone = SignatureMaterial(self.signature,
                                  key=self.key,
                                  subject=self.subject,
                                  purpose=self.purpose,
                                  covers=self.covers if covers is _UNSET else covers,
                                  clauses=self.clauses if clauses is _UNSET else clauses,
                                  label=label or self.id,
                                  source=self.source,
                                  metadata=self.metadata,
                                  signature_path=self.signature_path,
                                  key_path=self.key_path,
                                  subject_path=self.subject_path)
        clone.clauses = self.clauses if clauses is _UNSET else _as_optional_tuple(clauses)
        return clone

    @classmethod
    def load_signature(cls, value):
        if isinstance(value, PGPSignature):
            return value
        if isinstance(value, (bytes, bytearray)):
            return PGPSignature.from_blob(bytes(value))
        if isinstance(value, str) and ('BEGIN PGP SIGNATURE' in value or '\n' in value):
            return PGPSignature.from_blob(value.encode('latin-1'))
        return PGPSignature.from_file(value)

    @classmethod
    def load_key(cls, value):
        if isinstance(value, PGPKey):
            return value.pubkey if not value.is_public else value
        if isinstance(value, (bytes, bytearray)):
            parsed = PGPKey.from_blob(bytes(value))
        elif isinstance(value, str) and ('BEGIN PGP' in value or '\n' in value):
            parsed = PGPKey.from_blob(value.encode('latin-1'))
        else:
            parsed = PGPKey.from_file(value)
        key = parsed[0] if isinstance(parsed, tuple) else parsed
        return key.pubkey if not key.is_public else key

    @classmethod
    def find_key(cls, signature, keys):
        for candidate in keys or ():
            try:
                key = cls.load_key(candidate)
            except Exception:
                continue
            keyids = {key.fingerprint.keyid} | set(key.subkeys)
            if signature.signer in keyids or (signature.signer_fingerprint and
                                              signature.signer_fingerprint == str(key.fingerprint)):
                return key
        return None

    @classmethod
    def discover_key(cls, signature_path, signature):
        directory = os.path.dirname(os.path.abspath(signature_path))
        candidates = []
        try:
            for name in sorted(os.listdir(directory)):
                if not name.lower().endswith(('.asc', '.gpg', '.pgp')):
                    continue
                if 'sig' in name.lower() or 'signature' in name.lower():
                    continue
                candidates.append(os.path.join(directory, name))
        except OSError:
            return None
        return cls.find_key(signature, candidates)

    @classmethod
    def load_sidecar(cls, signature_path):
        if not signature_path or not isinstance(signature_path, str):
            return {}
        stem = signature_path
        for suffix in ('.asc', '.sig', '.gpg', '.pgp'):
            if stem.lower().endswith(suffix):
                stem = stem[:-len(suffix)]
        candidates = [signature_path + '.json', stem + '.sig.json']
        for candidate in candidates:
            if os.path.isfile(candidate):
                try:
                    with open(candidate, 'r', encoding='utf-8') as file:
                        value = json.load(file)
                    if isinstance(value, dict):
                        return value
                except (OSError, ValueError):
                    pass
        return {}

    @classmethod
    def from_files(cls, subject_path, signature_path, key_path=None, key=None,
                   keyring=None, purpose=None, covers=None, clauses=None,
                   metadata=None, subject=None, label=None):
        """Parse a detached signature and its subject without executing either."""
        if subject is None:
            subject = _read_bytes(subject_path)
        signature = cls.load_signature(signature_path)
        if key is None and key_path is not None:
            key = cls.load_key(key_path)
        if key is None and keyring:
            key = cls.find_key(signature, keyring)
        if key is None and signature_path:
            key = cls.discover_key(signature_path, signature)

        merged = cls.load_sidecar(signature_path)
        merged.update(metadata or {})
        return cls(signature,
                   key=key,
                   subject=subject,
                   purpose=purpose,
                   covers=covers,
                   clauses=clauses,
                   label=label or merged.get('id') or merged.get('label'),
                   source=signature_path,
                   metadata=merged,
                   signature_path=signature_path,
                   key_path=key_path if key_path is not None else merged.get('key'),
                   subject_path=subject_path)

    @classmethod
    def from_blobs(cls, subject, signature, key=None, purpose=None, covers=None,
                   clauses=None, metadata=None, label=None):
        """Parse signature material already held in memory."""
        return cls(cls.load_signature(signature),
                   key=cls.load_key(key) if key is not None else None,
                   subject=subject,
                   purpose=purpose,
                   covers=covers,
                   clauses=clauses,
                   label=label,
                   metadata=metadata)

    def to_dict(self):
        verification = self.verify()
        return {'id': self.id,
                'purpose': self.purpose,
                'covers': sorted(self.covers),
                'clauses': None if self.clauses is None else list(self.clauses),
                'signer': self.signer,
                'signer_fingerprint': self.signer_fingerprint,
                'signature_type': self.signature_type,
                'hash_algorithm': self.hash_algorithm,
                'created': self.created,
                'subject_digest': self.subject_digest,
                'verified': verification['cryptographically_valid'],
                'issues': list(verification['issues']),
                'source': self.source}


class ClauseReceipt(object):
    """Evaluation result for one required clause of an artifact."""

    def __init__(self, name, status, policies=None, materials=None, reason=None):
        self.name = str(name)
        self.status = status
        self.policies = list(policies or ())
        self.materials = list(materials or ())
        self.reason = reason

    def to_dict(self):
        result = {'name': self.name,
                  'status': self.status.value if isinstance(self.status, SignoffStatus) else str(self.status),
                  'policies': list(self.policies),
                  'materials': list(self.materials)}
        if self.reason:
            result['reason'] = self.reason
        return result


class MissingSignoff(object):
    """A purpose that is still required for an artifact."""

    def __init__(self, purpose, policy=None, clauses=None, artifact_id=None, reason=None):
        self.purpose = str(purpose)
        self.policy = policy
        self.clauses = _as_tuple(clauses)
        self.artifact_id = artifact_id
        self.reason = reason

    @property
    def label(self):
        if self.policy:
            return '{0} ({1})'.format(self.purpose, self.policy)
        return self.purpose

    def to_dict(self):
        result = {'purpose': self.purpose,
                  'policy': self.policy,
                  'clauses': list(self.clauses),
                  'artifact': self.artifact_id,
                  'label': self.label}
        if self.reason:
            result['reason'] = self.reason
        return result


class ArtifactReceipt(object):
    """Evaluation result for one release sub-component."""

    def __init__(self, artifact, status, clauses, missing_signoffs=None,
                 reason=None, matched_materials=None):
        self.artifact = artifact
        self.status = status
        self.clauses = list(clauses or ())
        self.missing_signoffs = list(missing_signoffs or ())
        self.reason = reason
        self.matched_materials = list(matched_materials or ())

    @property
    def missing_purposes(self):
        result = []
        for item in self.missing_signoffs:
            if item.purpose not in result:
                result.append(item.purpose)
        return result

    def to_dict(self):
        result = {'id': self.artifact.id,
                  'role': self.artifact.role,
                  'status': self.status.value if isinstance(self.status, SignoffStatus) else str(self.status),
                  'clauses': [clause.to_dict() for clause in self.clauses],
                  'missing_signoffs': [item.to_dict() for item in self.missing_signoffs],
                  'missing_purposes': self.missing_purposes,
                  'satisfied_by': list(self.matched_materials)}
        if self.reason:
            result['reason'] = self.reason
        return result


class MaterialReceipt(object):
    """Evaluation result for one parsed signature material."""

    def __init__(self, material, status, policies=None, clauses=None, reason=None,
                 verification=None):
        self.material = material
        self.status = status
        self.policies = list(policies or ())
        self.clauses = list(clauses or ())
        self.reason = reason
        self.verification = verification or {}

    def to_dict(self):
        result = {'id': self.material.id,
                  'status': self.status.value if isinstance(self.status, SignoffStatus) else str(self.status),
                  'purpose': self.material.purpose,
                  'covers': sorted(self.material.covers),
                  'signer': self.material.signer,
                  'issuer_fingerprint': self.material.signer_fingerprint,
                  'signature_type': self.material.signature_type,
                  'created': self.material.created,
                  'policies': list(self.policies),
                  'clauses': list(self.clauses),
                  'issues': list(self.verification.get('issues', ())),
                  'warnings': list(self.verification.get('warnings', ())),
                  'source': self.material.source}
        if self.reason:
            result['reason'] = self.reason
        return result


class Receipt(object):
    """The sign-off result for a release package."""

    def __init__(self, package_name, status, artifacts, materials, unattributed=None,
                 manifest_digest=None, metadata=None):
        self.package_name = package_name
        self.status = status
        self.artifacts = list(artifacts or ())
        self.materials = list(materials or ())
        self.unattributed = list(unattributed or ())
        self.manifest_digest = manifest_digest
        self.metadata = dict(metadata or {})

    def __bool__(self):
        return self.status == SignoffStatus.SATISFIED

    __nonzero__ = __bool__

    @property
    def accepted(self):
        """``True`` only when every required clause is satisfied."""
        return bool(self)

    @property
    def missing_signoffs(self):
        result = []
        for artifact in self.artifacts:
            result.extend(artifact.missing_signoffs)
        return result

    @property
    def pending_materials(self):
        return [material for material in self.materials
                if material.status in (SignoffStatus.PENDING, SignoffStatus.STALE)]

    def to_dict(self):
        return {'schema_version': 1,
                'package': self.package_name,
                'status': self.status.value if isinstance(self.status, SignoffStatus) else str(self.status),
                'manifest_digest': self.manifest_digest,
                'artifacts': [artifact.to_dict() for artifact in self.artifacts],
                'missing_signoffs': [item.to_dict() for item in self.missing_signoffs],
                'materials': [material.to_dict() for material in self.materials],
                'unattributed_materials': [material.to_dict() for material in self.unattributed],
                'metadata': dict(self.metadata)}

    def to_json(self, indent=2):
        return json.dumps(self.to_dict(), indent=indent, sort_keys=True, ensure_ascii=False)

    def rows(self, lang='zh'):
        """Yield UI-ready rows; useful for a table or a web front end."""
        for artifact in self.artifacts:
            if artifact.missing_signoffs:
                missing = '; '.join(item.label for item in artifact.missing_signoffs)
            else:
                missing = '-'
            yield {'artifact': artifact.artifact.id,
                   'role': artifact.artifact.role,
                   'status': artifact.status.value,
                   'status_label': _status_label(artifact.status, lang),
                   'missing_signoffs': missing,
                   'missing_purposes': list(artifact.missing_purposes),
                   'reason': artifact.reason or ''}

    def render_text(self, lang='zh'):
        if lang == 'zh':
            headers = ('子件', '角色', '状态', '还欠的签署', '说明')
            package_label = '发布包'
            unattributed_label = '无对应政策/失效材料'
        else:
            headers = ('Artifact', 'Role', 'Status', 'Missing sign-offs', 'Detail')
            package_label = 'Release'
            unattributed_label = 'Unattributed/stale material'

        lines = ['{0}: {1}  [{2}]'.format(package_label, self.package_name,
                                          _status_label(self.status, lang)),
                 '']
        widths = [28, 12, 18, 36, 36]
        lines.append('  '.join(header.ljust(width) for header, width in zip(headers, widths)).rstrip())
        lines.append('  '.join('-' * width for width in widths))

        for row in self.rows(lang):
            detail = row.get('reason') or '-'
            lines.append('  '.join((str(row['artifact']).ljust(widths[0]),
                                    str(row['role']).ljust(widths[1]),
                                    str(row['status_label']).ljust(widths[2]),
                                    str(row['missing_signoffs']).ljust(widths[3]),
                                    str(detail).ljust(widths[4]))).rstrip())
            for clause in next(item for item in self.artifacts if item.artifact.id == row['artifact']).clauses:
                if clause.status != SignoffStatus.SATISFIED:
                    lines.append('    - {0}: {1}{2}'.format(
                        clause.name,
                        _status_label(clause.status, lang),
                        (' / ' + clause.reason) if clause.reason else ''))

        if self.unattributed:
            lines.append('')
            lines.append('{0}:'.format(unattributed_label))
            for material in self.unattributed:
                lines.append('  - {0}  purpose={1!r}  {2}'.format(
                    material.material.id, material.material.purpose, material.reason or
                    _status_label(material.status, lang)))
        return '\n'.join(lines)

    def render_html(self, lang='zh'):
        if lang == 'zh':
            headers = ('子件', '角色', '状态', '还欠的签署')
            package_label = '发布包'
        else:
            headers = ('Artifact', 'Role', 'Status', 'Missing sign-offs')
            package_label = 'Release'

        def esc(value):
            return (str(value).replace('&', '&amp;').replace('<', '&lt;')
                    .replace('>', '&gt;').replace('"', '&quot;'))

        rows = []
        for row in self.rows(lang):
            rows.append('<tr><td>{0}</td><td>{1}</td><td class="status {2}">{3}</td>'
                        '<td>{4}</td></tr>'.format(esc(row['artifact']), esc(row['role']),
                                                   esc(row['status']), esc(row['status_label']),
                                                   esc(row['missing_signoffs'])))
        return ('<!doctype html><html><head><meta charset="utf-8"><title>{0}: {1}</title>'
                '<style>body{{font-family:sans-serif;margin:2rem}}table{{border-collapse:collapse}}'
                'th,td{{border:1px solid #ccc;padding:.4rem .6rem;text-align:left}}'
                '.status.satisfied{{color:#176b2c}}.status.missing{{color:#a1271b}}'
                '.status.partial,.status.invalid{{color:#a1271b}}'
                '.status.pending_confirmation,.status.stale{{color:#8a5a00}}</style></head>'
                '<body><h1>{0}: {1} <small>[{2}]</small></h1><table><thead><tr>{3}</tr></thead>'
                '<tbody>{4}</tbody></table></body></html>').format(
                    esc(package_label), esc(self.package_name), esc(_status_label(self.status, lang)),
                    ''.join('<th>{0}</th>'.format(esc(header)) for header in headers),
                    ''.join(rows))


class ReleasePackage(object):
    """Artifacts, approval policies, and detached signature material."""

    def __init__(self, name, artifacts=None, policies=None, materials=None,
                 manifest_bytes=None, metadata=None):
        self.name = str(name)
        self.artifacts = list(artifacts or ())
        self.policies = list(policies or ())
        self.materials = list(materials or ())
        self._manifest_bytes = bytes(manifest_bytes) if manifest_bytes is not None else None
        self.metadata = dict(metadata or {})

    def __repr__(self):
        return '<ReleasePackage {0!r} artifacts={1} materials={2}>'.format(
            self.name, len(self.artifacts), len(self.materials))

    def artifact(self, artifact_id):
        for artifact in self.artifacts:
            if artifact.id == artifact_id:
                return artifact
        raise KeyError(artifact_id)

    def canonical_manifest_bytes(self):
        value = {'name': self.name,
                 'artifacts': [artifact.to_dict() for artifact in self.artifacts],
                 'policies': [policy.to_dict() for policy in self.policies]}
        return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode('utf-8')

    @property
    def manifest_bytes(self):
        return self._manifest_bytes if self._manifest_bytes is not None else self.canonical_manifest_bytes()

    @property
    def manifest_digest(self):
        return _sha256(self.manifest_bytes)

    def _material_covers_artifact(self, material, artifact):
        for selector in material.covers:
            if _match_selector(selector, artifact):
                return True
        return False

    def _material_staleness(self, material):
        if material.subject_digest is None:
            return None
        if '*' in material.covers:
            if material.subject_digest != self.manifest_digest:
                return 'signed manifest is not the current package manifest'
            return None

        matched = [artifact for artifact in self.artifacts
                   if self._material_covers_artifact(material, artifact)]
        if not matched:
            return 'signature covers no artifact in this package'

        known = [artifact for artifact in matched if artifact.digest]
        if known and all(_digest_matches(artifact.digest, material.subject_digest) is False
                         for artifact in known):
            return 'signed bytes do not match the artifact digest'
        return None

    def _required_clauses(self, artifact):
        if artifact.clauses:
            return list(artifact.clauses)
        clauses = []
        for policy in self.policies:
            if not policy.required or not policy.matches(artifact):
                continue
            values = policy.clauses if policy.clauses is not None else ('approval',)
            for clause in values:
                if clause not in clauses:
                    clauses.append(clause)
        return clauses

    def evaluate(self):
        """Recompute the receipt from current artifacts, policies, and material."""
        material_receipts = []
        material_receipts_by_material = {}
        unattributed = []

        for material in self.materials:
            verification = material.verify()
            status = verification['status']
            policies = []
            used_clauses = []
            reason = verification.get('reason')

            if status == SignoffStatus.INVALID:
                receipt = MaterialReceipt(material, SignoffStatus.INVALID, reason=reason,
                                          verification=verification)
                material_receipts.append(receipt)
                material_receipts_by_material[id(material)] = receipt
                continue

            stale_reason = self._material_staleness(material)
            if stale_reason:
                receipt = MaterialReceipt(material, SignoffStatus.STALE, reason=stale_reason,
                                          verification=verification)
                material_receipts.append(receipt)
                material_receipts_by_material[id(material)] = receipt
                unattributed.append(receipt)
                continue

            if not material.purpose:
                receipt = MaterialReceipt(material, SignoffStatus.PENDING,
                                          reason='no approval purpose declared',
                                          verification=verification)
                material_receipts.append(receipt)
                material_receipts_by_material[id(material)] = receipt
                unattributed.append(receipt)
                continue

            covered = [artifact for artifact in self.artifacts
                       if self._material_covers_artifact(material, artifact)]
            for policy in self.policies:
                if not policy.required or policy.purpose != material.purpose:
                    continue
                if not policy.allows_signer(material):
                    continue
                if not any(policy.matches(artifact) for artifact in covered):
                    continue
                policies.append(policy.name)
                for artifact in covered:
                    if not policy.matches(artifact):
                        continue
                    for clause in self._required_clauses(artifact):
                        if policy.covers_clause(clause) and material.covers_clause(clause) and clause not in used_clauses:
                            used_clauses.append(clause)

            if not policies:
                receipt = MaterialReceipt(material, SignoffStatus.PENDING,
                                          reason='no matching approval policy',
                                          verification=verification)
                material_receipts.append(receipt)
                material_receipts_by_material[id(material)] = receipt
                unattributed.append(receipt)
                continue

            if not used_clauses:
                receipt = MaterialReceipt(material, SignoffStatus.PENDING, policies=policies,
                                          reason='policy matches but no required clause is covered',
                                          verification=verification)
                material_receipts.append(receipt)
                material_receipts_by_material[id(material)] = receipt
                unattributed.append(receipt)
                continue

            receipt = MaterialReceipt(material, SignoffStatus.SATISFIED, policies=policies,
                                      clauses=used_clauses, verification=verification)
            material_receipts.append(receipt)
            material_receipts_by_material[id(material)] = receipt

        artifact_receipts = []
        for artifact in self.artifacts:
            artifact_receipts.append(self._evaluate_artifact(artifact, material_receipts_by_material))

        statuses = [receipt.status for receipt in artifact_receipts]
        material_statuses = [receipt.status for receipt in material_receipts]

        if any(status == SignoffStatus.INVALID for status in statuses):
            overall = SignoffStatus.INVALID
        elif any(status in (SignoffStatus.MISSING, SignoffStatus.PARTIAL) for status in statuses):
            overall = SignoffStatus.MISSING
        elif any(status == SignoffStatus.PENDING for status in statuses):
            overall = SignoffStatus.PENDING
        elif any(status == SignoffStatus.INVALID for status in material_statuses):
            overall = SignoffStatus.INVALID
        elif any(status in (SignoffStatus.PENDING, SignoffStatus.STALE) for status in material_statuses):
            overall = SignoffStatus.PENDING
        elif statuses and all(status == SignoffStatus.SATISFIED for status in statuses):
            overall = SignoffStatus.SATISFIED
        else:
            overall = SignoffStatus.PENDING

        return Receipt(self.name, overall, artifact_receipts, material_receipts,
                       unattributed=unattributed, manifest_digest=self.manifest_digest,
                       metadata=self.metadata)

    def receipt(self):
        """Alias for :meth:`evaluate`."""
        return self.evaluate()

    def _evaluate_artifact(self, artifact, material_receipts_by_material):
        required = self._required_clauses(artifact)
        if not required:
            return ArtifactReceipt(artifact, SignoffStatus.PENDING,
                                   reason='no applicable approval policy')

        clause_receipts = []
        missing_by_key = {}
        matched_materials = []

        for clause in required:
            policies = [policy for policy in self.policies
                        if policy.required and policy.matches(artifact) and policy.covers_clause(clause)]
            if not policies:
                clause_receipts.append(ClauseReceipt(clause, SignoffStatus.PENDING,
                                                    reason='no applicable approval policy'))
                continue

            usable = []
            invalid_present = False
            for material in self.materials:
                receipt = material_receipts_by_material.get(id(material))
                if receipt is None:
                    continue
                if receipt.status == SignoffStatus.INVALID and any(
                        policy.purpose == material.purpose and policy.allows_signer(material)
                        for policy in policies) and \
                        self._material_covers_artifact(material, artifact) and \
                        material.covers_clause(clause):
                    invalid_present = True
                if receipt.status != SignoffStatus.SATISFIED:
                    continue
                if not self._material_covers_artifact(material, artifact):
                    continue
                if not material.covers_clause(clause):
                    continue
                for policy in policies:
                    if policy.purpose == material.purpose and policy.name in receipt.policies:
                        usable.append((policy, material))

            if usable:
                names = []
                ids = []
                for policy, material in usable:
                    if policy.name not in names:
                        names.append(policy.name)
                    if material.id not in ids:
                        ids.append(material.id)
                    if material.id not in matched_materials:
                        matched_materials.append(material.id)
                clause_receipts.append(ClauseReceipt(clause, SignoffStatus.SATISFIED,
                                                    policies=names, materials=ids))
            elif invalid_present:
                clause_receipts.append(ClauseReceipt(clause, SignoffStatus.INVALID,
                                                    policies=[policy.name for policy in policies],
                                                    reason='matching signature material is invalid'))
            else:
                clause_receipts.append(ClauseReceipt(clause, SignoffStatus.MISSING,
                                                    policies=[policy.name for policy in policies],
                                                    reason='required signature is absent'))
                for policy in policies:
                    key = (policy.purpose, policy.name)
                    if key not in missing_by_key:
                        missing_by_key[key] = MissingSignoff(policy.purpose, policy.name,
                                                             artifact_id=artifact.id)
                    if clause not in missing_by_key[key].clauses:
                        missing_by_key[key].clauses += (clause,)

        statuses = [clause.status for clause in clause_receipts]
        if SignoffStatus.PENDING in statuses:
            status = SignoffStatus.PENDING
            reason = 'some clauses have no applicable approval policy'
        elif SignoffStatus.INVALID in statuses:
            status = SignoffStatus.INVALID
            reason = 'a required signature is invalid'
        elif SignoffStatus.MISSING in statuses:
            status = SignoffStatus.PARTIAL if SignoffStatus.SATISFIED in statuses else SignoffStatus.MISSING
            reason = 'one or more required signatures are absent'
        else:
            status = SignoffStatus.SATISFIED
            reason = None

        return ArtifactReceipt(artifact, status, clause_receipts,
                               missing_signoffs=list(missing_by_key.values()),
                               reason=reason,
                               matched_materials=matched_materials)

    def split(self, artifact_ids, name=None):
        """Return a sub-package and re-evaluate signatures against the new manifest."""
        keep = [str(value) for value in artifact_ids]
        selected = []
        for artifact_id in keep:
            selected.append(self.artifact(artifact_id))
        materials = []
        for material in self.materials:
            if not material.covers:
                materials.append(material.clone(label=self._unique_label(material.id, materials)))
            elif '*' in material.covers:
                materials.append(material.clone(label=self._unique_label(material.id, materials)))
            else:
                kept_covers = set()
                for selector in material.covers:
                    for artifact in selected:
                        if _match_selector(selector, artifact):
                            kept_covers.add(artifact.id)
                if kept_covers:
                    materials.append(material.clone(covers=kept_covers,
                                                    label=self._unique_label(material.id, materials)))

        if name is None:
            name = '{0}[{1}]'.format(self.name, ','.join(keep))
        metadata = dict(self.metadata)
        metadata['derived_from'] = self.name
        metadata['operation'] = 'split'
        return ReleasePackage(name, artifacts=selected, policies=list(self.policies),
                              materials=materials, manifest_bytes=None, metadata=metadata)

    def merge(self, *others, **kwargs):
        """Merge packages, then recompute all clauses against the merged manifest."""
        name = kwargs.pop('name', None)
        if kwargs:
            raise TypeError('unexpected keyword arguments: {0}'.format(','.join(kwargs)))
        packages = (self,) + tuple(others)

        artifacts = []
        by_id = {}
        for package in packages:
            for artifact in package.artifacts:
                existing = by_id.get(artifact.id)
                if existing is None:
                    by_id[artifact.id] = artifact
                    artifacts.append(artifact)
                elif existing.to_dict() != artifact.to_dict():
                    raise ValueError('conflicting definition for artifact {0!r}'.format(artifact.id))

        policies = []
        by_policy_name = {}
        for package in packages:
            for policy in package.policies:
                existing = by_policy_name.get(policy.name)
                if existing is None:
                    by_policy_name[policy.name] = policy
                    policies.append(policy)
                elif existing.to_dict() != policy.to_dict():
                    raise ValueError('conflicting definition for policy {0!r}'.format(policy.name))

        materials = []
        for package in packages:
            for material in package.materials:
                materials.append(material.clone(label=self._unique_label(material.id, materials)))

        if name is None:
            name = '+'.join(package.name for package in packages)
        metadata = dict(self.metadata)
        metadata['derived_from'] = [package.name for package in packages]
        metadata['operation'] = 'merge'
        return ReleasePackage(name, artifacts=artifacts, policies=policies,
                              materials=materials, manifest_bytes=None, metadata=metadata)

    @staticmethod
    def _unique_label(label, existing):
        used = {material.id for material in existing}
        if label not in used:
            return label
        index = 2
        while '{0}#{1}'.format(label, index) in used:
            index += 1
        return '{0}#{1}'.format(label, index)

    @classmethod
    def from_dict(cls, value, base_dir=None, keyring=None):
        """Build a package from a manifest dictionary."""
        base_dir = os.path.abspath(base_dir or os.getcwd())
        artifacts = [Artifact.from_dict(item) for item in value.get('artifacts', ())]
        policies = [ApprovalPolicy.from_dict(item) for item in
                    (value.get('policies') or value.get('approval_policies') or ())]
        by_id = {artifact.id: artifact for artifact in artifacts}
        by_path = {artifact.path: artifact for artifact in artifacts if artifact.path}

        package_name = value.get('name') or value.get('package') or 'release'
        canonical_manifest = cls(package_name, artifacts=artifacts, policies=policies).canonical_manifest_bytes()
        declarations_path = value.get('declarations') or value.get('manifest_subject')
        if declarations_path:
            declarations_path = os.path.join(base_dir, declarations_path)
            manifest_subject = _read_bytes(declarations_path)
        else:
            declarations_path = None
            manifest_subject = canonical_manifest

        package_manifest_bytes = value.get('_manifest_bytes')
        if value.get('declarations_b64'):
            package_manifest_bytes = base64.b64decode(value['declarations_b64'].encode('ascii'))
        elif declarations_path and package_manifest_bytes is None:
            package_manifest_bytes = manifest_subject

        materials = []
        for index, entry in enumerate(value.get('signatures') or value.get('approvals') or ()):
            if not isinstance(entry, dict):
                continue
            subject_ref = entry.get('subject', 'manifest')
            subject_path = entry.get('subject_path')
            default_covers = set()

            if subject_ref in (None, 'manifest', 'package', '*'):
                embedded = entry.get('signed_declarations')
                candidate = entry.get('subject_path')
                if candidate and not os.path.isabs(candidate):
                    candidate = os.path.join(base_dir, candidate)
                if embedded:
                    subject = base64.b64decode(embedded.encode('ascii'))
                elif candidate and os.path.isfile(candidate) and \
                        os.path.abspath(candidate) != os.path.abspath(value.get('_manifest_path') or ''):
                    subject = _read_bytes(candidate)
                else:
                    subject = manifest_subject
                subject_path = declarations_path or value.get('_manifest_path')
                default_covers = {'*'}
            else:
                artifact = by_id.get(subject_ref) or by_path.get(subject_ref)
                if artifact is None:
                    for candidate in artifacts:
                        if candidate.path and subject_ref in (candidate.path, os.path.basename(candidate.path)):
                            artifact = candidate
                            break
                if subject_path is None:
                    if artifact is not None and artifact.path:
                        subject_path = os.path.join(base_dir, artifact.path)
                    elif isinstance(subject_ref, str) and os.path.isfile(os.path.join(base_dir, subject_ref)):
                        subject_path = os.path.join(base_dir, subject_ref)
                if subject_path and not os.path.isabs(subject_path):
                    subject_path = os.path.join(base_dir, subject_path)
                embedded_subject = entry.get('subject_b64')
                if embedded_subject:
                    subject = base64.b64decode(embedded_subject.encode('ascii'))
                else:
                    subject = _read_bytes(subject_path) if subject_path and os.path.isfile(subject_path) else None
                if artifact is not None:
                    default_covers = {artifact.id}

            signature_ref = entry.get('signature') or entry.get('path') or entry.get('file')
            if signature_ref is None:
                raise ValueError('signature material entry {0} has no signature reference'.format(index))
            signature_path = signature_ref
            if isinstance(signature_ref, str) and not ('BEGIN PGP SIGNATURE' in signature_ref or '\n' in signature_ref):
                signature_path = os.path.join(base_dir, signature_ref)
            key_ref = entry.get('key') or entry.get('public_key')
            key_path = key_ref
            if isinstance(key_ref, str) and not ('BEGIN PGP' in key_ref or '\n' in key_ref):
                key_path = os.path.join(base_dir, key_ref)

            covers = entry.get('covers') or entry.get('artifacts') or default_covers
            signature = SignatureMaterial.load_signature(signature_path)
            key = None
            if key_path is not None:
                try:
                    key = SignatureMaterial.load_key(key_path)
                except Exception:
                    key = None
            if key is None:
                key = SignatureMaterial.find_key(signature, keyring or ())

            metadata = dict(entry.get('metadata') or {})
            signature_file = (signature_path if isinstance(signature_path, str) and
                              os.path.isfile(signature_path) else None)
            key_file = (key_path if isinstance(key_path, str) and
                        os.path.isfile(key_path) else None)
            sidecar = SignatureMaterial.load_sidecar(signature_file) if signature_file else {}
            sidecar.update(metadata)
            materials.append(SignatureMaterial(
                signature,
                key=key,
                subject=subject,
                purpose=entry.get('purpose') or entry.get('approval') or entry.get('use'),
                covers=covers,
                clauses=entry.get('clauses'),
                label=entry.get('id') or entry.get('label') or 'material-{0:02d}'.format(index + 1),
                source=signature_file or 'inline',
                metadata=sidecar,
                signature_path=signature_file,
                key_path=key_file,
                subject_path=subject_path))

        package = cls(package_name, artifacts=artifacts, policies=policies, materials=materials,
                      manifest_bytes=package_manifest_bytes, metadata=value.get('metadata'))
        return package

    @classmethod
    def from_manifest(cls, path, keyring=None, auto_discover_keys=True):
        """Load a JSON manifest plus all detached signature material it names."""
        path = os.path.abspath(path)
        raw = _read_bytes(path)
        value = json.loads(raw.decode('utf-8'))
        if not isinstance(value, dict):
            raise ValueError('manifest must contain a JSON object')
        value = dict(value)
        value['_manifest_path'] = path

        base_dir = os.path.dirname(path)
        if keyring is None and auto_discover_keys:
            keyring = cls.discover_keys(base_dir)
        return cls.from_dict(value, base_dir=base_dir, keyring=keyring)

    @staticmethod
    def discover_keys(directory):
        keys = []
        try:
            names = sorted(os.listdir(directory))
        except OSError:
            return keys
        for name in names:
            lower = name.lower()
            if not lower.endswith(('.asc', '.gpg', '.pgp')):
                continue
            if 'sig' in lower or 'signature' in lower:
                continue
            try:
                keys.append(SignatureMaterial.load_key(os.path.join(directory, name)))
            except Exception:
                continue
        return keys

    def to_manifest_dict(self, relative_to=None):
        def external(path):
            if path and relative_to and os.path.isabs(path):
                return os.path.relpath(path, relative_to)
            return path

        signatures = []
        for material in self.materials:
            entry = {'id': material.id,
                     'covers': sorted(material.covers),
                     'purpose': material.purpose}
            if material.clauses is not None:
                entry['clauses'] = list(material.clauses)
            if material.signature_path:
                entry['signature'] = external(material.signature_path)
            else:
                entry['signature'] = str(material.signature)
            if material.key_path:
                entry['key'] = external(material.key_path)
            elif material.key is not None:
                entry['key'] = str(material.key)
            if '*' in material.covers:
                entry['subject'] = 'manifest'
                if material.subject is not None:
                    entry['signed_declarations'] = base64.b64encode(material.subject).decode('ascii')
            elif material.subject_path:
                entry['subject_path'] = external(material.subject_path)
            elif material.subject is not None:
                entry['subject_b64'] = base64.b64encode(material.subject).decode('ascii')
            if material.subject_digest:
                entry['subject_sha256'] = material.subject_digest
            signatures.append(entry)
        result = {'name': self.name,
                  'artifacts': [artifact.to_dict() for artifact in self.artifacts],
                  'policies': [policy.to_dict() for policy in self.policies],
                  'signatures': signatures}
        if self._manifest_bytes is not None:
            result['declarations_b64'] = base64.b64encode(self._manifest_bytes).decode('ascii')
        return result

    def to_manifest_json(self, indent=2, relative_to=None):
        return json.dumps(self.to_manifest_dict(relative_to=relative_to), indent=indent,
                          sort_keys=True, ensure_ascii=False)

    def write_manifest(self, path, indent=2):
        with open(path, 'w', encoding='utf-8') as file:
            file.write(self.to_manifest_json(indent=indent,
                                             relative_to=os.path.dirname(os.path.abspath(path))))
            file.write('\n')
        return path


def load_signature_material(subject_path, signature_path, **kwargs):
    """Convenience wrapper around :meth:`SignatureMaterial.from_files`."""
    return SignatureMaterial.from_files(subject_path, signature_path, **kwargs)


def load_release_package(path, **kwargs):
    """Convenience wrapper around :meth:`ReleasePackage.from_manifest`."""
    return ReleasePackage.from_manifest(path, **kwargs)


def evaluate_release(package, base_dir=None, **kwargs):
    """Evaluate a package, a manifest dictionary, or a manifest path."""
    if isinstance(package, ReleasePackage):
        return package.evaluate()
    if isinstance(package, dict):
        return ReleasePackage.from_dict(package, base_dir=base_dir,
                                        keyring=kwargs.get('keyring')).evaluate()
    return ReleasePackage.from_manifest(package, **kwargs).evaluate()


def split_release(package, artifact_ids, name=None):
    """Split a package (or manifest path) and return the new package."""
    if not isinstance(package, ReleasePackage):
        package = ReleasePackage.from_manifest(package)
    return package.split(artifact_ids, name=name)


def merge_releases(*packages, **kwargs):
    """Merge packages or manifest paths and return the merged package."""
    name = kwargs.pop('name', None)
    if kwargs:
        raise TypeError('unexpected keyword arguments: {0}'.format(','.join(kwargs)))
    resolved = [package if isinstance(package, ReleasePackage)
                else ReleasePackage.from_manifest(package) for package in packages]
    if not resolved:
        raise ValueError('at least one package is required')
    return resolved[0].merge(*resolved[1:], name=name)


def render_receipt(receipt, format='text', lang='zh'):
    """Render a receipt as ``text``, ``json``, or ``html``."""
    if format == 'json':
        return receipt.to_json()
    if format == 'html':
        return receipt.render_html(lang=lang)
    return receipt.render_text(lang=lang)


signoff = evaluate_release
build_receipt = evaluate_release
receipt = evaluate_release
parse_signature_material = load_signature_material
evaluate_manifest = evaluate_release


def main(argv=None):
    """Command line interface: ``python -m pgpy.signoff``."""
    import argparse

    parser = argparse.ArgumentParser(prog='python -m pgpy.signoff',
                                     description='Evaluate release sign-off receipts.')
    subparsers = parser.add_subparsers(dest='command')

    evaluate = subparsers.add_parser('evaluate', help='evaluate a release manifest')
    evaluate.add_argument('manifest')
    evaluate.add_argument('--format', choices=('text', 'json', 'html'), default='text')
    evaluate.add_argument('--lang', choices=('zh', 'en'), default='zh')
    evaluate.add_argument('--strict', action='store_true', help='exit non-zero unless fully satisfied')

    split = subparsers.add_parser('split', help='split a release and recompute its receipt')
    split.add_argument('manifest')
    split.add_argument('--keep', action='append', required=True, help='artifact id to keep')
    split.add_argument('--name')
    split.add_argument('--output')
    split.add_argument('--format', choices=('text', 'json'), default='text')
    split.add_argument('--lang', choices=('zh', 'en'), default='zh')

    merge = subparsers.add_parser('merge', help='merge releases and recompute the receipt')
    merge.add_argument('manifests', nargs='+')
    merge.add_argument('--name')
    merge.add_argument('--output')
    merge.add_argument('--format', choices=('text', 'json'), default='text')
    merge.add_argument('--lang', choices=('zh', 'en'), default='zh')

    args = parser.parse_args(argv)
    if not args.command:
        parser.print_help()
        return 2

    if args.command == 'evaluate':
        receipt = ReleasePackage.from_manifest(args.manifest).evaluate()
        _emit(receipt, args.format, args.lang)
        return 0 if receipt or not args.strict else 1

    if args.command == 'split':
        package = ReleasePackage.from_manifest(args.manifest).split(args.keep, name=args.name)
    else:
        packages = [ReleasePackage.from_manifest(path) for path in args.manifests]
        package = packages[0].merge(*packages[1:], name=args.name)

    receipt = package.evaluate()
    if args.output:
        package.write_manifest(args.output)
    _emit(receipt, args.format, args.lang)
    return 0


def _emit(receipt, output_format, lang):
    import sys

    if output_format == 'json':
        sys.stdout.write(receipt.to_json() + '\n')
    elif output_format == 'html':
        sys.stdout.write(receipt.render_html(lang=lang) + '\n')
    else:
        sys.stdout.write(receipt.render_text(lang=lang) + '\n')


if __name__ == '__main__':  # pragma: no cover
    raise SystemExit(main())
