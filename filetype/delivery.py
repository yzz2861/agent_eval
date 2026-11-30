# -*- coding: utf-8 -*-

"""Offline delivery proofs for :mod:`filetype` detections.

An upload pipeline normally performs two separate steps:

1. inspect the uploaded bytes in memory and detect their format;
2. persist the bytes and hand a read path to a backend worker.

``issue_proof`` bridges those steps.  It records what was inspected (the
detected type and hashes of the inspected header and full input), the
detection-policy revision that was in force, and the content identity that
the persisted object must have.  ``verify_proof`` re-reads the stored object
offline and re-checks all three parts.  A matching type alone is deliberately
insufficient: the content identity and policy revision must match too.

The proof is a plain JSON-compatible mapping, so either side of a handoff can
store it, exchange it, and check it without network access.
"""

from __future__ import absolute_import

import hashlib
import hmac
import json
import os
import sys

from .match import match
from .types import TYPES
from .utils import _NUM_SIGNATURE_BYTES


PROOF_SCHEMA = 'filetype.delivery/1'
POLICY_SCHEMA = 'filetype.delivery-policy/1'
DEFAULT_ALGORITHM = 'sha256'
PROOF_ID_ALGORITHM = 'sha256'

STATUS_VERIFIED = 'verified'
STATUS_INSUFFICIENT = 'insufficient'
STATUS_MALFORMED = 'malformed'
STATUS_TAMPERED = 'tampered'
STATUS_SIGNATURE_INVALID = 'signature_invalid'
STATUS_POLICY_CHANGED = 'policy_changed'
STATUS_TYPE_MISMATCH = 'type_mismatch'
STATUS_CONTENT_REPLACED = 'content_replaced'
STATUS_INPUT_MISMATCH = 'input_mismatch'
STATUS_UNREADABLE = 'unreadable'

_CHUNK_SIZE = 1024 * 1024
_SUPPORTED_SCHEMAS = (PROOF_SCHEMA, 'filetype.delivery-proof/1')


class ProofError(ValueError):
    """Base class for delivery proof errors."""


class InvalidProofError(ProofError):
    """Raised when a proof cannot be decoded or has an unsupported schema."""


class UnsupportedTypeError(ProofError):
    """Raised when a proof is requested for an unrecognized input."""


class ReviewRequiredError(ProofError):
    """Raised when a delivery proof does not authorize continued delivery.

    The verification result is available as ``error.result`` so callers can
    inspect the exact reason and open a re-review workflow.
    """

    def __init__(self, result):
        self.result = result
        message = 'delivery proof rejected: %s' % result.status
        if result.reasons:
            message += ' (%s)' % ', '.join(result.reasons)
        super(ReviewRequiredError, self).__init__(message)


def canonical_json(value):
    """Return a deterministic JSON representation used for hashing."""
    return json.dumps(
        value,
        sort_keys=True,
        separators=(',', ':'),
        ensure_ascii=True,
    )


def _filetype_version():
    try:
        from . import __version__
        return str(__version__)
    except Exception:
        try:
            from . import version
            return str(version)
        except Exception:
            return 'unknown'


def _new_hasher(algorithm):
    try:
        return hashlib.new(algorithm)
    except (TypeError, ValueError):
        raise ProofError('unsupported hash algorithm: %s' % algorithm)


def _check_algorithm(algorithm):
    algorithm = (algorithm or DEFAULT_ALGORITHM).lower()
    _new_hasher(algorithm)
    return algorithm


def _matcher_table(matchers):
    if matchers is None:
        matchers = TYPES
    return list(matchers)


def policy(matchers=None):
    """Describe the currently active detection policy.

    The revision changes whenever the package version, the inspected header
    length, the matcher order, or any matcher's mime/extension changes.  This
    is what makes an old proof fail closed after a policy upgrade.
    """
    matchers = _matcher_table(matchers)
    package_version = _filetype_version()
    digest = hashlib.sha256()
    digest.update(POLICY_SCHEMA.encode('utf-8'))
    digest.update(b'\x00')
    digest.update(package_version.encode('utf-8'))
    digest.update(b'\x00')
    digest.update(str(_NUM_SIGNATURE_BYTES).encode('ascii'))
    digest.update(b'\x00')
    for matcher in matchers:
        entry = '%s.%s|%s|%s' % (
            matcher.__class__.__module__,
            matcher.__class__.__name__,
            matcher.mime,
            matcher.extension,
        )
        digest.update(entry.encode('utf-8'))
        digest.update(b'\x00')

    revision = 'ft1-' + digest.hexdigest()[:32]
    return {
        'name': 'filetype',
        'schema': POLICY_SCHEMA,
        'revision': revision,
        'version': revision,
        'filetype_version': package_version,
        'signature_bytes': _NUM_SIGNATURE_BYTES,
        'matchers': len(matchers),
    }


def policy_revision(matchers=None):
    """Return just the deterministic revision string of the active policy."""
    return policy(matchers)['revision']


def _analyze_bytes(data, algorithm):
    digest = _new_hasher(algorithm)
    digest.update(data)
    head = data[:_NUM_SIGNATURE_BYTES]
    head_digest = _new_hasher(algorithm)
    head_digest.update(head)
    return head, len(data), digest.hexdigest(), head_digest.hexdigest()


def _analyze_stream(stream, algorithm):
    digest = _new_hasher(algorithm)
    head = bytearray()
    size = 0

    while True:
        chunk = stream.read(_CHUNK_SIZE)
        if not chunk:
            break
        if isinstance(chunk, str):
            raise TypeError('file-like input must be opened in binary mode')
        if not isinstance(chunk, (bytes, bytearray, memoryview)):
            raise TypeError('file-like input returned unsupported data')
        chunk = bytes(chunk)
        if len(head) < _NUM_SIGNATURE_BYTES:
            head.extend(chunk[:_NUM_SIGNATURE_BYTES - len(head)])
        digest.update(chunk)
        size += len(chunk)

    head_digest = _new_hasher(algorithm)
    head_digest.update(bytes(head))
    return bytes(head), size, digest.hexdigest(), head_digest.hexdigest()


def _analyze_source(source, algorithm):
    if isinstance(source, (bytes, bytearray, memoryview)):
        return _analyze_bytes(bytes(source), algorithm)

    if isinstance(source, str) or hasattr(source, '__fspath__'):
        with open(source, 'rb') as stream:
            return _analyze_stream(stream, algorithm)

    if hasattr(source, 'read'):
        position = None
        if hasattr(source, 'tell') and hasattr(source, 'seek'):
            try:
                position = source.tell()
                source.seek(0)
            except (IOError, OSError):
                position = None
        try:
            return _analyze_stream(source, algorithm)
        finally:
            if position is not None:
                try:
                    source.seek(position)
                except (IOError, OSError):
                    pass

    raise TypeError('unsupported input type: %s' % type(source).__name__)


def _proof_body(proof):
    return dict(
        (key, value) for key, value in proof.items()
        if key not in ('proof_id', 'signature')
    )


def _canonical_digest(value, algorithm):
    digest = _new_hasher(algorithm)
    digest.update(canonical_json(value).encode('utf-8'))
    return digest.hexdigest()


def _key_bytes(key):
    if isinstance(key, str):
        return key.encode('utf-8')
    if isinstance(key, (bytes, bytearray)):
        return bytes(key)
    raise TypeError('signing key must be str or bytes')


def _sign(body, key):
    payload = canonical_json(body).encode('utf-8')
    value = hmac.new(_key_bytes(key), payload, hashlib.sha256).hexdigest()
    return 'hmac-sha256:' + value


def _finalize(proof, key=None):
    body = _proof_body(proof)
    proof['proof_id'] = '%s:%s' % (
        PROOF_ID_ALGORITHM,
        _canonical_digest(body, PROOF_ID_ALGORITHM),
    )
    if key is not None:
        proof['signature'] = _sign(body, key)
    return proof


def issue_proof(source, policy_revision=None, algorithm=None, key=None,
                metadata=None, supersedes=None, policy_version=None):
    """Create an offline delivery proof from bytes, a path, or a stream.

    ``source`` is normally the in-memory upload buffer.  The resulting proof
    binds the detected type, the inspected header, the full input digest, the
    current policy revision, and the content identity the persisted object
    must have.  Persist the bytes afterwards and give the path to the backend,
    which should call :func:`verify_proof`.

    Set ``key`` to add an HMAC-SHA256 signature when both parties share a
    secret.  ``supersedes`` records the identifier of a proof that was
    invalidated and is being re-reviewed.
    """
    algorithm = _check_algorithm(algorithm)
    head, size, content_digest, head_digest = _analyze_source(source, algorithm)
    kind = match(head)
    if kind is None:
        raise UnsupportedTypeError(
            'cannot issue a delivery proof for an unrecognized format'
        )

    if policy_revision is None:
        policy_revision = policy_version

    policy_info = policy()
    if policy_revision is not None:
        policy_info['revision'] = str(policy_revision)

    if isinstance(supersedes, dict):
        supersedes = supersedes.get('proof_id')

    detected = {
        'mime': kind.mime,
        'extension': kind.extension,
        'matcher': kind.__class__.__name__,
    }
    input_block = {
        'algorithm': algorithm,
        'digest': content_digest,
        'size': size,
        'signature_bytes': _NUM_SIGNATURE_BYTES,
        'signature_digest': head_digest,
        'signature_size': len(head),
    }
    content_block = {
        'algorithm': algorithm,
        'digest': content_digest,
        'size': size,
    }
    detected_input = dict(detected)
    detected_input.update({
        'algorithm': algorithm,
        'digest': content_digest,
        'size': size,
        'signature_bytes': _NUM_SIGNATURE_BYTES,
        'signature_digest': head_digest,
        'signature_size': len(head),
    })

    proof = {
        'schema': PROOF_SCHEMA,
        'policy': policy_info,
        'policy_revision': policy_info['revision'],
        'policy_version': policy_info['revision'],
        'detected': detected,
        'detected_input': detected_input,
        'mime': kind.mime,
        'extension': kind.extension,
        'input': input_block,
        'input_digest': content_digest,
        'input_size': size,
        'content': content_block,
        'content_identity': content_digest,
        'content_digest': content_digest,
        'content_size': size,
    }

    if metadata is not None:
        if not isinstance(metadata, dict):
            raise TypeError('metadata must be a mapping')
        proof['metadata'] = metadata
    if supersedes:
        proof['supersedes'] = str(supersedes)

    return DeliveryProof(_finalize(proof, key))


def _first(mapping, keys, default=None):
    for key in keys:
        if isinstance(mapping, dict) and key in mapping:
            value = mapping[key]
            if value is not None:
                return value
    return default


def _split_digest(value, algorithm=None):
    if isinstance(value, dict):
        algorithm = _first(value, ('algorithm', 'algo'), algorithm)
        value = _first(
            value,
            ('digest', 'value', 'hex', 'sha256', 'sha512', 'hash'),
        )
    if not isinstance(value, str):
        return None, None

    text = value.strip()
    if ':' in text:
        prefix, rest = text.split(':', 1)
        if prefix:
            algorithm = prefix
            text = rest
    algorithm = (algorithm or DEFAULT_ALGORITHM).lower()
    return algorithm, text.lower()


def _as_dict(value):
    if isinstance(value, dict):
        return dict(value)
    if value is None:
        return {}
    return {}


def _coerce_mapping(value):
    if isinstance(value, DeliveryProof):
        return dict(value)
    if isinstance(value, dict):
        return dict(value)
    if isinstance(value, (bytes, bytearray)):
        value = bytes(value).decode('utf-8')
    if isinstance(value, str) or hasattr(value, '__fspath__'):
        if hasattr(value, '__fspath__'):
            value = os.fspath(value)
        text = value.strip()
        if text.startswith('{') or text.startswith('['):
            decoded = json.loads(text)
        elif os.path.exists(value):
            with open(value, 'r') as stream:
                decoded = json.load(stream)
        else:
            decoded = json.loads(text)
        if not isinstance(decoded, dict):
            raise InvalidProofError('proof must be a JSON object')
        return decoded
    if hasattr(value, 'read'):
        decoded = json.load(value)
        if not isinstance(decoded, dict):
            raise InvalidProofError('proof must be a JSON object')
        return decoded
    raise InvalidProofError('unsupported proof value: %s' % type(value).__name__)


def _normalize_proof(value):
    mapping = _coerce_mapping(value)

    detected_raw = _first(
        mapping, ('detected', 'detection', 'detected_input'), {}
    )
    if isinstance(detected_raw, str):
        detected = {'mime': detected_raw}
    else:
        detected = _as_dict(detected_raw)
    content = _as_dict(_first(
        mapping, ('content', 'final_content', 'object', 'content_identity'), {}
    ))
    input_block = _as_dict(_first(
        mapping, ('input', 'inspected_input', 'input_identity'), {}
    ))
    if not input_block:
        candidate = _as_dict(_first(mapping, ('detected_input',), {}))
        if candidate and ('digest' in candidate or 'sha256' in candidate):
            input_block = candidate

    mime = _first(detected, ('mime', 'mime_type'),
                  _first(mapping, ('mime', 'mime_type')))
    extension = _first(detected, ('extension', 'ext'),
                       _first(mapping, ('extension', 'ext')))
    matcher = _first(detected, ('matcher', 'type'),
                     _first(mapping, ('matcher',)))

    content_algorithm, content_digest = _split_digest(
        _first(content, ('digest', 'value', 'hex', 'sha256', 'sha512', 'hash'),
               _first(mapping, ('content_digest', 'content_sha256', 'sha256',
                                'content_identity', 'final_content_identity',
                                'digest'))),
        _first(content, ('algorithm', 'algo'),
               _first(mapping, ('content_algorithm', 'algorithm'))),
    )
    content_size = _first(content, ('size', 'length'),
                          _first(mapping, ('content_size', 'size')))

    input_algorithm, input_digest = _split_digest(
        _first(input_block, ('digest', 'value', 'hex', 'sha256', 'sha512', 'hash'),
               _first(mapping, ('input_digest', 'input_sha256'))),
        _first(input_block, ('algorithm', 'algo'),
               _first(mapping, ('input_algorithm',))),
    )
    input_size = _first(input_block, ('size', 'length'),
                        _first(mapping, ('input_size',)))

    signature_algorithm, signature_digest = _split_digest(
        _first(input_block, ('signature_digest', 'head_digest', 'header_digest')),
        None,
    )
    signature_size = _first(input_block, ('signature_size', 'head_size',
                                          'header_size'))
    signature_size_present = signature_size is not None
    if signature_size is None:
        signature_size = _first(
            input_block, ('signature_bytes',), _NUM_SIGNATURE_BYTES
        )

    policy_block = _first(mapping, ('policy',), {})
    if isinstance(policy_block, dict):
        revision = _first(policy_block, ('revision', 'version', 'id'))
    else:
        revision = policy_block
    revision = _first(
        mapping, ('policy_revision', 'policy_version', 'revision'), revision
    )

    schema = mapping.get('schema')
    proof_id = _first(mapping, ('proof_id', 'id'))
    signature = mapping.get('signature')

    return {
        'schema': schema,
        'policy_revision': None if revision is None else str(revision),
        'mime': mime,
        'extension': extension,
        'matcher': matcher,
        'content_algorithm': content_algorithm,
        'content_digest': content_digest,
        'content_size': content_size,
        'input_algorithm': input_algorithm,
        'input_digest': input_digest,
        'input_size': input_size,
        'signature_algorithm': signature_algorithm,
        'signature_digest': signature_digest,
        'signature_size': signature_size,
        'signature_size_present': signature_size_present,
        'proof_id': proof_id,
        'signature': signature,
        'mapping': mapping,
    }


def _signature_value(signature):
    if isinstance(signature, dict):
        return _first(signature, ('value', 'digest', 'signature', 'hmac'))
    return signature


def _verify_signature(body, signature, key):
    if key is None:
        return False
    value = _signature_value(signature)
    if not isinstance(value, str):
        return False
    if ':' in value:
        prefix, rest = value.split(':', 1)
        if prefix in ('hmac-sha256', 'hmac'):
            value = rest
    expected = hmac.new(
        _key_bytes(key),
        canonical_json(body).encode('utf-8'),
        hashlib.sha256,
    ).hexdigest()
    return hmac.compare_digest(expected, value.lower())


def _proof_id_matches(record):
    proof_id = record['proof_id']
    if proof_id is None:
        return None
    if not isinstance(proof_id, str):
        return False
    value = proof_id
    if ':' in value:
        prefix, value = value.split(':', 1)
        if prefix != PROOF_ID_ALGORITHM:
            return False
    expected = _canonical_digest(
        _proof_body(record['mapping']), PROOF_ID_ALGORITHM
    )
    return hmac.compare_digest(expected, value.lower())


class VerificationResult(dict):
    """Result of checking a delivery proof against a stored object."""

    def __init__(self, ok, status, reasons=None, checks=None, expected=None,
                 actual=None, error=None):
        dict.__init__(self)
        self.ok = bool(ok)
        self.status = status
        self.reasons = list(reasons or [])
        self.checks = dict(checks or {})
        self.expected = expected
        self.actual = actual
        self.error = error
        self.update(self.to_dict())

    @property
    def review_required(self):
        return not self.ok

    @property
    def valid(self):
        return self.ok

    @property
    def code(self):
        return self.status

    @property
    def reason(self):
        return self.reasons[0] if self.reasons else None

    def __bool__(self):
        return self.ok

    __nonzero__ = __bool__

    def to_dict(self):
        return {
            'ok': self.ok,
            'status': self.status,
            'review_required': self.review_required,
            'reasons': list(self.reasons),
            'checks': dict(self.checks),
            'expected': self.expected,
            'actual': self.actual,
            'error': self.error,
        }

    def raise_for_status(self):
        if not self.ok:
            raise ReviewRequiredError(self)
        return self

    raise_if_rejected = raise_for_status


def verify_proof(proof, path, policy_revision=None, key=None,
                 require_signature=False, expected_policy_revision=None):
    """Check a proof against the object readable at ``path``.

    A result is accepted only when the detected type, the policy revision,
    and the final content identity all match.  A proof that carries only a
    type is rejected as ``insufficient`` even when the type is correct.  Any
    rejection sets ``review_required`` so the caller can route the object back
    through review instead of continuing delivery.
    """
    reasons = []
    checks = {}

    try:
        record = _normalize_proof(proof)
    except Exception as exc:
        return VerificationResult(
            False, STATUS_MALFORMED, ['invalid_proof'], checks,
            error=str(exc),
        )

    if policy_revision is None:
        policy_revision = expected_policy_revision

    expected_revision = (
        str(policy_revision) if policy_revision is not None
        else policy()['revision']
    )

    schema = record['schema']
    checks['schema'] = schema is None or schema in _SUPPORTED_SCHEMAS
    if schema is not None and schema not in _SUPPORTED_SCHEMAS:
        reasons.append('unsupported_schema')

    checks['content_identity_present'] = bool(record['content_digest'])
    if not record['content_digest']:
        reasons.append('missing_content_identity')

    checks['policy_present'] = bool(record['policy_revision'])
    if not record['policy_revision']:
        reasons.append('missing_policy_revision')

    checks['detection_present'] = bool(record['mime'])
    if not record['mime']:
        reasons.append('missing_detection')

    try:
        content_algorithm = _check_algorithm(
            record['content_algorithm'] or record['input_algorithm']
        )
    except Exception as exc:
        checks['algorithm'] = False
        return VerificationResult(
            False, STATUS_MALFORMED, ['unsupported_algorithm'], checks,
            expected=record, error=str(exc),
        )

    try:
        head, size, digest, head_digest = _analyze_source(path, content_algorithm)
    except Exception as exc:
        checks['readable'] = False
        return VerificationResult(
            False, STATUS_UNREADABLE, ['unreadable_object'], checks,
            expected=record, error=str(exc),
        )

    kind = match(head)
    actual = {
        'mime': kind.mime if kind else None,
        'extension': kind.extension if kind else None,
        'matcher': kind.__class__.__name__ if kind else None,
        'algorithm': content_algorithm,
        'digest': digest,
        'size': size,
        'signature_digest': head_digest,
        'signature_size': len(head),
        'policy_revision': policy()['revision'],
    }
    checks['readable'] = True

    proof_id_ok = _proof_id_matches(record)
    checks['proof_id_match'] = proof_id_ok
    if proof_id_ok is False:
        reasons.append('proof_id_mismatch')

    signature = record['signature']
    checks['signature_valid'] = None
    if signature is not None:
        signature_ok = _verify_signature(
            _proof_body(record['mapping']), signature, key
        )
        checks['signature_valid'] = signature_ok
        if not signature_ok:
            reasons.append('signature_invalid')
    elif require_signature:
        checks['signature_valid'] = False
        reasons.append('signature_missing')

    checks['policy_match'] = (
        record['policy_revision'] == expected_revision
        if record['policy_revision'] else False
    )
    if record['policy_revision'] and not checks['policy_match']:
        reasons.append('policy_revision_changed')

    type_match = (
        record['mime'] is not None
        and actual['mime'] == record['mime']
        and (record['extension'] is None
             or actual['extension'] == record['extension'])
    )
    checks['type_match'] = bool(type_match)
    if record['mime'] and not type_match:
        reasons.append('type_mismatch')

    content_match = True
    if record['content_digest']:
        if record['content_size'] is not None:
            try:
                size_match = int(record['content_size']) == size
            except (TypeError, ValueError):
                size_match = False
            if not size_match:
                content_match = False
                reasons.append('content_size_mismatch')
        if record['content_digest'] != digest:
            content_match = False
            reasons.append('content_digest_mismatch')
    else:
        content_match = False
    checks['content_match'] = content_match

    input_match = True
    if record['input_digest']:
        if record['input_digest'] != digest:
            input_match = False
            reasons.append('input_digest_mismatch')
        if record['input_size'] is not None:
            try:
                input_size_match = int(record['input_size']) == size
            except (TypeError, ValueError):
                input_size_match = False
            if not input_size_match:
                input_match = False
                reasons.append('input_size_mismatch')
    if record['signature_digest']:
        if record['signature_digest'] != head_digest:
            input_match = False
            reasons.append('signature_digest_mismatch')
    if record['signature_size_present']:
        try:
            signature_size_match = int(record['signature_size']) == len(head)
        except (TypeError, ValueError):
            signature_size_match = False
        if not signature_size_match:
            input_match = False
            reasons.append('signature_size_mismatch')
    checks['input_match'] = input_match

    if reasons:
        if 'unsupported_schema' in reasons or 'proof_id_mismatch' in reasons:
            status = STATUS_TAMPERED if 'proof_id_mismatch' in reasons else STATUS_MALFORMED
        elif ('signature_invalid' in reasons
              or 'signature_missing' in reasons):
            status = STATUS_SIGNATURE_INVALID
        elif ('missing_content_identity' in reasons
              or 'missing_policy_revision' in reasons
              or 'missing_detection' in reasons):
            status = STATUS_INSUFFICIENT
        elif 'policy_revision_changed' in reasons:
            status = STATUS_POLICY_CHANGED
        elif 'type_mismatch' in reasons:
            status = STATUS_TYPE_MISMATCH
        elif ('content_digest_mismatch' in reasons
              or 'content_size_mismatch' in reasons):
            status = STATUS_CONTENT_REPLACED
        else:
            status = STATUS_INPUT_MISMATCH
        ok = False
    else:
        status = STATUS_VERIFIED
        ok = True

    return VerificationResult(
        ok, status, reasons, checks, expected=record, actual=actual,
    )


def require_proof(proof, path, **kwargs):
    """Verify a proof and raise :class:`ReviewRequiredError` on rejection."""
    return verify_proof(proof, path, **kwargs).raise_for_status()


def is_deliverable(proof, path, **kwargs):
    """Return True only when type, policy and content identity all match."""
    return verify_proof(proof, path, **kwargs).ok


def needs_review(proof, path, **kwargs):
    """Return True when the object must be reviewed again before delivery."""
    return verify_proof(proof, path, **kwargs).review_required


def read_verified_bytes(proof, path, **kwargs):
    """Read the object once, verify those exact bytes, and return them.

    This closes the verify/process race: the bytes returned to the backend are
    the same bytes whose type, policy and content identity were checked.
    """
    with open(path, 'rb') as stream:
        data = stream.read()
    result = verify_proof(proof, data, **kwargs)
    result.raise_for_status()
    return data, result


def open_verified(proof, path, **kwargs):
    """Open the object, verify that handle, and return it positioned at 0."""
    stream = open(path, 'rb')
    try:
        result = verify_proof(proof, stream, **kwargs)
        result.raise_for_status()
        stream.seek(0)
        return stream, result
    except Exception:
        stream.close()
        raise


def review(source, previous=None, **kwargs):
    """Re-run detection and issue a fresh proof after a review.

    If ``previous`` is supplied, its ``proof_id`` is recorded as
    ``supersedes`` so the audit trail shows which proof was invalidated.
    """
    kwargs.pop('supersedes', None)
    if previous is not None and not isinstance(previous, dict):
        try:
            previous = _coerce_mapping(previous).get('proof_id')
        except Exception:
            pass
    return issue_proof(source, supersedes=previous, **kwargs)


class DeliveryProof(dict):
    """JSON-compatible mapping returned by :func:`issue_proof`."""

    schema = PROOF_SCHEMA

    @classmethod
    def issue(cls, source, **kwargs):
        return cls(issue_proof(source, **kwargs))

    create = issue

    @classmethod
    def from_dict(cls, value):
        return cls(_coerce_mapping(value))

    @classmethod
    def from_json(cls, value):
        return cls(json.loads(value))

    @classmethod
    def load(cls, path):
        with open(path, 'r') as stream:
            return cls(json.load(stream))

    def to_dict(self):
        return json.loads(canonical_json(dict(self)))

    def to_json(self, indent=None):
        return json.dumps(
            dict(self),
            sort_keys=True,
            indent=indent,
            ensure_ascii=True,
        )

    def save(self, path):
        with open(path, 'w') as stream:
            stream.write(self.to_json(indent=2))
            stream.write('\n')
        return path

    def verify(self, path, **kwargs):
        return verify_proof(self, path, **kwargs)

    def require(self, path, **kwargs):
        return require_proof(self, path, **kwargs)

    @property
    def proof_id(self):
        return self.get('proof_id')

    @property
    def mime(self):
        return self.get('detected', {}).get('mime')

    @property
    def extension(self):
        return self.get('detected', {}).get('extension')

    @property
    def policy_revision(self):
        return self.get('policy', {}).get('revision')

    @property
    def content_digest(self):
        return self.get('content', {}).get('digest')

    @property
    def detected_input(self):
        return self.get('detected', {})

    @property
    def content_identity(self):
        return self.get('content', {})

    @property
    def policy_version(self):
        return self.policy_revision


issue = issue_proof
create_proof = issue_proof
make_proof = issue_proof
prove = issue_proof

verify = verify_proof
check_proof = verify_proof
verify_delivery = verify_proof
check_delivery = verify_proof
verify_or_raise = require_proof
assert_proof = require_proof
delivery_proof = issue_proof
issue_delivery_proof = issue_proof
verify_delivery_proof = verify_proof
reaudit = review

DeliveryReceipt = DeliveryProof
Proof = DeliveryProof


def _read_key(value):
    if value is None:
        return None
    return value.encode('utf-8')


def main(argv=None):
    """Command line interface for issuing and checking delivery proofs."""
    import argparse

    parser = argparse.ArgumentParser(
        prog='python -m filetype.proof',
        description='Issue and verify offline filetype delivery proofs.',
    )
    commands = parser.add_subparsers(dest='command')

    issue_parser = commands.add_parser(
        'issue', help='issue a proof for a local sample or upload buffer'
    )
    issue_parser.add_argument('file', help='path to the sample')
    issue_parser.add_argument('-o', '--output', help='write proof JSON here')
    issue_parser.add_argument('--policy-revision', help='pin a policy revision')
    issue_parser.add_argument('--algorithm', default=DEFAULT_ALGORITHM)
    issue_parser.add_argument('--key', help='HMAC-SHA256 shared secret')
    issue_parser.add_argument(
        '--supersedes', help='proof id that this review replaces'
    )
    issue_parser.add_argument('--metadata', help='JSON object to attach')

    verify_parser = commands.add_parser(
        'verify', help='check a proof against the stored object'
    )
    verify_parser.add_argument('proof', help='proof JSON file or inline JSON')
    verify_parser.add_argument('file', help='path to the stored object')
    verify_parser.add_argument('--policy-revision', help='expected policy')
    verify_parser.add_argument('--key', help='HMAC-SHA256 shared secret')
    verify_parser.add_argument(
        '--require-signature', action='store_true',
        help='reject unsigned proofs',
    )
    verify_parser.add_argument(
        '--json', action='store_true', help='print the full result as JSON'
    )

    args = parser.parse_args(argv)
    if args.command == 'issue':
        metadata = None
        if args.metadata:
            metadata = json.loads(args.metadata)
        proof = issue_proof(
            args.file,
            policy_revision=args.policy_revision,
            algorithm=args.algorithm,
            key=_read_key(args.key),
            metadata=metadata,
            supersedes=args.supersedes,
        )
        if args.output:
            proof.save(args.output)
        else:
            sys.stdout.write(proof.to_json(indent=2) + '\n')
        return 0

    if args.command == 'verify':
        result = verify_proof(
            args.proof,
            args.file,
            policy_revision=args.policy_revision,
            key=_read_key(args.key),
            require_signature=args.require_signature,
        )
        if args.json:
            sys.stdout.write(canonical_json(result.to_dict()) + '\n')
        else:
            sys.stdout.write('%s: %s\n' % (result.status, args.file))
            if result.reasons:
                sys.stdout.write('reasons: %s\n' % ', '.join(result.reasons))
            if result.review_required:
                sys.stdout.write('review required before delivery continues\n')
        return 0 if result.ok else 1

    parser.print_help()
    return 2


if __name__ == '__main__':
    sys.exit(main())


__all__ = [
    'PROOF_SCHEMA',
    'POLICY_SCHEMA',
    'DEFAULT_ALGORITHM',
    'STATUS_VERIFIED',
    'STATUS_INSUFFICIENT',
    'STATUS_MALFORMED',
    'STATUS_TAMPERED',
    'STATUS_SIGNATURE_INVALID',
    'STATUS_POLICY_CHANGED',
    'STATUS_TYPE_MISMATCH',
    'STATUS_CONTENT_REPLACED',
    'STATUS_INPUT_MISMATCH',
    'STATUS_UNREADABLE',
    'ProofError',
    'InvalidProofError',
    'UnsupportedTypeError',
    'ReviewRequiredError',
    'VerificationResult',
    'DeliveryProof',
    'canonical_json',
    'policy',
    'policy_revision',
    'issue_proof',
    'verify_proof',
    'require_proof',
    'is_deliverable',
    'needs_review',
    'read_verified_bytes',
    'open_verified',
    'review',
    'issue',
    'create_proof',
    'make_proof',
    'prove',
    'verify',
    'check_proof',
    'verify_delivery',
    'check_delivery',
    'verify_or_raise',
    'assert_proof',
    'delivery_proof',
    'issue_delivery_proof',
    'verify_delivery_proof',
    'DeliveryReceipt',
    'Proof',
    'reaudit',
]
