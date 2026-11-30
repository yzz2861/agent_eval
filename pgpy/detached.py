"""Offline matching and verification of detached PGP signatures."""

import collections
import enum
import hashlib
import os
import re

from .errors import PGPError
from .pgp import PGPKey
from .pgp import PGPKeyring
from .pgp import PGPSignature
from .constants import SignatureType

__all__ = ['CandidateResult',
           'VerificationMode',
           'SignatureMatchResult',
           'SignatureMatchStatus',
           '_canonical_text',
           '_digest',
           '_load_keyring',
           '_read_bytes',
           '_verify_candidate',
           'match_detached_signature',
           'match_detached_signatures']


class VerificationMode(enum.Enum):
    BINARY = 'binary'
    TEXT_CRLF = 'text-crlf'


class SignatureMatchStatus(enum.Enum):
    VERIFIED = 'verified'
    VERIFICATION_FAILED = 'verification-failed'
    INVALID_SIGNATURE = 'invalid-signature'
    INVALID_TEXT = 'invalid-text'
    MISSING_BODY = 'missing-body'
    MISSING_KEY = 'missing-key'
    UNSUPPORTED_SIGNATURE = 'unsupported-signature'


CandidateResult = collections.namedtuple(
    'CandidateResult',
    ['path', 'status', 'mode', 'source_digest', 'verification_digest',
     'normalized', 'signature_type', 'error']
)
SignatureMatchResult = collections.namedtuple(
    'SignatureMatchResult',
    ['signature_path', 'status', 'signature', 'candidates', 'error']
)


def _read_bytes(path):
    with open(path, 'rb') as source:
        return source.read()


def _digest(data):
    return hashlib.sha256(data).hexdigest()


def _canonical_text(data):
    text = data.decode('utf-8')
    return re.subn(r'\r?\n', '\r\n', text)[0].encode('utf-8')


def _load_keyring(verification_keys):
    if isinstance(verification_keys, PGPKeyring):
        return verification_keys

    if verification_keys is None:
        verification_keys = []
    elif isinstance(verification_keys, (PGPKey, str, bytes, bytearray, os.PathLike)):
        verification_keys = [verification_keys]

    keyring = PGPKeyring()
    for item in verification_keys:
        if isinstance(item, PGPKey):
            keyring.load(item)
        elif isinstance(item, (bytes, bytearray)):
            keyring.load(item)
        else:
            keyring.load(os.fspath(item))
    return keyring


def _verify_candidate(path, data, signature, keyring, mode):
    source_digest = _digest(data)
    normalized = False
    verification_data = data
    error = None

    if mode is VerificationMode.TEXT_CRLF:
        try:
            verification_data = _canonical_text(data)
            normalized = verification_data != data
        except UnicodeDecodeError as ex:
            return CandidateResult(
                path=os.fspath(path),
                status=SignatureMatchStatus.INVALID_TEXT,
                mode=mode.value,
                source_digest=source_digest,
                verification_digest=None,
                normalized=False,
                signature_type=signature.type.name,
                error=ex,
            )

    expected_type = (
        SignatureType.CanonicalDocument
        if mode is VerificationMode.TEXT_CRLF
        else SignatureType.BinaryDocument
    )
    if signature.type != expected_type:
        return CandidateResult(
            path=os.fspath(path),
            status=SignatureMatchStatus.UNSUPPORTED_SIGNATURE,
            mode=mode.value,
            source_digest=source_digest,
            verification_digest=_digest(verification_data),
            normalized=normalized,
            signature_type=signature.type.name,
            error=PGPError(
                'Expected {:s} signature for {:s} mode, got {:s}'.format(
                    expected_type.name, mode.value, signature.type.name
                )
            ),
        )

    try:
        with keyring.key(signature) as key:
            verification = key.verify(verification_data, signature)
    except KeyError as ex:
        status = SignatureMatchStatus.MISSING_KEY
        error = ex
    except Exception as ex:
        status = SignatureMatchStatus.VERIFICATION_FAILED
        error = ex
    else:
        status = (
            SignatureMatchStatus.VERIFIED
            if bool(verification)
            else SignatureMatchStatus.VERIFICATION_FAILED
        )

    return CandidateResult(
        path=os.fspath(path),
        status=status,
        mode=mode.value,
        source_digest=source_digest,
        verification_digest=_digest(verification_data),
        normalized=normalized,
        signature_type=signature.type.name,
        error=error,
    )


def match_detached_signature(signature_path, document_paths, verification_keys=None,
                             mode=VerificationMode.BINARY):
    """Match one detached signature against all supplied document paths.

    Document and signature files are read but never modified. In TEXT_CRLF mode,
    UTF-8 decoding and OpenPGP CRLF canonicalization are performed in memory.
    """
    if not isinstance(mode, VerificationMode):
        mode = VerificationMode(mode)

    signature_path = os.fspath(signature_path)
    document_paths = [os.fspath(path) for path in document_paths]
    keyring = _load_keyring(verification_keys)

    try:
        signature = PGPSignature.from_file(signature_path)
    except Exception as ex:
        return SignatureMatchResult(
            signature_path=signature_path,
            status=SignatureMatchStatus.INVALID_SIGNATURE,
            signature=None,
            candidates=[],
            error=ex,
        )

    if not document_paths:
        return SignatureMatchResult(
            signature_path=signature_path,
            status=SignatureMatchStatus.MISSING_BODY,
            signature=signature,
            candidates=[],
            error=None,
        )

    candidates = []
    for path in document_paths:
        data = _read_bytes(path)
        candidates.append(_verify_candidate(path, data, signature, keyring, mode))

    statuses = {candidate.status for candidate in candidates}
    if SignatureMatchStatus.VERIFIED in statuses:
        status = SignatureMatchStatus.VERIFIED
    elif SignatureMatchStatus.MISSING_KEY in statuses and statuses <= {
        SignatureMatchStatus.MISSING_KEY,
        SignatureMatchStatus.VERIFICATION_FAILED,
    }:
        status = SignatureMatchStatus.MISSING_KEY
    elif SignatureMatchStatus.INVALID_TEXT in statuses:
        status = SignatureMatchStatus.INVALID_TEXT
    elif SignatureMatchStatus.UNSUPPORTED_SIGNATURE in statuses:
        status = SignatureMatchStatus.UNSUPPORTED_SIGNATURE
    else:
        status = SignatureMatchStatus.VERIFICATION_FAILED

    return SignatureMatchResult(
        signature_path=signature_path,
        status=status,
        signature=signature,
        candidates=candidates,
        error=None,
    )


def match_detached_signatures(signature_paths, document_paths, verification_keys=None,
                              mode=VerificationMode.BINARY):
    """Match several detached signatures without using filenames as evidence."""
    keyring = _load_keyring(verification_keys)
    return [
        match_detached_signature(
            signature_path,
            document_paths,
            verification_keys=keyring,
            mode=mode,
        )
        for signature_path in signature_paths
    ]
