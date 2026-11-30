import hashlib

import pytest

from pgpy import PGPKey
from pgpy import PGPMessage
from pgpy import PGPUID
from pgpy import SignatureMatchStatus
from pgpy import VerificationMode
from pgpy import match_detached_signature
from pgpy import match_detached_signatures
from pgpy.constants import HashAlgorithm
from pgpy.constants import KeyFlags
from pgpy.constants import PubKeyAlgorithm
from pgpy.constants import SignatureType


@pytest.fixture(scope='module')
def signing_key():
    key = PGPKey.new(PubKeyAlgorithm.RSAEncryptOrSign, 2048)
    key.add_uid(
        PGPUID.new('Detached Test'),
        usage={KeyFlags.Sign, KeyFlags.Certify},
        hashes=[HashAlgorithm.SHA256],
    )
    return key


@pytest.fixture(scope='module')
def other_public_key():
    key = PGPKey.new(PubKeyAlgorithm.RSAEncryptOrSign, 2048)
    key.add_uid(
        PGPUID.new('Other Test'),
        usage={KeyFlags.Sign, KeyFlags.Certify},
        hashes=[HashAlgorithm.SHA256],
    )
    return key.pubkey


def write_candidate(root, name, data):
    directory = root / name
    directory.mkdir()
    path = directory / 'contract.txt'
    path.write_bytes(data)
    return path


def test_binary_matching_distinguishes_same_name_variants(tmp_path, signing_key):
    first_copy = write_candidate(tmp_path, 'first', b'alpha\n')
    second_copy = write_candidate(tmp_path, 'second', b'alpha\n')
    crlf_copy = write_candidate(tmp_path, 'third', b'alpha\r\n')
    different_text = write_candidate(tmp_path, 'fourth', b'beta\n')
    documents = [first_copy, second_copy, crlf_copy, different_text]
    before = {str(path): path.read_bytes() for path in documents}

    signature_path = tmp_path / 'contract.sig'
    signature_path.write_bytes(bytes(signing_key.sign(b'alpha\n')))

    result = match_detached_signature(
        signature_path,
        documents,
        signing_key.pubkey,
        VerificationMode.BINARY,
    )

    assert result.status is SignatureMatchStatus.VERIFIED
    assert result.signature.type is SignatureType.BinaryDocument
    statuses = {str(candidate.path): candidate.status for candidate in result.candidates}
    assert statuses == {
        str(first_copy): SignatureMatchStatus.VERIFIED,
        str(second_copy): SignatureMatchStatus.VERIFIED,
        str(crlf_copy): SignatureMatchStatus.VERIFICATION_FAILED,
        str(different_text): SignatureMatchStatus.VERIFICATION_FAILED,
    }
    verified = [candidate for candidate in result.candidates
                if candidate.status is SignatureMatchStatus.VERIFIED]
    assert {candidate.source_digest for candidate in verified} == {
        hashlib.sha256(b'alpha\n').hexdigest()
    }
    assert {path.read_bytes() for path in documents} == set(before.values())


def test_text_crlf_matching_accepts_line_ending_variants(tmp_path, signing_key):
    lf_copy = write_candidate(tmp_path, 'lf', b'alpha\n')
    crlf_copy = write_candidate(tmp_path, 'crlf', b'alpha\r\n')
    different_text = write_candidate(tmp_path, 'different', b'beta\n')
    documents = [lf_copy, crlf_copy, different_text]

    cleartext = PGPMessage.new(b'alpha\n', cleartext=True)
    signature_path = tmp_path / 'contract.text.sig'
    signature_path.write_bytes(bytes(signing_key.sign(cleartext)))

    result = match_detached_signature(
        signature_path,
        documents,
        signing_key.pubkey,
        VerificationMode.TEXT_CRLF,
    )

    assert result.status is SignatureMatchStatus.VERIFIED
    assert result.signature.type is SignatureType.CanonicalDocument
    by_path = {str(candidate.path): candidate for candidate in result.candidates}
    assert by_path[str(lf_copy)].status is SignatureMatchStatus.VERIFIED
    assert by_path[str(crlf_copy)].status is SignatureMatchStatus.VERIFIED
    assert by_path[str(different_text)].status is SignatureMatchStatus.VERIFICATION_FAILED
    assert by_path[str(lf_copy)].normalized is True
    assert by_path[str(crlf_copy)].normalized is False
    assert by_path[str(lf_copy)].verification_digest == by_path[str(crlf_copy)].verification_digest
    assert by_path[str(lf_copy)].source_digest != by_path[str(crlf_copy)].source_digest


def test_missing_body_and_invalid_signature_are_distinct(tmp_path, signing_key):
    signature_path = tmp_path / 'contract.sig'
    signature_path.write_bytes(bytes(signing_key.sign(b'alpha\n')))

    missing_body = match_detached_signature(
        signature_path,
        [],
        signing_key.pubkey,
        VerificationMode.BINARY,
    )
    assert missing_body.status is SignatureMatchStatus.MISSING_BODY
    assert missing_body.candidates == []

    invalid_signature_path = tmp_path / 'invalid.sig'
    invalid_signature_path.write_bytes(b'not a signature')
    invalid_signature = match_detached_signature(
        invalid_signature_path,
        [write_candidate(tmp_path, 'body', b'alpha\n')],
        signing_key.pubkey,
        VerificationMode.BINARY,
    )
    assert invalid_signature.status is SignatureMatchStatus.INVALID_SIGNATURE
    assert invalid_signature.signature is None
    assert isinstance(invalid_signature.error, Exception)


def test_missing_key_is_distinct_from_failed_verification(tmp_path, signing_key, other_public_key):
    document = write_candidate(tmp_path, 'body', b'alpha\n')
    signature_path = tmp_path / 'contract.sig'
    signature_path.write_bytes(bytes(signing_key.sign(b'alpha\n')))

    missing_key = match_detached_signature(
        signature_path,
        [document],
        other_public_key,
        VerificationMode.BINARY,
    )
    assert missing_key.status is SignatureMatchStatus.MISSING_KEY
    assert missing_key.candidates[0].status is SignatureMatchStatus.MISSING_KEY


def test_public_key_blob_is_accepted(tmp_path, signing_key):
    document = write_candidate(tmp_path, 'body', b'alpha\n')
    signature_path = tmp_path / 'contract.sig'
    signature_path.write_bytes(bytes(signing_key.sign(b'alpha\n')))

    result = match_detached_signature(
        signature_path,
        [document],
        bytes(signing_key.pubkey),
        VerificationMode.BINARY,
    )

    assert result.status is SignatureMatchStatus.VERIFIED


def test_batch_returns_one_result_per_signature(tmp_path, signing_key):
    document = write_candidate(tmp_path, 'body', b'alpha\n')
    binary_signature = tmp_path / 'binary.sig'
    text_signature = tmp_path / 'text.sig'
    binary_signature.write_bytes(bytes(signing_key.sign(b'alpha\n')))
    text_signature.write_bytes(
        bytes(signing_key.sign(PGPMessage.new(b'alpha\n', cleartext=True)))
    )

    results = match_detached_signatures(
        [binary_signature, text_signature],
        [document],
        signing_key.pubkey,
    )

    assert len(results) == 2
    assert results[0].status is SignatureMatchStatus.VERIFIED
    assert results[1].status is SignatureMatchStatus.UNSUPPORTED_SIGNATURE
