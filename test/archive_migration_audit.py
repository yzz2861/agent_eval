#!/usr/bin/env python
"""Offline audit for archived XML signatures under versioned usage policies.

This is an audit fixture, not part of the SignXML public API. It pins a real archived NFe document that
was signed by the certificate in ``test/issues/issue_284_expired_cert.xml``. Security-relevant inputs are
captured in immutable records so changing a policy later cannot retroactively rewrite an old conclusion.
"""

from __future__ import annotations

import hashlib
import json
import sys
from base64 import b64decode
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding
from lxml import etree

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from signxml import (
    CanonicalizationMethod,
    DigestAlgorithm,
    SignatureConfiguration,
    SignatureMethod,
    XMLVerifier,
    namespaces,
)


REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
ARCHIVE_PATH = REPOSITORY_ROOT / "test" / "issues" / "issue_284_expired_cert.xml"

# These constants pin the evidence being audited. If the fixture or its signer changes, the audit fails
# instead of silently producing a conclusion about different bytes.
PINNED_DOCUMENT_SHA256 = "7e72349c87ed87a7e270ae5e42538646248aba85d53ba1a8c7cc7900b43a97c7"
PINNED_CERTIFICATE_SHA256 = "6f5fc1c4691924f52ebfa45dc8a67f06d8261632b97fe4c7318eab59307460f5"
PINNED_VERIFICATION_TIME = datetime(2018, 5, 28, 17, 0, tzinfo=timezone.utc)


@dataclass(frozen=True)
class _ArchiveSnapshot:
    path: str
    sha256: str
    size: int
    document_type: str


@dataclass(frozen=True)
class _CallerAuthorization:
    caller: str
    purpose: str
    document_type: str


@dataclass(frozen=True)
class _VerificationSnapshot:
    signature_methods: tuple[str, ...]
    digest_algorithms: tuple[str, ...]
    canonicalization_method: str
    verification_time: datetime
    certificate_not_before: datetime
    certificate_not_after: datetime


@dataclass(frozen=True)
class _PolicySnapshot:
    policy_id: str
    version: str
    allowed_document_types: frozenset[str]
    allowed_purposes: frozenset[str]


@dataclass(frozen=True)
class _PolicyCheck:
    name: str
    passed: bool
    detail: str


@dataclass(frozen=True)
class _AuditRecord:
    archive: _ArchiveSnapshot
    certificate_sha256: str
    authorization: _CallerAuthorization
    verification: _VerificationSnapshot
    policy: _PolicySnapshot
    signature_valid: bool
    signature_error: str | None
    checks: tuple[_PolicyCheck, ...]
    accepted: bool


@dataclass(frozen=True)
class _AuditRun:
    legacy_record: _AuditRecord
    current_record: _AuditRecord
    current_after_purpose_revocation: _AuditRecord
    historical_record_preserved: bool


LEGACY_POLICY = _PolicySnapshot(
    policy_id="archive-signatures",
    version="1",
    allowed_document_types=frozenset({"nfe", "cte"}),
    allowed_purposes=frozenset({"fiscal_archive"}),
)

CURRENT_POLICY = _PolicySnapshot(
    policy_id="archive-signatures",
    version="2",
    allowed_document_types=frozenset({"cte"}),
    allowed_purposes=frozenset({"fiscal_archive"}),
)

CURRENT_POLICY_AFTER_PURPOSE_REVOCATION = replace(CURRENT_POLICY, allowed_purposes=frozenset())

CALLER_AUTHORIZATION = _CallerAuthorization(
    caller="migration-audit",
    purpose="fiscal_archive",
    document_type="nfe",
)


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _load_archive() -> tuple[bytes, etree._Element]:
    document = ARCHIVE_PATH.read_bytes()
    _validate_document_pin(document)
    return document, etree.fromstring(document)


def _validate_document_pin(document: bytes) -> None:
    digest = _sha256(document)
    if digest != PINNED_DOCUMENT_SHA256:
        raise ValueError(
            f"pinned SHA-256 mismatch for archived document: expected {PINNED_DOCUMENT_SHA256}, got {digest}"
        )


def _load_signing_certificate(root: etree._Element) -> x509.Certificate:
    certificate_node = root.find(".//ds:X509Certificate", namespaces=namespaces)
    if certificate_node is None or certificate_node.text is None:
        raise ValueError("archived signature does not contain an X.509 certificate")
    certificate = x509.load_der_x509_certificate(b64decode("".join(certificate_node.text.split())))
    certificate_digest = _sha256(certificate.public_bytes(Encoding.DER))
    if certificate_digest != PINNED_CERTIFICATE_SHA256:
        raise ValueError(
            f"pinned certificate SHA-256 mismatch: expected {PINNED_CERTIFICATE_SHA256}, got {certificate_digest}"
        )
    return certificate


def _document_type(root: etree._Element) -> str:
    return etree.QName(root).localname.lower()


def _historical_signature_configuration() -> SignatureConfiguration:
    return SignatureConfiguration(
        signature_methods=frozenset({SignatureMethod.RSA_SHA1}),
        digest_algorithms=frozenset({DigestAlgorithm.SHA1}),
        default_reference_c14n_method=CanonicalizationMethod.CANONICAL_XML_1_0,
        verification_time=PINNED_VERIFICATION_TIME,
    )


def _verification_snapshot(certificate: x509.Certificate) -> _VerificationSnapshot:
    config = _historical_signature_configuration()
    return _VerificationSnapshot(
        signature_methods=tuple(sorted(method.name for method in config.signature_methods)),
        digest_algorithms=tuple(sorted(algorithm.name for algorithm in config.digest_algorithms)),
        canonicalization_method=config.default_reference_c14n_method.value,
        verification_time=PINNED_VERIFICATION_TIME,
        certificate_not_before=certificate.not_valid_before_utc,
        certificate_not_after=certificate.not_valid_after_utc,
    )


def _policy_checks(
    policy: _PolicySnapshot,
    authorization: _CallerAuthorization,
    verification: _VerificationSnapshot,
) -> tuple[_PolicyCheck, ...]:
    purpose_allowed = authorization.purpose in policy.allowed_purposes
    document_type_allowed = authorization.document_type in policy.allowed_document_types
    certificate_valid_at_verification = (
        verification.certificate_not_before <= verification.verification_time <= verification.certificate_not_after
    )
    return (
        _PolicyCheck(
            name="caller_authorized_purpose",
            passed=purpose_allowed,
            detail=f"purpose={authorization.purpose!r}, allowed={sorted(policy.allowed_purposes)}",
        ),
        _PolicyCheck(
            name="document_type",
            passed=document_type_allowed,
            detail=f"document_type={authorization.document_type!r}, allowed={sorted(policy.allowed_document_types)}",
        ),
        _PolicyCheck(
            name="certificate_valid_at_verification_time",
            passed=certificate_valid_at_verification,
            detail=(
                f"verification_time={verification.verification_time.isoformat()}, "
                f"certificate_validity={verification.certificate_not_before.isoformat()}/"
                f"{verification.certificate_not_after.isoformat()}"
            ),
        ),
    )


def _evaluate_archive(policy: _PolicySnapshot) -> _AuditRecord:
    document, root = _load_archive()
    certificate = _load_signing_certificate(root)
    archive = _ArchiveSnapshot(
        path=str(ARCHIVE_PATH.relative_to(REPOSITORY_ROOT)),
        sha256=_sha256(document),
        size=len(document),
        document_type=_document_type(root),
    )
    verification = _verification_snapshot(certificate)
    checks = _policy_checks(policy, CALLER_AUTHORIZATION, verification)

    signature_error: str | None = None
    try:
        XMLVerifier().verify(
            document,
            x509_cert=certificate,
            expect_config=_historical_signature_configuration(),
        )
        signature_valid = True
    except Exception as exc:
        signature_valid = False
        signature_error = f"{type(exc).__name__}: {exc}"

    return _AuditRecord(
        archive=archive,
        certificate_sha256=_sha256(certificate.public_bytes(Encoding.DER)),
        authorization=CALLER_AUTHORIZATION,
        verification=verification,
        policy=policy,
        signature_valid=signature_valid,
        signature_error=signature_error,
        checks=checks,
        accepted=signature_valid and all(check.passed for check in checks),
    )


def _record_payload(record: _AuditRecord) -> dict[str, Any]:
    body = {
        "schema": "signxml-archive-audit-v1",
        "archive": {
            "path": record.archive.path,
            "sha256": record.archive.sha256,
            "size": record.archive.size,
            "document_type": record.archive.document_type,
        },
        "caller_authorization": {
            "caller": record.authorization.caller,
            "purpose": record.authorization.purpose,
            "document_type": record.authorization.document_type,
        },
        "verification": {
            "signature_methods": list(record.verification.signature_methods),
            "digest_algorithms": list(record.verification.digest_algorithms),
            "canonicalization_method": record.verification.canonicalization_method,
            "verification_time": record.verification.verification_time.isoformat(),
            "certificate_not_before": record.verification.certificate_not_before.isoformat(),
            "certificate_not_after": record.verification.certificate_not_after.isoformat(),
            "certificate_sha256": record.certificate_sha256,
        },
        "policy": {
            "id": record.policy.policy_id,
            "version": record.policy.version,
            "allowed_document_types": sorted(record.policy.allowed_document_types),
            "allowed_purposes": sorted(record.policy.allowed_purposes),
        },
        "result": {
            "signature_valid": record.signature_valid,
            "signature_error": record.signature_error,
            "accepted": record.accepted,
            "status": "accepted" if record.accepted else "rejected",
            "checks": [
                {"name": check.name, "passed": check.passed, "detail": check.detail} for check in record.checks
            ],
        },
    }
    body["record_sha256"] = _sha256(_canonical_json(body).encode())
    return body


def _preserve_historical_record(record: _AuditRecord, revoked_policy: _PolicySnapshot) -> bool:
    stored_record = json.loads(json.dumps(_record_payload(record), sort_keys=True))
    before = _canonical_json(stored_record)
    revoked_record = _evaluate_archive(revoked_policy)
    after = _canonical_json(stored_record)
    return (
        before == after
        and stored_record["result"]["status"] == "accepted"
        and stored_record["verification"]["verification_time"] == PINNED_VERIFICATION_TIME.isoformat()
        and not revoked_record.accepted
    )


def run_audit() -> _AuditRun:
    legacy_record = _evaluate_archive(LEGACY_POLICY)
    current_record = _evaluate_archive(CURRENT_POLICY)
    revoked_record = _evaluate_archive(CURRENT_POLICY_AFTER_PURPOSE_REVOCATION)
    return _AuditRun(
        legacy_record=legacy_record,
        current_record=current_record,
        current_after_purpose_revocation=revoked_record,
        historical_record_preserved=_preserve_historical_record(legacy_record, CURRENT_POLICY_AFTER_PURPOSE_REVOCATION),
    )


def _summary(record: _AuditRecord) -> dict[str, Any]:
    return {
        "policy": f"{record.policy.policy_id}@{record.policy.version}",
        "signature_valid": record.signature_valid,
        "accepted": record.accepted,
        "status": "accepted" if record.accepted else "rejected",
        "reasons": [check.detail for check in record.checks if not check.passed],
        "verification_time": record.verification.verification_time.isoformat(),
        "document_sha256": record.archive.sha256,
        "certificate_sha256": record.certificate_sha256,
        "record_sha256": _record_payload(record)["record_sha256"],
    }


def main() -> int:
    result = run_audit()
    report = {
        "archive": str(ARCHIVE_PATH.relative_to(REPOSITORY_ROOT)),
        "document_sha256": PINNED_DOCUMENT_SHA256,
        "pinned_verification": _record_payload(result.legacy_record)["verification"],
        "caller_authorization": {
            "caller": CALLER_AUTHORIZATION.caller,
            "purpose": CALLER_AUTHORIZATION.purpose,
            "document_type": CALLER_AUTHORIZATION.document_type,
        },
        "conclusions": {
            "legacy_policy": _summary(result.legacy_record),
            "current_policy": _summary(result.current_record),
            "current_policy_after_purpose_revocation": _summary(result.current_after_purpose_revocation),
        },
        "historical_record_sha256": _record_payload(result.legacy_record)["record_sha256"],
        "historical_record_preserved": result.historical_record_preserved,
    }
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if result.historical_record_preserved else 1


if __name__ == "__main__":
    raise SystemExit(main())
