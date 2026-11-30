#!/usr/bin/env python

import json
import unittest
from dataclasses import replace

import archive_migration_audit as audit
from signxml import InvalidCertificate


class TestArchiveMigrationAudit(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.result = audit.run_audit()

    def test_pins_original_document_configuration_and_authorization(self):
        record = self.result.legacy_record
        self.assertEqual(record.archive.sha256, audit.PINNED_DOCUMENT_SHA256)
        self.assertEqual(record.certificate_sha256, audit.PINNED_CERTIFICATE_SHA256)
        self.assertEqual(record.verification.verification_time, audit.PINNED_VERIFICATION_TIME)
        self.assertEqual(record.verification.signature_methods, ("RSA_SHA1",))
        self.assertEqual(record.verification.digest_algorithms, ("SHA1",))
        self.assertEqual(record.authorization.purpose, "fiscal_archive")
        self.assertEqual(record.authorization.document_type, "nfe")

    def test_legacy_policy_accepts_archived_signature(self):
        record = self.result.legacy_record
        self.assertTrue(record.signature_valid, record.signature_error)
        self.assertTrue(record.accepted)
        self.assertTrue(all(check.passed for check in record.checks))

    def test_current_policy_rejects_document_type(self):
        record = self.result.current_record
        self.assertTrue(record.signature_valid, record.signature_error)
        self.assertFalse(record.accepted)
        failed_checks = {check.name: check for check in record.checks if not check.passed}
        self.assertEqual(set(failed_checks), {"document_type"})
        self.assertIn("nfe", failed_checks["document_type"].detail)

    def test_purpose_revocation_does_not_rewrite_old_audit_record(self):
        old_payload = audit._record_payload(self.result.legacy_record)
        stored_before = json.dumps(old_payload, sort_keys=True)
        stored_after = json.dumps(json.loads(stored_before), sort_keys=True)
        self.assertEqual(stored_before, stored_after)
        self.assertEqual(old_payload["result"]["status"], "accepted")
        self.assertEqual(
            old_payload["verification"]["verification_time"], audit.PINNED_VERIFICATION_TIME.isoformat()
        )
        self.assertTrue(all(check["passed"] for check in old_payload["result"]["checks"]))

        revoked = self.result.current_after_purpose_revocation
        self.assertFalse(revoked.accepted)
        self.assertFalse(next(check for check in revoked.checks if check.name == "caller_authorized_purpose").passed)
        self.assertTrue(self.result.historical_record_preserved)

    def test_record_digest_is_stable_and_covers_conditions(self):
        payload = audit._record_payload(self.result.legacy_record)
        body = dict(payload)
        body.pop("record_sha256")
        self.assertEqual(payload["record_sha256"], audit._sha256(audit._canonical_json(body).encode()))
        self.assertIn("certificate_not_before", payload["verification"])
        self.assertIn("certificate_not_after", payload["verification"])

    def test_expired_certificate_is_evaluated_only_at_pinned_time(self):
        document, root = audit._load_archive()
        certificate = audit._load_signing_certificate(root)
        current_time_config = replace(audit._historical_signature_configuration(), verification_time=None)
        with self.assertRaisesRegex(InvalidCertificate, "certificate has expired"):
            audit.XMLVerifier().verify(document, x509_cert=certificate, expect_config=current_time_config)

    def test_tampered_document_fails_pin_check(self):
        with self.assertRaisesRegex(ValueError, "pinned SHA-256 mismatch"):
            audit._validate_document_pin(audit.ARCHIVE_PATH.read_bytes() + b" ")


if __name__ == "__main__":
    unittest.main()
