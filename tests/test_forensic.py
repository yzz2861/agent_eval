#!/usr/bin/env python
# vim: set ai et ts=4 sw=4 sts=4:
"""Tests for jks.forensic: re-verifiable forensic receipts for JKS
entry catalogs, with source capability / read phase recording and
cross-tool evidence comparison."""

from __future__ import print_function
import copy
import os
import unittest

from jks import forensic

CUR_PATH = os.path.dirname(os.path.abspath(__file__))
KS_PATH = os.path.join(CUR_PATH, 'keystores')

RSA1024 = os.path.join(KS_PATH, "jks", "RSA1024.jks")
TRUSTSTORE = os.path.join(KS_PATH, "jks", "truststore.jks")
PASSWORD = "12345678"


class ReceiptGenerationTest(unittest.TestCase):
    def test_integrity_profile_verifies_store(self):
        r = forensic.generate_receipt(RSA1024, PASSWORD, profile="integrity")
        store = r["store"]
        self.assertEqual(store["integrity"]["status"], "verified")
        self.assertEqual(store["trust_level"], forensic.TRUST_INTEGRITY_VERIFIED)
        self.assertIn(forensic.EVIDENCE_STORE_INTEGRITY, store["evidence"])
        self.assertIn(forensic.PHASE_VERIFY, r["tool"]["read_phases"])
        self.assertIn(forensic.PHASE_PARSE, r["tool"]["read_phases"])
        self.assertIn(forensic.PHASE_FINGERPRINT, r["tool"]["read_phases"])
        self.assertEqual(store["entry_count"], 1)
        entry = r["entries"][0]
        self.assertEqual(entry["alias"], "mykey")
        self.assertTrue(entry["is_decrypted"])
        self.assertIn("pkey_pkcs8_sha256", entry["fingerprints"])
        self.assertIn(forensic.EVIDENCE_ENTRY_DECRYPTION, entry["evidence"])

    def test_catalog_profile_skips_integrity(self):
        r = forensic.generate_receipt(RSA1024, profile="catalog")
        store = r["store"]
        self.assertEqual(store["integrity"]["status"], "skipped")
        self.assertEqual(store["trust_level"], forensic.TRUST_CATALOGED)
        self.assertNotIn(forensic.EVIDENCE_STORE_INTEGRITY, store["evidence"])
        self.assertNotIn(forensic.PHASE_VERIFY, r["tool"]["read_phases"])
        # no password -> key entries stay encrypted, no decryption evidence
        entry = r["entries"][0]
        self.assertFalse(entry["is_decrypted"])
        self.assertNotIn("pkey_pkcs8_sha256", entry["fingerprints"])
        # public cert chain is still fingerprinted
        self.assertIn("cert_chain_sha256", entry["fingerprints"])

    def test_count_profile_counts_only(self):
        r = forensic.generate_receipt(RSA1024, profile="count")
        store = r["store"]
        self.assertEqual(store["entry_count"], 1)
        self.assertEqual(store["store_type"], "jks")
        self.assertEqual(store["trust_level"], forensic.TRUST_COUNTED)
        self.assertEqual(store["evidence"], [forensic.EVIDENCE_ENTRY_COUNT])
        self.assertEqual(r["tool"]["read_phases"], [forensic.PHASE_COUNT])
        self.assertEqual(r["entries"], [])

    def test_integrity_profile_without_password_is_honest(self):
        r = forensic.generate_receipt(RSA1024, None, profile="integrity")
        self.assertEqual(r["store"]["integrity"]["status"], "skipped")
        self.assertEqual(r["store"]["trust_level"], forensic.TRUST_CATALOGED)

    def test_wrong_password_records_failed_integrity(self):
        r = forensic.generate_receipt(RSA1024, "wrong_password",
                                      profile="integrity")
        self.assertEqual(r["store"]["integrity"]["status"], "failed")
        self.assertNotIn(forensic.EVIDENCE_STORE_INTEGRITY,
                         r["store"]["evidence"])
        # catalog is still recorded from the unverified fallback parse
        self.assertEqual(r["store"]["entry_count"], 1)

    def test_capability_declared_per_profile(self):
        r = forensic.generate_receipt(RSA1024, PASSWORD, profile="integrity")
        self.assertIn(forensic.EVIDENCE_STORE_INTEGRITY,
                      r["tool"]["capability"])
        r = forensic.generate_receipt(RSA1024, profile="count")
        self.assertEqual(r["tool"]["capability"],
                         [forensic.EVIDENCE_ENTRY_COUNT])

    def test_receipt_is_deterministic_and_self_consistent(self):
        r1 = forensic.generate_receipt(RSA1024, PASSWORD, profile="integrity")
        r2 = forensic.generate_receipt(RSA1024, PASSWORD, profile="integrity")
        self.assertEqual(r1, r2)
        self.assertEqual(r1["receipt_sha256"], forensic.receipt_digest(r1))


class TrustDerivationTest(unittest.TestCase):
    def test_store_trust_ignores_entry_level_evidence(self):
        # even with every entry-level evidence class present, the store
        # trust level cannot exceed what store-level evidence supports
        evidence = [forensic.EVIDENCE_ENTRY_CATALOG,
                    forensic.EVIDENCE_ENTRY_FINGERPRINTS,
                    forensic.EVIDENCE_ENTRY_DECRYPTION]
        self.assertEqual(forensic.derive_store_trust(evidence),
                         forensic.TRUST_CATALOGED)
        self.assertEqual(forensic.derive_store_trust(
            [forensic.EVIDENCE_ENTRY_COUNT]), forensic.TRUST_COUNTED)
        self.assertEqual(forensic.derive_store_trust([]),
                         forensic.TRUST_UNKNOWN)


class VerifyReceiptTest(unittest.TestCase):
    def test_verify_roundtrip(self):
        r = forensic.generate_receipt(RSA1024, PASSWORD, profile="integrity")
        result = forensic.verify_receipt(r, RSA1024, PASSWORD)
        self.assertTrue(result["valid"], result["problems"])

    def test_verify_detects_tampered_receipt(self):
        r = forensic.generate_receipt(RSA1024, PASSWORD, profile="integrity")
        tampered = copy.deepcopy(r)
        tampered["store"]["entry_count"] = 99
        tampered["receipt_sha256"] = forensic.receipt_digest(tampered)
        result = forensic.verify_receipt(tampered, RSA1024, PASSWORD)
        self.assertFalse(result["valid"])

    def test_verify_detects_broken_self_consistency(self):
        r = forensic.generate_receipt(RSA1024, PASSWORD, profile="integrity")
        r["entries"][0]["alias"] = "renamed"
        result = forensic.verify_receipt(r, RSA1024, PASSWORD)
        self.assertFalse(result["valid"])


class CompareReceiptsTest(unittest.TestCase):
    def test_compare_identifies_missing_evidence_classes(self):
        a = forensic.generate_receipt(RSA1024, PASSWORD, profile="integrity")
        b = forensic.generate_receipt(RSA1024, profile="count")
        report = forensic.compare_receipts(a, b)
        missing_b = report["stores"]["missing_evidence"]["b"]
        self.assertIn(forensic.EVIDENCE_STORE_INTEGRITY, missing_b)
        self.assertIn(forensic.EVIDENCE_ENTRY_CATALOG, missing_b)
        self.assertIn(forensic.EVIDENCE_ENTRY_FINGERPRINTS, missing_b)
        self.assertEqual(report["stores"]["missing_evidence"]["a"], [])
        self.assertEqual(report["stores"]["trust_level"]["a"],
                         forensic.TRUST_INTEGRITY_VERIFIED)
        self.assertEqual(report["stores"]["trust_level"]["b"],
                         forensic.TRUST_COUNTED)
        self.assertTrue(report["stores"]["entry_count"]["match"])

    def test_matching_public_cert_does_not_raise_store_trust(self):
        # same keystore read by an integrity-verifying tool and by a
        # catalog-only tool: the public cert chain matches, but the
        # catalog-only receipt's store trust stays at 'cataloged'
        a = forensic.generate_receipt(RSA1024, PASSWORD, profile="integrity")
        b = forensic.generate_receipt(RSA1024, profile="catalog")
        report = forensic.compare_receipts(a, b)
        self.assertEqual(report["entries"]["fingerprint_match"], ["mykey"])
        self.assertEqual(report["stores"]["trust_level"]["b"],
                         forensic.TRUST_CATALOGED)
        self.assertTrue(any("single-entry read does not raise" in f
                            for f in report["findings"]))
        self.assertIn(forensic.EVIDENCE_STORE_INTEGRITY,
                      report["stores"]["missing_evidence"]["b"])

    def test_compare_flags_unverifiable_entries(self):
        a = forensic.generate_receipt(RSA1024, PASSWORD, profile="integrity")
        b = forensic.generate_receipt(RSA1024, profile="count")
        # synthesize the situation where B cataloged the alias but took
        # no fingerprints (e.g. a metadata-only archival run)
        b["entries"] = [{"alias": "mykey", "fingerprints": {}}]
        report = forensic.compare_receipts(a, b)
        self.assertEqual(report["entries"]["unverifiable"], ["mykey"])
        self.assertTrue(any("cannot be compared" in f
                            for f in report["findings"]))

    def test_compare_different_stores(self):
        a = forensic.generate_receipt(RSA1024, PASSWORD, profile="integrity")
        b = forensic.generate_receipt(TRUSTSTORE, None, profile="catalog")
        report = forensic.compare_receipts(a, b)
        self.assertFalse(report["stores"]["same_file"])
        self.assertEqual(report["entries"]["only_in_a"], ["mykey"])
        self.assertEqual(report["entries"]["only_in_b"],
                         ["cordaintermediateca", "cordarootca"])


if __name__ == "__main__":
    unittest.main()
