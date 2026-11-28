#!/usr/bin/env python
# vim: set ai et ts=4 sw=4 sts=4:
"""Tests for the public-only certificate handoff layer."""

from __future__ import print_function
import json
import os
import unittest

import jks


CUR_PATH = os.path.dirname(os.path.abspath(__file__))
KS_PATH = os.path.join(CUR_PATH, "keystores")


def _projection(path):
    return jks.PublicProjection.from_file(path)


def _approved_plan(projection=None, target_format="jks", ledger=None):
    projection = projection or _projection(os.path.join(KS_PATH, "jks", "RSA2048_3certs.jks"))
    plan = jks.HandoffPlan(projection, target_format, ledger=ledger)
    plan.approve("APR-1", "alice")
    plan.approve("APR-2", "bob")
    return plan


class PublicProjectionTests(unittest.TestCase):
    def test_projection_never_decrypts_private_keys(self):
        original = jks.PrivateKeyEntry.decrypt

        def fail(self, key_password):
            raise AssertionError("handoff projection must not decrypt private keys")

        jks.PrivateKeyEntry.decrypt = fail
        try:
            projection = _projection(os.path.join(KS_PATH, "jks", "RSA2048_3certs.jks"))
        finally:
            jks.PrivateKeyEntry.decrypt = original

        self.assertEqual(projection.alias_order, ("mykey",))
        self.assertEqual(len(projection.aliases["mykey"].certificates), 3)

    def test_public_serialisation_contains_no_certificate_bodies(self):
        projection = _projection(os.path.join(KS_PATH, "jks", "RSA2048_3certs.jks"))
        text = json.dumps(projection.to_public_dict(), sort_keys=True)
        self.assertIn("sha256", text)
        self.assertNotIn("BEGIN CERTIFICATE", text)
        self.assertNotIn("PRIVATE KEY", text)

    def test_projection_can_be_reconstructed_from_public_material(self):
        projection = _projection(os.path.join(KS_PATH, "jks", "RSA2048_3certs.jks"))
        public = projection.to_public_dict()
        rebuilt = jks.PublicProjection.from_public_dict(public)
        plan = _approved_plan(projection)
        self.assertTrue(plan.verify_receiver(rebuilt))

    def test_entry_type_may_change_in_public_target(self):
        projection = _projection(os.path.join(KS_PATH, "jks", "RSA2048_3certs.jks"))
        approved = projection.aliases["mykey"]
        as_trusted = jks.PublicProjection.from_aliases(
            [jks.PublicAlias("mykey", approved.certificates, "trusted_cert")],
            store_type="jks")
        plan = _approved_plan(projection)
        self.assertTrue(plan.verify_receiver(as_trusted))


class HandoffPlanTests(unittest.TestCase):
    def test_plan_binds_format_alias_order_and_approvals(self):
        projection = _projection(os.path.join(KS_PATH, "jks", "3certs.jks"))
        alias_order = ["cert2", "cert1", "cert3"]
        plan = jks.HandoffPlan(projection, "jks", alias_order=alias_order)
        plan.approve("APR-1", "alice")
        plan.approve("APR-2", "bob")

        self.assertEqual(plan.alias_order, tuple(alias_order))
        self.assertTrue(plan.approved)
        self.assertTrue(plan.ready)
        self.assertEqual(plan.target_format, "jks")

        other_order = jks.HandoffPlan(projection, "jks",
                                      alias_order=["cert1", "cert2", "cert3"])
        other_format = jks.HandoffPlan(projection, "jceks",
                                       alias_order=alias_order)
        self.assertNotEqual(plan.subject_digest, other_order.subject_digest)
        self.assertNotEqual(plan.subject_digest, other_format.subject_digest)

    def test_two_distinct_approvers_are_required(self):
        plan = jks.HandoffPlan(
            _projection(os.path.join(KS_PATH, "jks", "RSA2048_3certs.jks")), "jks")
        plan.approve("APR-1", "alice")
        with self.assertRaises(jks.ApprovalSequenceException):
            plan.approve("APR-2", "ALICE")
        with self.assertRaises(jks.PlanNotApprovedException):
            plan.issue_receipt()
        plan.approve("APR-2", "bob")
        self.assertTrue(plan.approved)

    def test_alias_dispute_voids_whole_plan(self):
        plan = _approved_plan()
        receipt = plan.issue_receipt()
        bad = jks.PublicProjection.from_aliases(
            [jks.PublicAlias("mykey", [b"not-the-approved-cert"])],
            store_type="jks")

        with self.assertRaises(jks.AliasDisputeException):
            plan.verify_receiver(bad, receipt=receipt)

        self.assertEqual(plan.state, jks.handoff.PLAN_VOID)
        self.assertTrue(plan.voided)
        self.assertEqual(receipt.status, jks.handoff.RECEIPT_STALE)
        with self.assertRaises(jks.PlanVoidedException):
            plan.issue_receipt()
        with self.assertRaises(jks.PlanVoidedException):
            plan.approve("APR-3", "carol")

    def test_receiver_with_extra_alias_is_a_dispute(self):
        plan = _approved_plan()
        approved = plan.aliases["mykey"]
        bad = jks.PublicProjection.from_aliases(
            [approved, jks.PublicAlias("surprise", approved.certificates)],
            store_type="jks")
        with self.assertRaises(jks.AliasDisputeException):
            plan.verify_receiver(bad)
        self.assertEqual(plan.state, jks.handoff.PLAN_VOID)

    def test_receiver_alias_order_must_match_plan_order(self):
        projection = _projection(os.path.join(KS_PATH, "jks", "3certs.jks"))
        order = ["cert1", "cert2", "cert3"]
        plan = jks.HandoffPlan(projection, "jks", alias_order=order)
        plan.approve("APR-1", "alice")
        plan.approve("APR-2", "bob")
        with self.assertRaises(jks.AliasDisputeException):
            plan.verify_receiver(projection)
        self.assertEqual(plan.state, jks.handoff.PLAN_VOID)

    def test_case_insensitive_alias_collision_voids_plan(self):
        cert = b"public-certificate-bytes"
        collision = jks.PublicProjection.from_aliases(
            [jks.PublicAlias("Prod", [cert]),
             jks.PublicAlias("prod", [cert])],
            store_type="jks")
        plan = jks.HandoffPlan.create(collision, "jks")
        self.assertEqual(plan.state, jks.handoff.PLAN_VOID)
        self.assertIn("collision", plan.void_reason)

    def test_exact_duplicate_alias_voids_plan(self):
        cert = b"same-public-certificate"
        duplicate = jks.PublicProjection.from_aliases(
            [jks.PublicAlias("server", [cert]),
             jks.PublicAlias("server", [cert])],
            store_type="jks")
        plan = jks.HandoffPlan.create(duplicate, "jks")
        self.assertEqual(plan.state, jks.handoff.PLAN_VOID)
        self.assertIn("duplicate", plan.void_reason)

    def test_certificate_order_mismatch_voids_plan(self):
        plan = _approved_plan()
        approved = plan.aliases["mykey"]
        reordered = jks.PublicProjection.from_aliases(
            [jks.PublicAlias("mykey", list(reversed(approved.certificates)),
                             approved.entry_type)],
            store_type="jks")
        with self.assertRaises(jks.CertificateOrderMismatchException):
            plan.verify_receiver(reordered)
        self.assertEqual(plan.state, jks.handoff.PLAN_VOID)

    def test_target_format_mismatch_does_not_void(self):
        plan = _approved_plan()
        receiver = jks.PublicProjection.from_aliases(
            list(plan.projection.ordered()), store_type="jceks")
        with self.assertRaises(jks.TargetFormatMismatchException):
            plan.verify_receiver(receiver)
        self.assertEqual(plan.state, jks.handoff.PLAN_APPROVED)

    def test_source_change_after_approval_requires_new_receipt(self):
        path = os.path.join(KS_PATH, "jks", "RSA2048_3certs.jks")
        plan = _approved_plan(_projection(path))
        old_receipt = plan.issue_receipt()

        with open(path, "rb") as handle:
            raw = handle.read()
        # JKS readers tolerate trailing bytes; this simulates a source re-save
        # whose public view is unchanged but whose bytes (and digest) are not.
        changed = jks.PublicProjection.from_bytes(raw + b"\x00\x01\x02")
        new_receipt = plan.issue_receipt(current_source=changed)

        self.assertEqual(old_receipt.status, jks.handoff.RECEIPT_STALE)
        self.assertEqual(new_receipt.previous_receipt_id, old_receipt.receipt_id)
        self.assertNotEqual(new_receipt.source_digest, old_receipt.source_digest)
        self.assertTrue(plan.verify_receiver(changed, receipt=new_receipt, source=changed))
        with self.assertRaises(jks.SourceChangedException):
            plan.verify_receipt(old_receipt, current_source=changed)

    def test_public_source_change_voids_plan(self):
        plan = _approved_plan()
        approved = plan.aliases["mykey"]
        changed = jks.PublicProjection.from_aliases(
            [jks.PublicAlias("mykey", [approved.certificates[0], b"new-chain-cert"])
             ], store_type="jks")
        with self.assertRaises(jks.AliasDisputeException):
            plan.issue_receipt(current_source=changed)
        self.assertEqual(plan.state, jks.handoff.PLAN_VOID)

    def test_issue_is_idempotent_for_same_source(self):
        plan = _approved_plan()
        first = plan.issue_receipt()
        second = plan.issue_receipt()
        self.assertEqual(first, second)
        self.assertEqual(len(plan.receipts), 1)

    def test_stale_receipt_does_not_become_valid_again(self):
        path = os.path.join(KS_PATH, "jks", "RSA2048_3certs.jks")
        original = _projection(path)
        plan = _approved_plan(original)
        old_receipt = plan.issue_receipt()
        with open(path, "rb") as handle:
            raw = handle.read()
        plan.issue_receipt(current_source=jks.PublicProjection.from_bytes(raw + b"\x00"))
        with self.assertRaises(jks.SourceChangedException):
            plan.verify_receipt(old_receipt, current_source=original)

    def test_returning_to_old_bytes_issues_a_fresh_receipt(self):
        path = os.path.join(KS_PATH, "jks", "RSA2048_3certs.jks")
        original = _projection(path)
        plan = _approved_plan(original)
        first = plan.issue_receipt()
        with open(path, "rb") as handle:
            raw = handle.read()
        middle = plan.issue_receipt(
            current_source=jks.PublicProjection.from_bytes(raw + b"\x00"))
        again = plan.issue_receipt(current_source=original)
        self.assertNotEqual(again.receipt_id, first.receipt_id)
        self.assertEqual(again.previous_receipt_id, middle.receipt_id)
        self.assertEqual(again.status, jks.handoff.RECEIPT_ACTIVE)
        with self.assertRaises(jks.SourceChangedException):
            plan.verify_receipt(middle, current_source=original)


class HandoffAuditTests(unittest.TestCase):
    def test_reused_approval_across_plans_is_blocked_and_visible(self):
        ledger = jks.HandoffLedger()
        projection = _projection(os.path.join(KS_PATH, "jks", "RSA2048_3certs.jks"))

        first = _approved_plan(projection, ledger=ledger)
        first_receipt = first.issue_receipt()

        second = jks.HandoffPlan(projection, "jceks", ledger=ledger)
        second.approve("APR-1", "alice")
        second.approve("APR-2", "bob")
        with self.assertRaises(jks.ApprovalReplayException):
            second.issue_receipt()

        kinds = [record["kind"] for record in ledger.public_records()]
        self.assertIn("approval-id-reused", kinds)
        self.assertIn("approval-replay", kinds)
        audit = jks.audit_public_records(ledger.dumps())
        self.assertFalse(audit.ok)
        codes = [finding["code"] for finding in audit.findings]
        self.assertIn("approval-id-reused-across-plans", codes)
        self.assertIn("approval-replay-blocked", codes)
        self.assertEqual(first_receipt.status, jks.handoff.RECEIPT_ACTIVE)

    def test_approval_reuse_after_void_is_blocked_and_visible(self):
        ledger = jks.HandoffLedger()
        projection = _projection(os.path.join(KS_PATH, "jks", "RSA2048_3certs.jks"))
        old = jks.HandoffPlan(projection, "jks", ledger=ledger)
        old.approve("APR-9/1", "alice")
        old.approve("APR-9/2", "bob")
        old.void("alias dispute")

        replacement = jks.HandoffPlan(projection, "jks", ledger=ledger)
        replacement.approve("APR-9/1", "alice")
        replacement.approve("APR-9/2", "bob")
        with self.assertRaises(jks.ApprovalReplayException):
            replacement.issue_receipt()

        audit = ledger.audit()
        self.assertFalse(audit.ok)
        reused = [item for item in audit.findings
                  if item.get("code") == "approval-id-reused-across-plans"]
        self.assertTrue(reused)
        self.assertTrue(all(item.get("previous_plan_voided") for item in reused))

    def test_source_change_reissue_is_visible_in_public_audit(self):
        path = os.path.join(KS_PATH, "jks", "RSA2048_3certs.jks")
        plan = _approved_plan(_projection(path))
        plan.issue_receipt()
        with open(path, "rb") as handle:
            raw = handle.read()
        plan.issue_receipt(current_source=jks.PublicProjection.from_bytes(raw + b"\x00"))

        exported = plan.ledger.dumps()
        self.assertNotIn("BEGIN CERTIFICATE", exported)
        self.assertNotIn("PRIVATE KEY", exported)
        audit = jks.audit_public_records(json.loads(exported))
        self.assertEqual({item["approval_id"] for item in audit.replayed_approvals},
                         {"APR-1", "APR-2"})
        self.assertTrue(audit.ok)  # same plan/subject: a notice, not a replay

    def test_ledger_hash_chain_detects_tampering(self):
        plan = _approved_plan()
        plan.issue_receipt()
        records = json.loads(plan.ledger.dumps())["records"]
        records[0]["payload"]["target_format"] = "pkcs12"
        loaded = jks.HandoffLedger(records)
        with self.assertRaises(jks.LedgerIntegrityException):
            loaded.verify()
        audit = jks.audit_public_records(records)
        self.assertFalse(audit.ok)
        self.assertIn("ledger-integrity",
                      [finding["code"] for finding in audit.findings])

    def test_tampered_public_receipt_is_rejected(self):
        plan = _approved_plan()
        receipt = plan.issue_receipt()
        value = receipt.to_public_dict()
        value["source_digest"] = "0" * 64
        with self.assertRaises(jks.ReceiptVerificationException):
            jks.HandoffReceipt.from_public_dict(value)

    def test_receipt_only_public_audit(self):
        path = os.path.join(KS_PATH, "jks", "RSA2048_3certs.jks")
        plan = _approved_plan(_projection(path))
        first = plan.issue_receipt()
        with open(path, "rb") as handle:
            raw = handle.read()
        second = plan.issue_receipt(
            current_source=jks.PublicProjection.from_bytes(raw + b"\x00"))

        audit = jks.audit_receipts([first.to_public_dict(), second.to_public_dict()])
        self.assertEqual({item["approval_id"] for item in audit.replayed_approvals},
                         {"APR-1", "APR-2"})
        self.assertEqual({item["severity"] for item in audit.findings},
                         {"notice"})


if __name__ == "__main__":
    unittest.main()
